package session

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
)

// MintRequest is a sign-in the application verified.
type MintRequest struct {
	Subject  string          // required: 1 to 255 bytes, opaque
	Methods  []amr.Method    // required
	Proofs   []amr.Proof     // required: the exact credentials proved
	Since    amr.Fingerprint // required: read before any credential of the subject was read
	AuthTime time.Time       // required, not after now
	Phase    Phase           // required: SignIn, SecondFactor or Recovery
	Fresh    bool
	Replaces string // a family of the same subject to end; an unknown, ended or foreign one is ignored silently
	Attrs    Attrs  // zero = none
}

func (r *MintRequest) check(now time.Time) error {
	switch {
	case !storable(r.Subject):
		return errors.New("session: mint: Subject is not 1 to 255 bytes of UTF-8 without a NUL byte")
	case len(r.Methods) == 0:
		return errors.New("session: mint: Methods is empty")
	case len(r.Proofs) == 0:
		return errors.New("session: mint: Proofs is empty")
	case r.Since == "":
		return errors.New("session: mint: Since is empty; read it with Fingerprint before the credential")
	case !r.Phase.signIn():
		return errors.New("session: mint: Phase is not a sign-in phase")
	case len(r.Attrs.Data) > maxAttrs:
		return errTooLong
	}
	return checkAuthTime(r.AuthTime, now)
}

func checkAuthTime(at, now time.Time) error {
	if at.IsZero() || at.After(now) {
		return errors.New("session: AuthTime is zero or after now")
	}
	return nil
}

// Mint creates a session for a sign-in the application verified and returns its
// token last, once the session is active, recorded and the one it replaces has
// ended.
//
// It reads the credential state and asks ad twice, around the write of a pending
// family. A credential change or a block that commits before the second reading is
// seen by it, and a revoke of the subject that lands once the family is written
// ends it. One that lands before Create finds no family and, without such a change
// or block, does not stop this Mint. A refusal is a [RefusedError]; every other error is
// an infrastructure failure, after which the caller holds nothing. The store
// must commit each method by itself: never pass one bound to a transaction.
func (m *Manager) Mint(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req MintRequest, now time.Time) (Issued, error) {
	ctx, c, cancel, err := m.begin(ctx, now)
	if err != nil {
		return Issued{}, err
	}
	defer cancel()
	if st == nil || cr == nil || ad == nil {
		return Issued{}, errNilDependency
	}
	req.AuthTime = req.AuthTime.Truncate(time.Microsecond)
	err = req.check(c.now)
	if err != nil {
		return Issued{}, err
	}
	replaces, err := m.replaced(ctx, c, st, &req)
	if err != nil {
		return Issued{}, err
	}
	b := &basis{
		phase: req.Phase, fresh: req.Fresh, subject: req.Subject,
		methods: slices.Clone(req.Methods), proofs: cloneProofs(req.Proofs), since: req.Since, authTime: req.AuthTime,
	}
	first, err := m.check(ctx, cr, ad, b)
	if err != nil {
		return Issued{}, err
	}
	if first.refused() {
		return Issued{}, m.refuse(ctx, "", first.reason, first.code)
	}
	r, err := m.pending(c, b, &first, req.Attrs)
	if err != nil {
		return Issued{}, err
	}
	token, digest, err := m.newToken()
	if err != nil {
		return Issued{}, err
	}
	row := TokenRow{Digest: digest, Family: r.Family, Generation: r.Generation, State: TokenPending, CreatedAt: c.now}
	// An error of Create ends the call without a revoke: a family it may have
	// written stays pending, and nobody can activate it.
	err = st.Create(ctx, r, row, c.now)
	if verdicts.Is(err, ErrPurged) {
		return Issued{}, m.refuse(ctx, "", audit.ReasonNotAdmitted, "")
	}
	if err != nil {
		return Issued{}, infra("create the family", err)
	}
	refusal, err := m.activate(ctx, c, st, cr, ad, b, &r, digest)
	if err != nil {
		return Issued{}, c.abandon(ctx, st, r.Subject, r.Family, err)
	}
	if refusal.refused() {
		_, err = c.revoke(ctx, st, r.Subject, r.Family)
		if err != nil {
			return Issued{}, err
		}
		return Issued{}, m.refuse(ctx, r.Family, refusal.reason, refusal.code)
	}
	ended, err := m.settle(ctx, c, st, &r, replaces)
	if err != nil {
		return Issued{}, c.abandon(ctx, st, r.Subject, r.Family, err)
	}
	a := Attrs{Version: r.AttrsVersion, Data: slices.Clone(req.Attrs.Data), Rev: r.AttrsRev}
	return Issued{Token: keyring.NewSecret(token), Session: m.session(&r, a), Replaced: ended}, nil
}

// replaced returns the family the new session takes the place of, "" when the
// one named is unknown, ended, expired or another subject's.
func (m *Manager) replaced(ctx context.Context, c *call, st Store, req *MintRequest) (string, error) {
	if req.Replaces == "" {
		return "", nil
	}
	r, err := m.family(ctx, st, req.Replaces, req.Subject)
	switch {
	case errors.Is(err, errNoMatch):
		return "", nil
	case err != nil:
		return "", err
	case r.State == StateRevoked || !c.now.Before(r.ExpiresAt):
		return "", nil
	}
	return r.Family, nil
}

// pending builds the family a mint writes first, stamped with the reading that
// has just passed.
func (m *Manager) pending(c *call, b *basis, first *verdict, a Attrs) (Record, error) {
	r := Record{
		Family: random(familyBytes), Subject: b.subject, State: StatePending, Generation: 1,
		Methods: b.methods, Proofs: b.proofs, FederatedStandIn: first.waived,
		AuthTime: b.authTime, CreatedAt: c.now, LastSeenAt: c.now,
		ActivateBy: c.now.Add(c.limit).Truncate(time.Microsecond),
		ExpiresAt:  c.now.Add(m.cfg.Lifetime).Truncate(time.Microsecond),
		AttrsRev:   1, // so a SetAttrs that never read a revision is a conflict
	}
	var err error
	if r.Fingerprint, err = m.stamp(b.subject, first.state); err != nil {
		return Record{}, err
	}
	if a.Version != 0 || len(a.Data) > 0 {
		r.AttrsVersion = a.Version
		if r.Attrs, err = m.sealAttrs(b.subject, r.Family, a); err != nil {
			return Record{}, err
		}
	}
	return r, nil
}

// activate judges the state again, now that a revoke would find the family, and
// commits the mint. A verdict that is refused, or an error, leaves the family to
// be revoked.
func (m *Manager) activate(ctx context.Context, c *call, st Store, cr CredentialReader, ad Admitter, b *basis, r *Record, digest keyring.Digest) (verdict, error) {
	second, err := m.check(ctx, cr, ad, b)
	if err != nil || second.refused() {
		return second, err
	}
	at, err := c.instant()
	if err != nil {
		return verdict{}, err
	}
	active, err := st.Activate(ctx, Activation{Family: r.Family, Digest: digest}, at)
	if err != nil {
		return verdict{}, infra("activate the family", err)
	}
	if !active {
		return verdict{reason: audit.ReasonMintRaced}, nil
	}
	return second, nil
}

// settle records the new session, ends the one it replaces, and returns the
// family it ended.
func (m *Manager) settle(ctx context.Context, c *call, st Store, r *Record, replaces string) (string, error) {
	event := audit.SessionMinted{Subject: r.Subject, Family: r.Family, Replaced: replaces, Methods: slices.Clone(r.Methods)}
	if err := m.record(ctx, event, nil); err != nil {
		return "", err
	}
	if replaces != "" {
		ended, err := st.Revoke(ctx, r.Subject, replaces, c.now)
		if err != nil {
			return "", infra("revoke the replaced family", err)
		}
		if !ended {
			replaces = ""
		}
	}
	_, err := c.instant()
	return replaces, err
}

const (
	tokenBytes  = 32 // 43 characters
	familyBytes = 16 // 22 characters
)

// random returns n bytes from crypto/rand as unpadded base64url.
func random(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails: it ends the program instead
	return strict.EncodeToString(b)
}

// newToken returns a token and its digest.
func (m *Manager) newToken() (string, keyring.Digest, error) {
	token := random(tokenBytes)
	d, err := m.cfg.Ring.Digest(purposeToken, []byte(token))
	if err != nil {
		return "", nil, infra("digest the token", err)
	}
	return token, d, nil
}
