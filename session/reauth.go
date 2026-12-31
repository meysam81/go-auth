package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// ReauthRequest moves a live session to a new token after a proof.
type ReauthRequest struct {
	Family   string          // required
	Subject  string          // required
	Methods  []amr.Method    // required: the whole set afterwards; with Ticket, only what this request proved
	Proofs   []amr.Proof     // required: the same, see Reauthenticate
	Since    amr.Fingerprint // required: read before the proof, or after the application's own change; empty with Ticket
	AuthTime time.Time       // required, not after now; see Reauthenticate; zero with Ticket
	// UserVerified names the passkey whose assertion verified the user in this request:
	// the Proof of a Verified of package webauthn whose Methods hold MFA. Leave it zero when
	// there is none. Without it a session never gains MFA, and loses it once one of its
	// passkeys is gone, see Reauthenticate; the field adds no method, Methods has MFA as well.
	// Setting it, the application asserts that; the library cannot check when the assertion
	// was made or whether it verified the user. It checks that this is a passkey, one of
	// Proofs, and so one the subject holds; anything else is ignored.
	UserVerified amr.Proof
	// Token and Ticket are set together, by the confirming request of a subject's
	// first passkey only. Token replaces the verification of this request by the
	// session middleware and must be the current token of Family. Ticket is what
	// ConfirmTicket sealed in the registration request. Keep it on the server. One that
	// names a key the ring lacks is an infrastructure failure, which records no event,
	// also where Token is not found, since that may be under the same key. A Token that is
	// found is judged first: one that is not current, or of another family, is refused
	// whatever the ticket names. Any other ticket that does not open is a refusal, which
	// records one.
	Token  keyring.Secret
	Ticket keyring.Sealed
}

// confirms reports whether r is the confirming request of a first passkey.
func (r *ReauthRequest) confirms() bool { return len(r.Ticket) > 0 }

func (r *ReauthRequest) check(now time.Time) error {
	switch {
	case r.Family == "" || r.Subject == "":
		return errors.New("session: reauthenticate: Family or Subject is empty")
	case len(r.Methods) == 0:
		return errors.New("session: reauthenticate: Methods is empty")
	case len(r.Proofs) == 0:
		return errors.New("session: reauthenticate: Proofs is empty")
	case r.confirms() == r.Token.IsZero():
		return errors.New("session: reauthenticate: Token and Ticket are set together or not at all")
	case r.confirms() && (r.Since != "" || !r.AuthTime.IsZero()):
		return errors.New("session: reauthenticate: Since and AuthTime come from the record when a Ticket is set")
	case r.confirms():
		return nil
	case r.Since == "":
		return errors.New("session: reauthenticate: Since is empty; read it with Fingerprint before the proof")
	}
	return checkAuthTime(r.AuthTime, now)
}

// RestampRequest keeps a session across a credential it has just added, with no
// new proof. It carries no method, proof or time: those stay as recorded.
type RestampRequest struct {
	Family  string              // required
	Subject string              // required
	Before  amr.CredentialState // required: read before the first credential write of the application's unit
	Added   []amr.Proof         // every credential that write added, and nothing else changed; an empty value is refused
}

func (r *RestampRequest) check() error {
	switch {
	case r.Family == "" || r.Subject == "":
		return errors.New("session: restamp: Family or Subject is empty")
	case !r.Before.Complete():
		return errors.New("session: restamp: Before is incomplete; read it before the first credential write")
	}
	return nil
}

// Reauthenticate moves a live session to a new token after a proof: a step-up,
// or a credential change that keeps the acting session. The family id, its
// creation and its expiry stay (OWASP ASVS 7.2.4).
//
// Call it only for the family this request was verified with, and only with at
// least one proof made in this request; the library cannot tell when a proof was
// made. Methods and Proofs are those of the verified [Session], less the ones
// whose credential this request removed or replaced, plus what it proved. Never
// build them from what the subject holds now: such a list passes every check and
// proves nothing. AuthTime moves only when this request verified a credential the
// subject held before its own change; otherwise pass the session's.
//
// MFA belongs to the assertion that verified the user, and the session does not record
// which of its passkeys made it. So MFA stays in Methods in two cases only: UserVerified
// names a passkey of Proofs that gave it in this request, or the session has it now and
// none of its passkeys is missing. Otherwise it is dropped, also from a request that was
// built before another one of the same session dropped it, and from the same call made
// again. The methods that are left must still meet the floor, or the call is refused with
// factor_required; those of the returned [Session] say what was kept.
//
// A refusal is a [RefusedError]. [ErrRetry] means a refresh won: call again with the
// same proof. Any other error is a fault. What is left of the session depends on where
// the call failed:
//
//   - Before [Store.Rekey], by a refusal or a fault: this call changed nothing.
//   - Rekey answered false: this call changed nothing. The answer is ErrRetry, or a
//     refusal when the session has ended, or the fault of the read that tells the two
//     apart.
//   - Rekey returned an error: whether it wrote the new token is not known, and nobody
//     holds that token. The call revokes the session and returns the error of Rekey.
//     When the revoke fails too, the error says that the family may still be live and
//     carries both causes; if it is live, it is so under the old token or under the one
//     nobody holds.
//   - Rekey wrote the new token, and the second reading refused it or a later step
//     failed: the call revokes the session and returns the refusal or the fault. When
//     that revoke fails, the session may still be live, under a token nobody holds.
//     After a refusal the error is then the one of the revoke alone, after a fault it
//     is both; neither says that the session may still be live.
//
// Each of these revokes runs without the cancellation of the caller's context, with its
// values, and under a new Config.Deadline. No event records the revoke. A cause that carries a
// sentinel of any package of this module but store.ErrNotFound is in the error as text
// only.
//
// While such a session is live, an access token that names its family passes
// [Manager.VerifyFamily], and once the new token was written also where the credential
// change before this call had refused it. That lasts until a revoke succeeds, the
// credentials change again or a limit of the session ends it. An error that is neither
// a refusal nor ErrRetry does not tell which case it is: do not make the call again,
// end the session with [Manager.Revoke], and have the person sign in again once that
// has succeeded.
//
// A store that is bound to a caller's transaction refuses Rekey. That is an error of
// Rekey like any other, and the revoke is then part of that transaction: the session
// ends if it commits.
func (m *Manager) Reauthenticate(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req ReauthRequest, now time.Time) (Issued, error) {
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
	r, attrs, err := m.live(ctx, st, req.Family, req.Subject, c.now)
	if err != nil {
		return Issued{}, err
	}
	b := &basis{
		phase: PhaseReauthentication, subject: r.Subject, methods: slices.Clone(req.Methods), proofs: cloneProofs(req.Proofs),
		since: req.Since, authTime: req.AuthTime, standIn: r.FederatedStandIn,
	}
	if req.confirms() {
		err = m.confirm(ctx, c, st, &req, &r, b)
		if err != nil {
			return Issued{}, err
		}
	}
	if !userVerified(&r, &req, b.proofs) {
		b.methods = slices.DeleteFunc(b.methods, func(method amr.Method) bool { return method == amr.MFA })
	}
	first, err := m.check(ctx, cr, ad, b)
	if err != nil {
		return Issued{}, err
	}
	return m.rekey(ctx, c, st, cr, ad, b, &first, &r, attrs)
}

// userVerified reports whether an MFA of the session on proofs has an assertion behind it:
// that of the passkey req names among its own proofs, not among those a ticket adds from r,
// or the one r has its MFA from, while each passkey of r stays. A record without MFA gives
// none: another request of the session may have dropped it, and then nothing in r says so.
// One that holds MFA and no passkey, which takes a policy that rests a passkey method on
// another kind of credential, has none either.
func userVerified(r *Record, req *ReauthRequest, proofs []amr.Proof) bool {
	among := func(proofs []amr.Proof, p amr.Proof) bool {
		return slices.ContainsFunc(proofs, func(q amr.Proof) bool { return sameProof(p, q) })
	}
	if req.UserVerified.Kind == amr.PasskeyInput && among(req.Proofs, req.UserVerified) {
		return true
	}
	backed := false
	for _, p := range r.Proofs {
		if p.Kind != amr.PasskeyInput {
			continue
		}
		if !among(proofs, p) {
			return false
		}
		backed = true
	}
	return backed && slices.Contains(r.Methods, amr.MFA)
}

// Restamp moves a live session to a new token and fingerprint after the acting
// session added a credential. It never changes what the session proves.
//
// Call it only in the request that wrote the credential, after the write
// committed; the library cannot tell which session added it. It is refused with
// credential_changed when the session was stale before the write, or when
// anything but Added changed since Before, the epoch raised a second time
// included. A credential that raises the floor above what the session proved is
// refused with factor_required: a first passkey is confirmed with
// [Manager.ConfirmTicket] and Reauthenticate instead. An error leaves what an
// error of Reauthenticate leaves.
func (m *Manager) Restamp(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req RestampRequest, now time.Time) (Issued, error) {
	ctx, c, cancel, err := m.begin(ctx, now)
	if err != nil {
		return Issued{}, err
	}
	defer cancel()
	if st == nil || cr == nil || ad == nil {
		return Issued{}, errNilDependency
	}
	r, attrs, state, err := m.added(ctx, st, cr, &req, c.now)
	if err != nil {
		return Issued{}, err
	}
	stamp, err := m.stamp(r.Subject, state)
	if err != nil {
		return Issued{}, err
	}
	b := &basis{
		phase: PhaseReauthentication, subject: r.Subject, methods: r.Methods, proofs: r.Proofs,
		since: stamp, authTime: r.AuthTime, standIn: r.FederatedStandIn,
	}
	first, err := m.judge(ctx, ad, b, state)
	if err != nil {
		return Issued{}, err
	}
	return m.rekey(ctx, c, st, cr, ad, b, &first, &r, attrs)
}

// live returns the subject's own family, active and inside both limits, and its
// attributes.
func (m *Manager) live(ctx context.Context, st Store, family, subject string, now time.Time) (Record, Attrs, error) {
	r, err := m.family(ctx, st, family, subject)
	if errors.Is(err, errNoMatch) {
		return Record{}, Attrs{}, m.refuse(ctx, "", audit.ReasonNotActive, "")
	}
	if err != nil {
		return Record{}, Attrs{}, err
	}
	if m.usable(&r, now) != audit.NoReason {
		return Record{}, Attrs{}, m.refuse(ctx, r.Family, audit.ReasonNotActive, "")
	}
	attrs, ok, err := m.openAttrs(&r)
	if err != nil {
		return Record{}, Attrs{}, err
	}
	if !ok {
		return Record{}, Attrs{}, m.refuse(ctx, r.Family, audit.ReasonNotActive, "")
	}
	return r, attrs, nil
}

// added requires that the session was current immediately before the
// application's write and that nothing but req.Added changed since. It returns
// the family and the state it read.
func (m *Manager) added(ctx context.Context, st Store, cr CredentialReader, req *RestampRequest, now time.Time) (Record, Attrs, amr.CredentialState, error) {
	refused := func(err error) (Record, Attrs, amr.CredentialState, error) {
		return Record{}, Attrs{}, amr.CredentialState{}, err
	}
	if err := req.check(); err != nil {
		return refused(err)
	}
	if len(req.Added) == 0 {
		return refused(m.refuse(ctx, "", audit.ReasonCredentialChanged, ""))
	}
	r, attrs, err := m.live(ctx, st, req.Family, req.Subject, now)
	if err != nil {
		return refused(err)
	}
	err = m.judgeable("the stored fingerprint", digestOf(r.Fingerprint))
	if err != nil {
		return refused(err)
	}
	if !m.matches(r.Subject, req.Before, r.Fingerprint) {
		return refused(m.refuse(ctx, r.Family, audit.ReasonCredentialChanged, ""))
	}
	state, err := m.read(ctx, cr, r.Subject)
	if err != nil {
		return refused(err)
	}
	if !differsOnlyBy(req.Before, state, req.Added) {
		return refused(m.refuse(ctx, r.Family, audit.ReasonCredentialChanged, ""))
	}
	return r, attrs, state, nil
}

// differsOnlyBy reports whether now is before plus added, one epoch later. The
// exact epoch finds a change that left every id and suspension as it was, such
// as a password set and removed again. A proof without an id adds nothing, and
// for a kind that holds nothing it would compare equal to that.
func differsOnlyBy(before, now amr.CredentialState, added []amr.Proof) bool {
	if now.Epoch != before.Epoch+1 {
		return false
	}
	fresh := make(map[amr.InputKind][][]byte)
	for _, p := range added {
		if len(p.ID) == 0 || !before.Of(p.Kind).Answered() || slices.ContainsFunc(before.Of(p.Kind).IDs(), sameID(p.ID)) {
			return false
		}
		fresh[p.Kind] = append(fresh[p.Kind], p.ID)
	}
	for kind := range kinds(now) {
		earlier := before.Of(kind)
		want := amr.Held(slices.Concat(earlier.IDs(), fresh[kind])...)
		if !slices.EqualFunc(want.IDs(), now.Of(kind).IDs(), slices.Equal) {
			return false
		}
		for _, id := range earlier.IDs() {
			if earlier.Contains(id) != now.Of(kind).Contains(id) {
				return false
			}
		}
	}
	return true
}

func sameID(id []byte) func([]byte) bool {
	return func(other []byte) bool { return slices.Equal(id, other) }
}

// rekey carries out a re-authentication or a restamp whose first reading is
// judged: it moves the family to a new head token, judges the state again and
// returns the token.
func (m *Manager) rekey(ctx context.Context, c *call, st Store, cr CredentialReader, ad Admitter, b *basis, first *verdict, r *Record, attrs Attrs) (Issued, error) {
	if first.refused() {
		return Issued{}, m.refuse(ctx, r.Family, first.reason, first.code)
	}
	stamp, err := m.stamp(r.Subject, first.state)
	if err != nil {
		return Issued{}, err
	}
	token, digest, err := m.newToken()
	if err != nil {
		return Issued{}, err
	}
	next := TokenRow{Digest: digest, Family: r.Family, Generation: r.Generation + 1, State: TokenCurrent, CreatedAt: c.now}
	moved, err := st.Rekey(ctx, Rekey{
		Family: r.Family, Subject: r.Subject, Generation: r.Generation, Next: next,
		Methods: b.methods, Proofs: b.proofs, Fingerprint: stamp, AuthTime: b.authTime,
		DropRotatedSince: m.cfg.Rotation.closed(c.now),
	}, c.now)
	if err != nil {
		// Whether it was written is not known, and nobody holds the new token. If it
		// was, the record has the new stamp too, and an access token that names the
		// family would pass by it.
		return Issued{}, c.lost(ctx, st, r.Subject, r.Family, infra("write the new token", err))
	}
	if !moved {
		return Issued{}, m.overtaken(ctx, c, st, r)
	}
	// From here the old token is gone and the new one was not delivered, so every
	// failure ends the family.
	second, err := m.check(ctx, cr, ad, b)
	if err != nil {
		return Issued{}, c.abandon(ctx, st, r.Subject, r.Family, err)
	}
	if second.refused() {
		_, err = c.revoke(ctx, st, r.Subject, r.Family)
		if err != nil {
			return Issued{}, err
		}
		return Issued{}, m.refuse(ctx, r.Family, second.reason, second.code)
	}
	event := audit.SessionReauthenticated{Subject: r.Subject, Family: r.Family, Methods: slices.Clone(b.methods)}
	err = m.record(ctx, event, nil)
	if err != nil {
		return Issued{}, c.abandon(ctx, st, r.Subject, r.Family, err)
	}
	_, err = c.instant()
	if err != nil {
		return Issued{}, c.abandon(ctx, st, r.Subject, r.Family, err)
	}
	r.Generation, r.Methods, r.Proofs, r.AuthTime, r.LastSeenAt = next.Generation, b.methods, b.proofs, b.authTime, c.now
	return Issued{Token: keyring.NewSecret(token), Session: m.session(r, attrs)}, nil
}

// lost revokes a family whose re-key was answered with an error, which is cause, and
// returns that error. When the revoke fails too, nobody knows whether the family is
// live, and the error says so.
func (c *call) lost(ctx context.Context, st Store, subject, family string, cause error) error {
	if _, err := c.revoke(ctx, st, subject, family); err != nil {
		return fmt.Errorf("%w; the family may still be live: %w", cause, err)
	}
	return cause
}

// overtaken answers a re-key that lost its compare-and-set.
func (m *Manager) overtaken(ctx context.Context, c *call, st Store, r *Record) error {
	now, err := m.family(ctx, st, r.Family, r.Subject)
	if err != nil && !errors.Is(err, errNoMatch) {
		return err
	}
	if err == nil && now.State == StateActive {
		return ErrRetry
	}
	return m.refuse(ctx, r.Family, audit.ReasonNotActive, "")
}
