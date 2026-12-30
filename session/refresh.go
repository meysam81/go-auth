package session

import (
	"context"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

var errNoRotation = errors.New("session: the Manager was built with NoRotation, so there is no refresh")

// Refresh exchanges the current token of a session for a new one. A refresh is a
// mint: it judges the credential state and asks ad twice.
//
// Until the new token is active the presented one stays current, so a crash or a
// failure on the way costs the client nothing. A token that was already rotated
// gets the same successor inside the grace window; outside it, or once its
// successor was rotated too, it was stolen or replayed and the family ends (RFC
// 9700, section 4.14.2, with a window; [NoGrace] is the strict reading).
//
// Every refusal is [ErrInvalidSession]. [ErrRetry] means that another refresh of
// this token is under way: wait a little and send the credential the client
// holds then. Any other error is an infrastructure failure, after which the
// client keeps its token. Never clear the cookie for any of them: a slower tab
// would delete the one a faster tab has just received.
func (m *Manager) Refresh(ctx context.Context, st RotatingStore, cr CredentialReader, ad Admitter, token keyring.Secret, now time.Time) (Issued, error) {
	ctx, c, cancel, err := m.begin(ctx, now)
	if err != nil {
		return Issued{}, err
	}
	defer cancel()
	if m.cfg.Rotation.mode != rotationOn {
		return Issued{}, errNoRotation
	}
	if st == nil || cr == nil || ad == nil {
		return Issued{}, errNilDependency
	}
	if !validToken(token.Reveal()) {
		return Issued{}, m.invalid(ctx, "", audit.ReasonMalformed)
	}
	r, t, err := m.find(ctx, st, token.Reveal())
	if errors.Is(err, errNoMatch) {
		return Issued{}, m.invalid(ctx, "", audit.ReasonUnknown)
	}
	if err != nil {
		return Issued{}, err
	}
	if t.State == TokenPending {
		return Issued{}, m.invalid(ctx, r.Family, audit.ReasonNotActive)
	}
	if reason := m.usable(&r, c.now); reason != audit.NoReason {
		return Issued{}, m.invalid(ctx, r.Family, reason)
	}
	err = m.judgeable("the stored fingerprint", digestOf(r.Fingerprint))
	if err != nil {
		return Issued{}, err
	}
	attrs, ok, unread := m.openAttrs(&r)
	if unread == nil && !ok {
		return Issued{}, m.invalid(ctx, r.Family, audit.ReasonMalformed)
	}
	f := &refresh{Manager: m, call: c, st: st, cr: cr, ad: ad, family: &r, attrs: attrs, unread: unread, presented: &t, basis: &basis{
		phase: PhaseRefresh, subject: r.Subject, methods: r.Methods, proofs: r.Proofs,
		since: r.Fingerprint, standIn: r.FederatedStandIn,
	}}
	if t.State == TokenCurrent {
		return f.rotate(ctx)
	}
	_, _, res, err := f.next(ctx)
	if err != nil {
		return Issued{}, err
	}
	return f.presentedAgain(ctx, res)
}

// refresh is one Refresh of a token whose row and family were found usable.
type refresh struct {
	*Manager
	*call
	st        RotatingStore
	cr        CredentialReader
	ad        Admitter
	family    *Record
	attrs     Attrs
	unread    error // why this instance cannot read the attributes; it hands out no token then
	presented *TokenRow
	basis     *basis
}

// rotate exchanges the current token of the family.
func (f *refresh) rotate(ctx context.Context) (Issued, error) {
	if f.family.Generation > uint64(f.cfg.Rotation.maxRotations) { //nolint:gosec // G115: New bounds it
		return Issued{}, f.end(ctx, audit.ReasonExpired, true)
	}
	if _, err := f.admitted(ctx); err != nil {
		return Issued{}, err
	}
	if f.unread != nil { // after what refuses, and before anything is written
		return Issued{}, f.unread
	}
	token, row, res, err := f.next(ctx)
	if err != nil {
		return Issued{}, err
	}
	switch res.Outcome {
	case RotateRotated:
	case RotateRetry:
		return Issued{}, ErrRetry
	default:
		return f.presentedAgain(ctx, res) // another request rotated it since the lookup
	}
	second, err := f.admitted(ctx)
	if err != nil {
		return Issued{}, err
	}
	// A failure from here on leaves the pending successor to be replaced. The
	// family is not revoked: a short outage of the sink or the store would sign
	// out every session that refreshed during it.
	stamp, err := f.stamp(f.family.Subject, second.state)
	if err != nil {
		return Issued{}, err
	}
	err = f.refreshed(ctx, row.Generation, false)
	if err != nil {
		return Issued{}, err
	}
	at, err := f.instant()
	if err != nil {
		return Issued{}, err
	}
	active, err := f.st.Activate(ctx, Activation{Family: f.family.Family, Digest: row.Digest, Fingerprint: stamp}, at)
	if err != nil {
		return Issued{}, infra("activate the rotation", err)
	}
	if !active {
		return Issued{}, f.lost(ctx)
	}
	f.family.Generation, f.family.LastSeenAt = row.Generation, at
	return f.issue(token)
}

// next writes a successor of the presented token as pending, or learns why not.
func (f *refresh) next(ctx context.Context) (string, TokenRow, RotateResult, error) {
	token, digest, err := f.newToken()
	if err != nil {
		return "", TokenRow{}, RotateResult{}, err
	}
	policy := f.cfg.Rotation
	r := Rotation{
		Family: f.family.Family, Presented: f.presented.Digest,
		Next: TokenRow{
			Digest: digest, Family: f.family.Family, Generation: f.presented.Generation + 1,
			State: TokenPending, CreatedAt: f.now,
		},
		Grace: policy.window(), Skew: policy.skew, PendingFor: f.limit,
	}
	if r.Grace > 0 {
		r.Successor, err = f.cfg.Ring.Seal(purposeSuccessor, f.between(digest), []byte(token))
		if err != nil {
			return "", TokenRow{}, RotateResult{}, infra("seal the successor", err)
		}
	}
	res, err := f.st.Rotate(ctx, r, f.now)
	if err != nil {
		return "", TokenRow{}, RotateResult{}, infra("rotate the token", err)
	}
	return token, r.Next, res, nil
}

// between is the associated data of a sealed successor.
func (f *refresh) between(successor keyring.Digest) []byte {
	return keyring.Frame([]byte(f.family.Family), f.presented.Digest, successor)
}

// presentedAgain answers for a token that has been rotated before.
func (f *refresh) presentedAgain(ctx context.Context, res RotateResult) (Issued, error) {
	switch res.Outcome {
	case RotateReplayed:
		return f.replay(ctx, res)
	case RotateReuseDetected:
		event := audit.SessionReuseDetected{Subject: f.family.Subject, Family: f.family.Family}
		recorded := f.record(ctx, event, nil)
		return Issued{}, errors.Join(f.invalid(ctx, f.family.Family, audit.ReasonUsed), recorded)
	case RotateRefused:
		return Issued{}, f.invalid(ctx, f.family.Family, audit.ReasonNotActive)
	case RotateUnknown, RotateRotated, RotateRetry:
		return Issued{}, f.invalid(ctx, f.family.Family, audit.ReasonUnknown)
	default:
		return Issued{}, malformed("rotation", "Outcome") // it says nothing about the token
	}
}

// replay returns the successor the store holds sealed. It writes nothing.
func (f *refresh) replay(ctx context.Context, res RotateResult) (Issued, error) {
	if err := f.answered(&res); err != nil {
		return Issued{}, err
	}
	if err := f.judgeable("the sealed successor", res.Successor); err != nil {
		return Issued{}, err
	}
	token, err := f.cfg.Ring.Open(purposeSuccessor, f.between(res.SuccessorDigest), res.Successor)
	if err != nil {
		return Issued{}, ErrRetry // a successor that was altered is no sign of theft
	}
	if !f.cfg.Ring.Verify(purposeToken, token, res.SuccessorDigest) {
		return Issued{}, errors.New("session: the sealed successor is not the token of the digest beside it")
	}
	if _, err := f.admitted(ctx); err != nil {
		return Issued{}, err
	}
	if f.unread != nil {
		return Issued{}, f.unread
	}
	if err := f.refreshed(ctx, res.Generation, true); err != nil {
		return Issued{}, err
	}
	f.family.Generation = res.Generation
	return f.issue(string(token))
}

// answered judges the form of a replay's answer. The store gives one only for the
// token before the head, whose row holds the successor, so anything less is a
// store fault: no sign of theft, and no reason to try again.
func (f *refresh) answered(res *RotateResult) error {
	_, digest := res.SuccessorDigest.KeyID()
	switch {
	case res.Generation != f.presented.Generation+1:
		return malformed("replay", "Generation")
	case !digest:
		return malformed("replay", "SuccessorDigest")
	case len(res.Successor) == 0:
		return malformed("replay", "Successor")
	}
	return nil
}

// admitted reads and judges the credential state. A changed credential refuses
// and writes nothing. An account check or a floor that is not met ends the
// family, or its token would go on verifying.
func (f *refresh) admitted(ctx context.Context) (verdict, error) {
	v, err := f.check(ctx, f.cr, f.ad, f.basis)
	switch {
	case err != nil:
		return verdict{}, err
	case v.changed():
		return verdict{}, f.invalid(ctx, f.family.Family, v.reason)
	case v.refused():
		return verdict{}, f.end(ctx, v.reason, false)
	}
	return v, nil
}

// end revokes the family and refuses with reason. A failed revoke is an
// infrastructure failure, not a refusal: the token still works. With logged the
// end is an event of its own.
func (f *refresh) end(ctx context.Context, reason audit.Reason, logged bool) error {
	ended, err := f.revoke(ctx, f.st, f.family.Subject, f.family.Family)
	if err != nil {
		return err
	}
	var recorded error
	if logged && ended {
		recorded = f.record(ctx, audit.SessionRevoked{Subject: f.family.Subject, Family: f.family.Family}, nil)
	}
	return errors.Join(f.invalid(ctx, f.family.Family, reason), recorded)
}

func (f *refresh) refreshed(ctx context.Context, generation uint64, replayed bool) error {
	return f.record(ctx, audit.SessionRefreshed{
		Subject: f.family.Subject, Family: f.family.Family, Generation: generation, Replayed: replayed,
	}, nil)
}

// lost answers an activation that did not take effect.
func (f *refresh) lost(ctx context.Context) error {
	r, err := f.Manager.family(ctx, f.st, f.family.Family, f.family.Subject)
	if err != nil && !errors.Is(err, errNoMatch) {
		return err
	}
	if err == nil && r.State == StateActive {
		return ErrRetry
	}
	return f.invalid(ctx, f.family.Family, audit.ReasonNotActive)
}

func (f *refresh) issue(token string) (Issued, error) {
	if _, err := f.instant(); err != nil {
		return Issued{}, err
	}
	return Issued{Token: keyring.NewSecret(token), Session: f.session(f.family, f.attrs)}, nil
}
