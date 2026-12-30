package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// maxID is the longest subject or family id, in bytes.
const maxID = 255

// storable reports whether every store can hold id as a subject or family id.
func storable(id string) bool {
	return id != "" && len(id) <= maxID && utf8.ValidString(id) && !strings.ContainsRune(id, 0)
}

// call is one Mint, Refresh, Reauthenticate or Restamp: one deadline, one
// instant.
type call struct {
	now     time.Time
	started time.Time
	limit   time.Duration
}

// begin starts the clock of one call. The caller calls cancel when it returns.
func (m *Manager) begin(ctx context.Context, now time.Time) (context.Context, *call, context.CancelFunc, error) {
	now, err := m.enter(now)
	if err != nil {
		return nil, nil, nil, err
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Deadline)
	return ctx, &call{now: now, started: started, limit: m.cfg.Deadline}, cancel, nil
}

// instant returns now plus the time the call has taken, and an error once that
// reaches the deadline. The call measures it itself, so a callback that ignores
// its context cannot stretch it.
func (c *call) instant() (time.Time, error) {
	elapsed := time.Since(c.started)
	if elapsed >= c.limit {
		return time.Time{}, fmt.Errorf("session: the call took %v of the %v it has: %w", elapsed, c.limit, context.DeadlineExceeded)
	}
	return c.now.Add(elapsed).Truncate(time.Microsecond), nil
}

// revoke removes access after a failure. It runs without the caller's
// cancellation and under a new deadline of the same length, so a client that
// hangs up leaves no half-made family behind.
func (c *call) revoke(ctx context.Context, st Store, subject, family string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.limit)
	defer cancel()
	ended, err := st.Revoke(ctx, subject, family, c.now)
	if err != nil {
		return false, infra("revoke the family", err)
	}
	return ended, nil
}

// abandon revokes a family whose token the caller never gets, after cause, and
// returns cause and what went wrong here.
func (c *call) abandon(ctx context.Context, st Store, subject, family string, cause error) error {
	if _, err := c.revoke(ctx, st, subject, family); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// basis is what a reading of the credential state is judged with.
type basis struct {
	phase    Phase
	fresh    bool
	subject  string
	methods  []amr.Method
	proofs   []amr.Proof
	since    amr.Fingerprint // the reference stamp; an empty one matches nothing
	authTime time.Time
	standIn  bool // the family's record carries the federated waiver
}

// verdict is one reading, judged. It passed when reason is empty; a failure of
// the credentials themselves is ReasonCredentialChanged and nothing else is.
type verdict struct {
	state  amr.CredentialState
	reason audit.Reason
	code   string // Admission.Code
	waived bool   // the answer lowered the floor for a Federated method
}

func (v *verdict) refused() bool { return v.reason != audit.NoReason }

// changed reports whether the credentials moved, which writes nothing: the
// application's own revoke or re-authentication may be a moment away.
func (v *verdict) changed() bool { return v.reason == audit.ReasonCredentialChanged }

// check reads the credential state and judges it.
func (m *Manager) check(ctx context.Context, cr CredentialReader, ad Admitter, b *basis) (verdict, error) {
	state, err := m.read(ctx, cr, b.subject)
	if err != nil {
		return verdict{}, err
	}
	return m.judge(ctx, ad, b, state)
}

// judge applies the check of one reading in its order and stops at the first
// failure: the proofs and what they back, the stamp, the account check, the
// strength. A changed credential is therefore found before a floor it raised.
func (m *Manager) judge(ctx context.Context, ad Admitter, b *basis, state amr.CredentialState) (verdict, error) {
	v := verdict{state: state}
	// Backed also requires every proof to be held and not suspended. It needs no key, so
	// it refuses before a stamp that this instance cannot judge is a fault.
	if !m.cfg.Policy.Backed(b.methods, b.proofs, state) {
		v.reason = audit.ReasonCredentialChanged
		return v, nil
	}
	if err := m.judgeable("the fingerprint of the request", digestOf(b.since)); err != nil {
		return verdict{}, err
	}
	if !m.matches(b.subject, state, b.since) {
		v.reason = audit.ReasonCredentialChanged
		return v, nil
	}
	answer, err := ad.Admit(ctx, AdmitRequest{
		Subject: b.subject, Methods: slices.Clone(b.methods), Proofs: cloneProofs(b.proofs),
		State: state, Phase: b.phase, Fresh: b.fresh, FederatedStandIn: b.standIn,
	})
	if err != nil {
		return verdict{}, infra("admit the subject", err)
	}
	v.code = answer.Code
	if answer.Verdict != VerdictAdmit {
		v.reason = audit.ReasonNotAdmitted
		return v, nil
	}
	floor := state.Floor()
	if v.waived = m.waived(b, answer); v.waived {
		floor = amr.AnyFactor
	}
	// The waiver lowers the floor, never what the application requires; and what
	// it requires never lowers the floor.
	if !m.cfg.Policy.Satisfies(b.methods, max(floor, answer.Require)) {
		v.reason = audit.ReasonFactorRequired
	}
	return v, nil
}

// waived reports whether answer lets a Federated method stand in for a held
// factor. After the sign-in only the family's record says that it may.
func (m *Manager) waived(b *basis, answer Admission) bool {
	return answer.FederatedStandsIn && (b.phase.signIn() || b.standIn) &&
		slices.ContainsFunc(b.methods, func(method amr.Method) bool {
			return m.cfg.Policy.Factors[method].Class == amr.Federated
		})
}

func cloneProofs(proofs []amr.Proof) []amr.Proof {
	out := make([]amr.Proof, len(proofs))
	for i, p := range proofs {
		out[i] = amr.Proof{Kind: p.Kind, ID: slices.Clone(p.ID)}
	}
	return out
}

// validToken is the grammar of a token: 22 to 128 base64url characters.
func validToken(token string) bool {
	if len(token) < 22 || len(token) > 128 {
		return false
	}
	for i := range len(token) {
		switch c := token[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

var errNilDependency = errors.New("session: a store, CredentialReader or Admitter is nil")

// lookup finds the row of token and its family. A row that is not the token's,
// or a family the row does not name, is errNoMatch, as an unknown token is; ids
// that are missing are a store fault. What is present is compared first.
func (m *Manager) lookup(ctx context.Context, st Store, token string) (Record, TokenRow, error) {
	digests, err := m.cfg.Ring.Candidates(purposeToken, []byte(token))
	if err != nil {
		return Record{}, TokenRow{}, infra("digest the token", err)
	}
	r, t, err := st.Lookup(ctx, digests)
	if verdicts.Is(err, store.ErrNotFound) {
		return Record{}, TokenRow{}, errNoMatch
	}
	if err != nil {
		return Record{}, TokenRow{}, infra("look up the token", err)
	}
	matched := false
	for _, d := range digests {
		matched = d.Equal(t.Digest) || matched // every one is compared
	}
	if _, ok := t.Digest.KeyID(); ok && !matched || t.Family != "" && r.Family != "" && t.Family != r.Family {
		return Record{}, TokenRow{}, errNoMatch
	}
	if !matched || t.Family == "" || r.Family == "" || r.Subject == "" {
		return Record{}, TokenRow{}, errors.New("session: a stored token row or its family lacks its digest, family or subject")
	}
	return r, t, nil
}

// find is lookup for a reader that goes on to trust the rows, which must be
// well formed.
func (m *Manager) find(ctx context.Context, st Store, token string) (Record, TokenRow, error) {
	r, t, err := m.lookup(ctx, st, token)
	if err != nil {
		return Record{}, TokenRow{}, err
	}
	if err := errors.Join(wellFormedToken(&t), wellFormedRecord(&r)); err != nil {
		return Record{}, TokenRow{}, err
	}
	return r, t, nil
}

// family reads the family of subject. An unknown one, another subject's and an id
// no store can hold are errNoMatch alike; a malformed one is a store fault.
func (m *Manager) family(ctx context.Context, st Store, family, subject string) (Record, error) {
	if !storable(family) || !storable(subject) {
		return Record{}, errNoMatch
	}
	r, err := st.Get(ctx, family)
	if verdicts.Is(err, store.ErrNotFound) {
		return Record{}, errNoMatch
	}
	if err != nil {
		return Record{}, infra("read the family", err)
	}
	if r.Family != "" && r.Family != family || r.Subject != "" && r.Subject != subject {
		return Record{}, errNoMatch
	}
	if r.Family == "" || r.Subject == "" {
		return Record{}, malformed("family", "Family or Subject")
	}
	if err := wellFormedRecord(&r); err != nil {
		return Record{}, err
	}
	return r, nil
}

func malformed(what, field string) error {
	return fmt.Errorf("session: the store returned a %s with a missing or invalid %s", what, field)
}

// named reports whether p names a credential: an id, of a kind this release
// knows. A stored proof of another kind says nothing about the subject's
// credentials, so it is no reason to refuse the person.
func named(p *amr.Proof) bool {
	return p.Kind > amr.NoInput && p.Kind <= amr.OtherInput && len(p.ID) != 0
}

// wellFormedRecord judges the form of a record whose ids were compared. The
// error names the field, never its value.
func wellFormedRecord(r *Record) error {
	_, stamped := digestOf(r.Fingerprint).KeyID()
	switch {
	case r.State != StatePending && r.State != StateActive && r.State != StateRevoked:
		return malformed("family", "State")
	case r.Generation == 0:
		return malformed("family", "Generation")
	case len(r.Methods) == 0:
		return malformed("family", "Methods")
	case len(r.Proofs) == 0 || slices.ContainsFunc(r.Proofs, func(p amr.Proof) bool { return !named(&p) }):
		return malformed("family", "Proofs")
	case !stamped:
		return malformed("family", "Fingerprint")
	case r.AuthTime.IsZero():
		return malformed("family", "AuthTime")
	case r.CreatedAt.IsZero():
		return malformed("family", "CreatedAt")
	case r.LastSeenAt.IsZero():
		return malformed("family", "LastSeenAt")
	case r.ExpiresAt.IsZero():
		return malformed("family", "ExpiresAt")
	}
	return nil
}

// wellFormedToken judges the form of a token row whose ids were compared.
func wellFormedToken(t *TokenRow) error {
	switch {
	case t.State != TokenCurrent && t.State != TokenPending && t.State != TokenRotated:
		return malformed("token", "State")
	case t.Generation == 0:
		return malformed("token", "Generation")
	case t.CreatedAt.IsZero():
		return malformed("token", "CreatedAt")
	case t.State == TokenRotated && t.RotatedAt.IsZero():
		return malformed("token", "RotatedAt")
	}
	return nil
}

// usable judges the state and both limits of a well-formed record. A session is
// valid until each limit, not at it.
func (m *Manager) usable(r *Record, now time.Time) audit.Reason {
	switch {
	case r.State != StateActive:
		return audit.ReasonNotActive
	case !now.Before(r.ExpiresAt):
		return audit.ReasonExpired
	case !now.Before(r.LastSeenAt.Add(m.cfg.Idle)):
		return audit.ReasonIdle
	}
	return audit.NoReason
}

// session returns r as the application may see it.
func (m *Manager) session(r *Record, a Attrs) Session {
	idleAt := r.LastSeenAt.Add(m.cfg.Idle)
	if r.ExpiresAt.Before(idleAt) {
		idleAt = r.ExpiresAt
	}
	return Session{
		Family: r.Family, Subject: r.Subject, Methods: slices.Clone(r.Methods), Proofs: cloneProofs(r.Proofs),
		AuthTime: r.AuthTime, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, IdleAt: idleAt,
		Generation: r.Generation, Attrs: a, FederatedStandIn: r.FederatedStandIn,
	}
}

// invalid records a refused request or refresh and returns its error.
func (m *Manager) invalid(ctx context.Context, family string, reason audit.Reason) error {
	return m.record(ctx, audit.SessionRefused{Family: family, Reason: reason}, fail(reason))
}

// refuse records a refused mint, re-authentication, restamp or ticket and
// returns its error.
func (m *Manager) refuse(ctx context.Context, family string, reason audit.Reason, code string) error {
	return m.record(ctx, audit.SessionRefused{Family: family, Reason: reason}, &RefusedError{Code: code, Reason: reason})
}

// record emits e and returns answer, joined by audit.ErrNotRecorded when e could
// not be recorded: a sink outage changes no answer.
func (m *Manager) record(ctx context.Context, e audit.Event, answer error) error {
	if err := audit.Record(ctx, m.cfg.Audit, e); err != nil {
		return errors.Join(answer, err)
	}
	return answer
}
