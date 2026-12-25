package challenge_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// base is the instant tests start at: far from the wall clock, with a remainder
// below the microsecond. start is what the library makes of it.
var (
	base  = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	start = base.Truncate(tick)
)

const (
	tick     = time.Microsecond
	ttl      = 10 * time.Minute
	stageTTL = 5 * time.Minute
	hardTTL  = 25 * time.Minute

	alice   = "account-1"
	bob     = "account-2"
	session = "family-1"
	other   = "family-2"
	action  = "email.change"

	codeSheet amr.Method = "recovery" // the application's recovery code
)

// The four budgets share no number, so one taken from the wrong class shows.
var (
	signInBudget    = challenge.Budget{PerChallenge: 5, PerSubject: 10, Window: 15 * time.Minute}
	federatedBudget = challenge.Budget{PerChallenge: 4, PerSubject: 8, Window: 20 * time.Minute}
	stepUpBudget    = challenge.Budget{PerChallenge: 3, PerSubject: 9, PerSession: 6, Window: 11 * time.Minute}
	recoveryBudget  = challenge.Budget{PerChallenge: 7, PerSubject: 12, Window: 30 * time.Minute}
)

func budgetOf(c challenge.Class) challenge.Budget {
	return map[challenge.Class]challenge.Budget{
		challenge.SignIn: signInBudget, challenge.FederatedSignIn: federatedBudget,
		challenge.StepUp: stepUpBudget, challenge.Recovery: recoveryBudget,
	}[c]
}

var classes = []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp, challenge.Recovery}

func random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

func keyOf(tb testing.TB, id string) keyring.Key {
	tb.Helper()
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(random(tb, 32)))}
}

// ringOf returns a ring whose first key is the active one.
func ringOf(tb testing.TB, keys ...keyring.Key) *keyring.Ring {
	tb.Helper()
	keys = slices.Clone(keys)
	for i := range keys {
		keys[i].State = keyring.VerifyOnly
	}
	keys[0].State = keyring.Active
	r, err := keyring.New(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

// policy classes the recovery code as class; Unknown is a method that is
// recorded and counts for nothing.
func policy(class amr.Class) amr.Policy {
	return amr.Standard().With(codeSheet, amr.Factor{Class: class, Input: amr.RecoveryInput})
}

// config is a complete configuration, for a test to change one field of.
func config(tb testing.TB) challenge.Config {
	tb.Helper()
	return challenge.Config{
		Ring: ringOf(tb, keyOf(tb, "k1")), Audit: audit.Discard(), Policy: policy(amr.Unknown),
		TTL: ttl, StageTTL: stageTTL, HardTTL: hardTTL,
		SignIn: signInBudget, FederatedSignIn: federatedBudget, StepUp: stepUpBudget, Recovery: recoveryBudget,
	}
}

func newManager(tb testing.TB, cfg challenge.Config) *challenge.Manager {
	tb.Helper()
	m, err := challenge.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

// person is what one subject holds: a credential id of every kind. An empty one
// is not held.
type person struct {
	epoch                               uint64
	phrase, totp, key, sheet, federated []byte
	suspended                           []byte // one of the ids above
}

// newPerson holds a password, an authenticator, a passkey, a recovery sheet and
// a federated link.
func newPerson(tb testing.TB) *person {
	tb.Helper()
	return &person{
		epoch: 1, phrase: amr.PasswordVersion(3), totp: random(tb, 16), key: random(tb, 24),
		sheet: random(tb, 16), federated: random(tb, 16),
	}
}

func (p *person) state() amr.CredentialState {
	held := func(id []byte) amr.Inputs {
		switch {
		case len(id) == 0:
			return amr.NoneHeld()
		case bytes.Equal(id, p.suspended):
			return amr.NoneHeld().Suspend(id)
		}
		return amr.Held(id)
	}
	return amr.CredentialState{
		Epoch: p.epoch, Password: held(p.phrase), TOTP: held(p.totp), Passkeys: held(p.key),
		Recovery: held(p.sheet), Federated: held(p.federated), Other: amr.NotOffered(),
	}
}

func proven(kind amr.InputKind, id []byte, methods ...amr.Method) challenge.Proven {
	return challenge.Proven{Methods: methods, Proof: amr.Proof{Kind: kind, ID: id}}
}

func (p *person) known() challenge.Proven    { return proven(amr.PasswordInput, p.phrase, amr.PWD) }
func (p *person) code() challenge.Proven     { return proven(amr.TOTPInput, p.totp, amr.OTP) }
func (p *person) presence() challenge.Proven { return proven(amr.PasskeyInput, p.key, amr.HWK) }
func (p *person) passkey() challenge.Proven {
	return proven(amr.PasskeyInput, p.key, amr.HWK, amr.MFA)
}
func (p *person) sheetCode() challenge.Proven { return proven(amr.RecoveryInput, p.sheet, codeSheet) }
func (p *person) fed() challenge.Proven       { return proven(amr.FederatedInput, p.federated, amr.FED) }

// call is one call of the store, its arguments copied.
type call struct {
	method string
	arg    any // what the method was given beside ctx and now
	now    time.Time
	ctxErr error
}

type consumeArgs struct {
	ID     string
	Token  keyring.Digest
	Refund []challenge.Receipt
}

// spy keeps what a Manager asks of its store. A hook runs once.
type spy struct {
	challenge.Store
	mu        sync.Mutex
	calls     []call
	before    map[string]func()
	after     map[string]func()
	fail      map[string]error // answered without calling the store
	failAfter map[string]error // answered after the store has written
	find      func(challenge.Record) challenge.Record
	spend     func(challenge.SpendResult) challenge.SpendResult // of Spend and Charge
}

func (s *spy) begin(ctx context.Context, method string, arg any, now time.Time) error {
	s.mu.Lock()
	s.calls = append(s.calls, call{method: method, arg: deepCopy(arg), now: now, ctxErr: ctx.Err()})
	hook, err := s.before[method], s.fail[method]
	delete(s.before, method)
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (s *spy) end(method string) error {
	s.mu.Lock()
	hook, err := s.after[method], s.failAfter[method]
	delete(s.after, method)
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func spied[T any](ctx context.Context, s *spy, method string, arg any, now time.Time, run func() (T, error)) (T, error) {
	if err := s.begin(ctx, method, arg, now); err != nil {
		var zero T
		return zero, err
	}
	got, err := run()
	if lost := s.end(method); lost != nil {
		return got, lost // a result beside an error: the caller must not use it
	}
	return got, err
}

func (s *spy) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	_, err := spied(ctx, s, "Create", r, now, func() (bool, error) { return true, s.Store.Create(ctx, r, now) })
	return err
}

func (s *spy) Find(ctx context.Context, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	return spied(ctx, s, "Find", handles, now, func() (challenge.Record, error) {
		r, err := s.Store.Find(ctx, handles, now)
		if s.find != nil && err == nil {
			r = s.find(r)
		}
		return r, err
	})
}

func (s *spy) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	return spied(ctx, s, "Spend", r, now, func() (challenge.SpendResult, error) {
		res, err := s.Store.Spend(ctx, r, now)
		if s.spend != nil {
			res = s.spend(res)
		}
		return res, err
	})
}

func (s *spy) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	return spied(ctx, s, "Advance", a, now, func() (bool, error) { return s.Store.Advance(ctx, a, now) })
}

func (s *spy) Consume(ctx context.Context, id string, handle keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	return spied(ctx, s, "Consume", consumeArgs{id, handle, refund}, now, func() (bool, error) {
		return s.Store.Consume(ctx, id, handle, refund, now)
	})
}

func (s *spy) Charge(ctx context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	return spied(ctx, s, "Charge", charges, now, func() (challenge.SpendResult, error) {
		res, err := s.Store.Charge(ctx, charges, now)
		if s.spend != nil {
			res = s.spend(res)
		}
		return res, err
	})
}

func (s *spy) Refund(ctx context.Context, receipts []challenge.Receipt, now time.Time) error {
	_, err := spied(ctx, s, "Refund", receipts, now, func() (bool, error) { return true, s.Store.Refund(ctx, receipts, now) })
	return err
}

func (s *spy) Discard(ctx context.Context, subject string, now time.Time) error {
	_, err := spied(ctx, s, "Discard", subject, now, func() (bool, error) { return true, s.Store.Discard(ctx, subject, now) })
	return err
}

// take returns the calls since the last take.
func (s *spy) take() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

func names(calls []call) string {
	out := make([]string, len(calls))
	for i := range calls {
		out[i] = calls[i].method
	}
	return strings.Join(out, " ")
}

// deepCopy copies the slices inside v, so a later write shows as one.
func deepCopy(v any) any {
	src := reflect.ValueOf(v)
	dst := reflect.New(src.Type()).Elem()
	copyInto(dst, src)
	return dst.Interface()
}

func copyInto(dst, src reflect.Value) {
	switch {
	case src.Kind() == reflect.Slice && !src.IsNil():
		dst.Set(reflect.MakeSlice(src.Type(), src.Len(), src.Len()))
		for i := range src.Len() {
			copyInto(dst.Index(i), src.Index(i))
		}
	case src.Kind() == reflect.Struct && src.Type() != reflect.TypeFor[time.Time]():
		for i := range src.NumField() {
			copyInto(dst.Field(i), src.Field(i))
		}
	default:
		dst.Set(src)
	}
}

// recorder keeps the events of a Manager.
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
	ctxs   []context.Context //nolint:containedctx // what the logger was given is what the test reads
	fail   error             // answered to every event while set
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events, r.ctxs = append(r.events, e), append(r.ctxs, ctx)
	return r.fail
}

func (r *recorder) take() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	events := r.events
	r.events = nil
	return events
}

// world is a Manager over a memory store that is watched.
type world struct {
	testing.TB
	ctx    context.Context //nolint:containedctx // the test's own
	m      *challenge.Manager
	st     *spy
	log    *recorder
	ring   *keyring.Ring
	cfg    challenge.Config
	now    time.Time
	of     string // the session of request and oneShot
	people map[string]*person

	// What ready leaves behind.
	liveHandle  keyring.Secret
	liveAttempt challenge.Attempt
	liveOneShot challenge.OneShot
}

func newWorld(tb testing.TB, edits ...func(*challenge.Config)) *world {
	tb.Helper()
	w := &world{TB: tb, ctx: tb.Context(), log: &recorder{}, now: base, of: session, people: map[string]*person{}}
	w.cfg = config(tb)
	w.cfg.Audit = w.log
	for _, edit := range edits {
		edit(&w.cfg)
	}
	w.ring = w.cfg.Ring
	w.m = newManager(tb, w.cfg)
	w.st = &spy{
		Store: challengetest.NewMemoryStore(), before: map[string]func(){}, after: map[string]func(){},
		fail: map[string]error{}, failAfter: map[string]error{},
	}
	return w
}

// possession classes the recovery code as a possession factor.
func possession(cfg *challenge.Config) { cfg.Policy = policy(amr.Possession) }

func (w *world) person(subject string) *person {
	if w.people[subject] == nil {
		w.people[subject] = newPerson(w)
	}
	return w.people[subject]
}

// request opens a challenge of class for subject after an ordinary first proof.
func (w *world) request(subject string, class challenge.Class) challenge.StartRequest {
	p := w.person(subject)
	switch class {
	case challenge.StepUp:
		return challenge.StartRequest{Subject: subject, Class: class, Action: action, Session: w.of}
	case challenge.FederatedSignIn:
		return challenge.StartRequest{Subject: subject, Class: class, Proven: []challenge.Proven{p.fed()}, Since: "since-1"}
	default:
		return challenge.StartRequest{Subject: subject, Class: class, Proven: []challenge.Proven{p.known()}, Since: "since-1"}
	}
}

func (w *world) startWith(req challenge.StartRequest) challenge.Handoff {
	w.Helper()
	h, err := w.m.Start(w.ctx, w.st, req, w.now)
	if err != nil {
		w.Fatalf("Start of %v: %v", req.Class, err)
	}
	return h
}

func (w *world) start(subject string, class challenge.Class) challenge.Handoff {
	w.Helper()
	return w.startWith(w.request(subject, class))
}

// startRecovery returns the token of a recovery exchange at stage "mailed".
func (w *world) startRecovery(subject string) challenge.Handoff {
	w.Helper()
	h := w.start(subject, challenge.SignIn)
	a := w.openRecovery(h.Token, challenge.ExpectSignIn())
	code := w.person(subject).sheetCode()
	return w.advance(a, challenge.Step{Proven: &code, Stage: "mailed"})
}

// begin returns the token of a fresh challenge of any class and what its
// endpoint expects.
func (w *world) begin(subject string, class challenge.Class) (challenge.Handoff, challenge.Expect) {
	w.Helper()
	switch class {
	case challenge.Recovery:
		return w.startRecovery(subject), challenge.ExpectSignIn().At("mailed")
	case challenge.StepUp:
		return w.start(subject, class), challenge.ExpectStepUp(action, session)
	default:
		return w.start(subject, class), challenge.ExpectSignIn()
	}
}

// spend opens a challenge through the call that serves its class.
func (w *world) spend(class challenge.Class, handle keyring.Secret, e challenge.Expect) (challenge.Attempt, error) {
	if class == challenge.Recovery {
		return w.m.OpenRecovery(w.ctx, w.st, handle, e, w.now)
	}
	return w.m.Open(w.ctx, w.st, handle, e, w.now)
}

func (w *world) open(handle keyring.Secret, e challenge.Expect) challenge.Attempt {
	w.Helper()
	a, err := w.m.Open(w.ctx, w.st, handle, e, w.now)
	if err != nil {
		w.Fatalf("Open: %v", err)
	}
	return a
}

func (w *world) openRecovery(handle keyring.Secret, e challenge.Expect) challenge.Attempt {
	w.Helper()
	a, err := w.m.OpenRecovery(w.ctx, w.st, handle, e, w.now)
	if err != nil {
		w.Fatalf("OpenRecovery: %v", err)
	}
	return a
}

func (w *world) advance(a challenge.Attempt, s challenge.Step) challenge.Handoff {
	w.Helper()
	h, err := w.m.Advance(w.ctx, w.st, a, s, w.now)
	if err != nil {
		w.Fatalf("Advance: %v", err)
	}
	return h
}

func (w *world) complete(a challenge.Attempt, p *challenge.Proven) (challenge.Completion, error) {
	return w.m.Complete(w.ctx, w.st, w.person(a.Record().Subject).state(), a, p, w.now)
}

func (w *world) oneShot(subject string) challenge.OneShotRequest {
	return challenge.OneShotRequest{Subject: subject, Session: w.of, Action: action, Since: "since-1"}
}

func whole(subject string, class challenge.Class) challenge.Counter {
	return challenge.Counter{Subject: subject, Class: class}
}

func perSession(subject, session string) challenge.Counter {
	return challenge.Counter{Subject: subject, Class: challenge.StepUp, Session: session}
}

// used returns how many attempts of c count at the present instant, and the end
// of its window. A charge with limit n is refused as locked, and takes nothing,
// while at least n attempts count in an open window; the one that is taken to
// find the count goes back.
func (w *world) used(c challenge.Counter) (int, time.Time) {
	w.Helper()
	var ends time.Time
	for n := range 200 {
		res, err := w.st.Store.Charge(w.ctx, []challenge.Charge{{Counter: c, Limit: n, Window: time.Hour}}, w.now)
		switch {
		case err != nil:
			w.Fatal(err)
		case res.Outcome == challenge.OutcomeLocked:
			ends = res.RetryAt
		case res.Outcome == challenge.OutcomeSpent:
			if err := w.st.Store.Refund(w.ctx, res.Receipts, w.now); err != nil {
				w.Fatal(err)
			}
			return n - 1, ends
		default: // no window is open
			return 0, time.Time{}
		}
	}
	w.Fatalf("%v holds 200 attempts", c)
	return 0, ends
}

func (w *world) wantUsed(c challenge.Counter, want int) {
	w.Helper()
	if got, _ := w.used(c); got != want {
		w.Errorf("%v counts %d attempts, want %d", c, got, want)
	}
}

// fill takes n attempts from a counter, at the instant the library passes.
func (w *world) fill(c challenge.Counter, n int, window time.Duration) {
	w.Helper()
	for range n {
		res, err := w.st.Store.Charge(w.ctx, []challenge.Charge{{Counter: c, Limit: n, Window: window}}, w.now.Truncate(tick))
		if err != nil || res.Outcome != challenge.OutcomeSpent {
			w.Fatalf("filling %v: %v, %v", c, res.Outcome, err)
		}
	}
}

// stored returns the live record under token.
func (w *world) stored(handle keyring.Secret) (challenge.Record, bool) {
	w.Helper()
	digests, err := w.ring.Candidates("challenge.token", []byte(handle.Reveal()))
	if err != nil {
		w.Fatal(err)
	}
	r, err := w.st.Store.Find(w.ctx, digests, w.now)
	if errors.Is(err, store.ErrNotFound) {
		return challenge.Record{}, false
	}
	if err != nil {
		w.Fatal(err)
	}
	return r, true
}

func (w *world) attempts(handle keyring.Secret) int {
	w.Helper()
	r, ok := w.stored(handle)
	if !ok {
		w.Fatal("no live challenge under the token")
	}
	return r.Attempts
}

// snapshot is everything of the subjects a test uses that the store holds: the
// counters, and every record a digest was written for.
func (w *world) snapshot(handles ...keyring.Secret) string {
	w.Helper()
	var b strings.Builder
	for _, subject := range []string{alice, bob} {
		for _, class := range classes {
			for _, s := range []string{"", session, other} {
				n, ends := w.used(challenge.Counter{Subject: subject, Class: class, Session: s})
				fmt.Fprintf(&b, "%s/%v/%s %d %v\n", subject, class, s, n, ends)
			}
		}
	}
	for _, handle := range handles {
		r, ok := w.stored(handle)
		fmt.Fprintf(&b, "%v %+v\n", ok, r)
	}
	return b.String()
}

var sentinels = []error{
	challenge.ErrInvalidChallenge, challenge.ErrLocked, challenge.ErrProofRequired,
	audit.ErrNotRecorded, store.ErrNotFound, store.ErrDuplicate,
}

// wantOnly requires err to match want and no other sentinel of this package, of
// store or of audit; a nil want means none.
func wantOnly(tb testing.TB, err error, want ...error) {
	tb.Helper()
	if err == nil {
		tb.Fatalf("no error, want %v", want)
	}
	for _, sentinel := range sentinels {
		if got := errors.Is(err, sentinel); got != slices.Contains(want, sentinel) {
			tb.Errorf("error %q: matches %q is %v", err, sentinel, got)
		}
	}
}

func isZero(v any) bool { return v == nil || reflect.ValueOf(v).IsZero() }

// refusal requires one event, a ChallengeRefused with reason, and returns it.
func (w *world) refusal(reason audit.Reason) audit.ChallengeRefused {
	w.Helper()
	events := w.log.take()
	if len(events) != 1 {
		w.Fatalf("%d events %+v, want one refusal", len(events), events)
	}
	e, ok := events[0].(audit.ChallengeRefused)
	if !ok || e.Reason != reason {
		w.Errorf("event %+v, want a refusal for %q", events[0], reason)
	}
	return e
}

func (w *world) quiet() {
	w.Helper()
	w.log.take()
	w.st.take()
}

func (w *world) wantInvalid(err error, reason audit.Reason) audit.ChallengeRefused {
	w.Helper()
	wantOnly(w, err, challenge.ErrInvalidChallenge)
	return w.refusal(reason)
}

func (w *world) wantProofRequired(err error) {
	w.Helper()
	wantOnly(w, err, challenge.ErrProofRequired)
	w.refusal(audit.ReasonFactorRequired)
}

func (w *world) wantLocked(err error, subject string, class challenge.Class, retryAt time.Time) {
	w.Helper()
	wantOnly(w, err, challenge.ErrLocked)
	var locked *challenge.LockedError
	if !errors.As(err, &locked) {
		w.Fatalf("error %v is no *LockedError", err)
	}
	if locked.Subject != subject || locked.Class != class || !locked.RetryAt.Equal(retryAt) {
		w.Errorf("locked %+v, want %s, %v, %v", *locked, subject, class, retryAt)
	}
	if e := w.refusal(audit.ReasonLocked); e.Subject != subject || e.Class != class.String() {
		w.Errorf("event %+v, want %s, %v", e, subject, class)
	}
}

// wantPlain requires an error that is no answer: no sentinel and no event.
func (w *world) wantPlain(err error) {
	w.Helper()
	wantOnly(w, err)
	if events := w.log.take(); len(events) != 0 {
		w.Errorf("events %+v, want none", events)
	}
}

// wantUntouched is wantPlain without a call of the store.
func (w *world) wantUntouched(err error) {
	w.Helper()
	w.wantPlain(err)
	if calls := w.st.take(); len(calls) != 0 {
		w.Errorf("the store was called: %s", names(calls))
	}
}
