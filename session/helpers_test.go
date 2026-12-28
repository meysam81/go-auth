package session_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	tick     = time.Microsecond
	lifetime = 24 * time.Hour
	idle     = 2 * time.Hour
	deadline = 5 * time.Second
	visit    = 10 * time.Minute
	grace    = 10 * time.Second
	skew     = 2 * time.Second
)

// base is the instant the tests count from, far from the wall clock and with a
// remainder below the microsecond.
var base = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)

// exact is what a store keeps of base.
var exact = base.Truncate(tick)

func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func randomID(t testing.TB, prefix string) string {
	t.Helper()
	return prefix + base64.RawURLEncoding.EncodeToString(randomBytes(t, 12))
}

func newKey(t testing.TB, id string, state keyring.State) keyring.Key {
	t.Helper()
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(randomBytes(t, 32))), State: state}
}

func newRing(t testing.TB, keys ...keyring.Key) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The names under which the calls to what is not a store are journaled.
const (
	read  = "CredentialState"
	admit = "Admit"
	log   = "Log"
)

// writes are the store methods that change something.
var writes = []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "Purge", "SetAttrs"}

// call is one journaled call to a dependency of the manager.
type call struct {
	method   string
	now      time.Time
	args     []any
	deadline time.Duration // what the context left, 0 without a deadline
	value    any           // what the context carries of the caller
	ctxErr   error
	idle     bool // a Rotate whose outcome writes nothing
}

type mode int

const (
	before mode = iota + 1 // the call fails and does nothing
	after                  // the call does its work and its answer is lost
	late                   // the call fails, and does its work when applyLate is called
	hangUp                 // the caller goes away inside the call
)

func (m mode) String() string {
	return []string{"", "FailsBefore", "FailsAfter", "FailsLate", "CallerHangsUp"}[m]
}

// tape journals every call the manager makes to a store, a reader, the account
// check and the logger, and injects hooks and faults into them.
type tape struct {
	mu     sync.Mutex
	calls  []call
	hooks  []*hook
	faults []*fault
	err    error // what an injected fault answers
	cancel context.CancelFunc
	late   []func()
}

type hook struct {
	method string
	skip   int // calls of the method to let pass
	done   bool
	post   bool // after the call and not before it
	run    func()
}

type fault struct {
	method string // "" counts every call
	skip   int
	mode   mode
	fired  bool
	err    error // nil for that of the tape
}

type ctxKey struct{}

var errInjected = errors.New("injected")

// on runs f once, before the n-th call (from 1) of method from now on.
func (tp *tape) on(method string, n int, f func()) {
	tp.hooks = append(tp.hooks, &hook{method: method, skip: n - 1, run: f})
}

// then runs f once, after the n-th call of method from now on.
func (tp *tape) then(method string, n int, f func()) {
	tp.hooks = append(tp.hooks, &hook{method: method, skip: n - 1, run: f, post: true})
}

// fail makes the n-th call of method from now on fail in mode m; "" counts
// every method.
func (tp *tape) fail(method string, n int, m mode) *fault {
	f := &fault{method: method, skip: n - 1, mode: m}
	tp.faults = append(tp.faults, f)
	return f
}

func (tp *tape) reset() {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.calls, tp.hooks, tp.faults, tp.late, tp.err = nil, nil, nil, nil, nil
}

func (tp *tape) applyLate() {
	for _, f := range tp.late {
		f()
	}
	tp.late = nil
}

// methods returns the names of the journaled calls, in order.
func (tp *tape) methods(only ...string) []string {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	out := []string{}
	for i := range tp.calls {
		if m := tp.calls[i].method; len(only) == 0 || slices.Contains(only, m) {
			out = append(out, m)
		}
	}
	return out
}

func (tp *tape) lastIsIdle(method string) {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for i := len(tp.calls) - 1; i >= 0; i-- {
		if tp.calls[i].method == method {
			tp.calls[i].idle = true
			return
		}
	}
}

// written returns the names of the calls that may have changed something.
func (tp *tape) written() []string {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	var out []string
	for i := range tp.calls {
		if c := &tp.calls[i]; slices.Contains(writes, c.method) && !c.idle {
			out = append(out, c.method)
		}
	}
	return out
}

func (tp *tape) of(method string) []call {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	var out []call
	for i := range tp.calls {
		if tp.calls[i].method == method {
			out = append(out, tp.calls[i])
		}
	}
	return out
}

// step journals one call and runs do, with what was injected around it.
func (tp *tape) step(ctx context.Context, method string, now time.Time, args []any, do func() error) error {
	c := call{method: method, now: now, args: args, value: ctx.Value(ctxKey{}), ctxErr: ctx.Err()}
	if at, ok := ctx.Deadline(); ok {
		c.deadline = time.Until(at)
	}
	tp.mu.Lock()
	tp.calls = append(tp.calls, c)
	var pre, post []func()
	for _, h := range tp.hooks {
		if h.method != method || h.done {
			continue
		}
		h.skip--
		if h.skip >= 0 {
			continue
		}
		h.done = true
		if h.post {
			post = append(post, h.run)
		} else {
			pre = append(pre, h.run)
		}
	}
	var m mode
	err := tp.err
	for _, f := range tp.faults {
		if f.fired || f.method != "" && f.method != method {
			continue
		}
		f.skip--
		if f.skip < 0 {
			f.fired, m = true, f.mode
			if f.err != nil {
				err = f.err
			}
		}
	}
	cancel := tp.cancel
	tp.mu.Unlock()
	if err == nil {
		err = errInjected
	}
	for _, f := range pre {
		f()
	}
	if m == hangUp {
		cancel()
	}
	// A database answers a canceled context with its error. The logger is given
	// one that cannot be canceled.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch m {
	case before:
		return err
	case late:
		tp.late = append(tp.late, func() {
			if do() != nil {
				return
			}
		})
		return err
	default:
	}
	if got := do(); got != nil {
		return got
	}
	for _, f := range post {
		f()
	}
	if m == after {
		return err
	}
	return nil
}

// spy is the memory store, journaled.
type spy struct {
	mem  *sessiontest.MemoryStore
	tape *tape
	// doctor, when set, edits what a read returns; row is nil for Get and List.
	doctor func(r *session.Record, row *session.TokenRow)
	// outcome, when set, is what Rotate answers without doing anything.
	outcome *session.RotateOutcome
	// replay, when set, edits the answer of a replay.
	replay func(r *session.RotateResult)
}

func (s *spy) edited(r *session.Record, row *session.TokenRow, err error) {
	if s.doctor != nil && err == nil {
		s.doctor(r, row)
	}
}

func (s *spy) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	return s.tape.step(ctx, "Create", now, []any{r, t}, func() error { return s.mem.Create(ctx, r, t, now) })
}

func (s *spy) Activate(ctx context.Context, a session.Activation, now time.Time) (ok bool, err error) {
	err = s.tape.step(ctx, "Activate", now, []any{a}, func() (e error) { ok, e = s.mem.Activate(ctx, a, now); return e })
	return ok && err == nil, err
}

func (s *spy) Get(ctx context.Context, family string) (r session.Record, err error) {
	err = s.tape.step(ctx, "Get", time.Time{}, []any{family}, func() (e error) { r, e = s.mem.Get(ctx, family); return e })
	s.edited(&r, nil, err)
	return r, err
}

func (s *spy) Lookup(ctx context.Context, digests []keyring.Digest) (r session.Record, t session.TokenRow, err error) {
	err = s.tape.step(ctx, "Lookup", time.Time{}, []any{digests}, func() (e error) { r, t, e = s.mem.Lookup(ctx, digests); return e })
	s.edited(&r, &t, err)
	return r, t, err
}

func (s *spy) Rekey(ctx context.Context, k session.Rekey, now time.Time) (ok bool, err error) {
	err = s.tape.step(ctx, "Rekey", now, []any{k}, func() (e error) { ok, e = s.mem.Rekey(ctx, k, now); return e })
	return ok && err == nil, err
}

func (s *spy) Revoke(ctx context.Context, subject, family string, now time.Time) (ok bool, err error) {
	err = s.tape.step(ctx, "Revoke", now, []any{subject, family}, func() (e error) { ok, e = s.mem.Revoke(ctx, subject, family, now); return e })
	return ok && err == nil, err
}

func (s *spy) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (n int, err error) {
	err = s.tape.step(ctx, "RevokeSubject", now, []any{subject, except}, func() (e error) { n, e = s.mem.RevokeSubject(ctx, subject, except, now); return e })
	return n, err
}

func (s *spy) Rotate(ctx context.Context, r session.Rotation, now time.Time) (got session.RotateResult, err error) {
	err = s.tape.step(ctx, "Rotate", now, []any{r}, func() (e error) {
		if s.outcome != nil {
			got.Outcome = *s.outcome
			return nil
		}
		got, e = s.mem.Rotate(ctx, r, now)
		return e
	})
	if err == nil && got.Outcome == session.RotateReplayed && s.replay != nil {
		s.replay(&got)
	}
	if err == nil && got.Outcome != session.RotateRotated && got.Outcome != session.RotateReuseDetected {
		s.tape.lastIsIdle("Rotate")
	}
	return got, err
}

func (s *spy) EraseSuccessors(ctx context.Context, before time.Time) (n int, err error) {
	err = s.tape.step(ctx, "EraseSuccessors", before, nil, func() (e error) { n, e = s.mem.EraseSuccessors(ctx, before); return e })
	return n, err
}

func (s *spy) Touch(ctx context.Context, family string, seen time.Time) error {
	return s.tape.step(ctx, "Touch", seen, []any{family}, func() error { return s.mem.Touch(ctx, family, seen) })
}

func (s *spy) List(ctx context.Context, subject string, now time.Time) (out []session.Record, err error) {
	err = s.tape.step(ctx, "List", now, []any{subject}, func() (e error) { out, e = s.mem.List(ctx, subject, now); return e })
	for i := range out {
		s.edited(&out[i], nil, err)
	}
	return out, err
}

func (s *spy) Purge(ctx context.Context, subject string, now time.Time) error {
	return s.tape.step(ctx, "Purge", now, []any{subject}, func() error { return s.mem.Purge(ctx, subject, now) })
}

func (s *spy) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (ok bool, err error) {
	err = s.tape.step(ctx, "SetAttrs", now, []any{family, rev, sealed, version}, func() (e error) {
		ok, e = s.mem.SetAttrs(ctx, family, rev, sealed, version, now)
		return e
	})
	return ok && err == nil, err
}

// creds is what each subject holds.
type creds struct {
	tape  *tape
	mu    sync.Mutex
	state map[string]amr.CredentialState
	// answer, when set, replaces what the n-th reading (from 1) returns.
	answer func(n int, s amr.CredentialState) (amr.CredentialState, error)
	n      int
}

func (c *creds) CredentialState(ctx context.Context, subject string) (s amr.CredentialState, err error) {
	err = c.tape.step(ctx, read, time.Time{}, []any{subject}, func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		s = c.state[subject]
		c.n++
		if c.answer != nil {
			var e error
			s, e = c.answer(c.n, s)
			return e
		}
		return nil
	})
	return s, err
}

func (c *creds) of(subject string) amr.CredentialState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state[subject]
}

// hold sets what subject holds, epoch included.
func (c *creds) hold(subject string, s amr.CredentialState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state[subject] = s
}

// change is a credential change as an application must make it: it raises the
// epoch by one.
func (c *creds) change(subject string, edit func(*amr.CredentialState)) {
	s := c.of(subject)
	edit(&s)
	s.Epoch++
	c.hold(subject, s)
}

// admitter is the account check. It admits unless answer says otherwise.
type admitter struct {
	tape   *tape
	answer func(n int, r session.AdmitRequest) (session.Admission, error)
	asked  []session.AdmitRequest
}

func (a *admitter) Admit(ctx context.Context, r session.AdmitRequest) (got session.Admission, err error) {
	kept := r
	kept.Methods, kept.Proofs = slices.Clone(r.Methods), cloneProofs(r.Proofs)
	err = a.tape.step(ctx, admit, time.Time{}, nil, func() error {
		a.asked = append(a.asked, kept)
		got = session.Admission{Verdict: session.VerdictAdmit}
		if a.answer != nil {
			var e error
			got, e = a.answer(len(a.asked), r)
			return e
		}
		return nil
	})
	// A callback that edits what it was given changes nothing.
	for i := range r.Methods {
		r.Methods[i] = "edited"
	}
	for i := range r.Proofs {
		r.Proofs[i] = amr.Proof{}
	}
	return got, err
}

func cloneProofs(proofs []amr.Proof) []amr.Proof {
	out := make([]amr.Proof, len(proofs))
	for i, p := range proofs {
		out[i] = amr.Proof{Kind: p.Kind, ID: bytes.Clone(p.ID)}
	}
	return out
}

// recorder keeps the events.
type recorder struct {
	tape   *tape
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	return r.tape.step(ctx, log, time.Time{}, []any{e}, func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.events = append(r.events, e)
		return nil
	})
}

func (r *recorder) take() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

// world is a manager over a memory store, with everything around it journaled.
type world struct {
	testing.TB
	ctx     context.Context
	cfg     session.Config
	ring    *keyring.Ring
	tape    *tape
	st      *spy
	creds   *creds
	admit   *admitter
	log     *recorder
	m       *session.Manager
	subject string
	pwd     []byte // the password version the subject proves
}

func newWorld(t testing.TB, edits ...func(*session.Config)) *world {
	t.Helper()
	w := &world{TB: t, tape: &tape{}, subject: randomID(t, "user-"), pwd: amr.PasswordVersion(3)}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "caller"))
	t.Cleanup(cancel)
	w.ctx, w.tape.cancel = ctx, cancel
	w.ring = newRing(t, newKey(t, "k1", keyring.Active))
	w.st = &spy{mem: sessiontest.NewMemoryStore(), tape: w.tape}
	w.creds = &creds{tape: w.tape, state: make(map[string]amr.CredentialState)}
	w.creds.hold(w.subject, passwordOnly(w.pwd))
	w.admit = &admitter{tape: w.tape}
	w.log = &recorder{tape: w.tape}
	w.cfg = session.Config{
		Ring: w.ring, Audit: w.log, Policy: amr.Standard(),
		Lifetime: lifetime, Idle: idle, Deadline: deadline, TouchEvery: visit,
		Revocation: session.LiveSessions(0), Rotation: session.Rotating(grace, skew, 1000), Reads: session.ReadYourWrites,
	}
	for _, edit := range edits {
		edit(&w.cfg)
	}
	w.m = w.manager(w.cfg)
	return w
}

func (w *world) manager(cfg session.Config) *session.Manager {
	w.Helper()
	m, err := session.New(cfg)
	if err != nil {
		w.Fatal(err)
	}
	return m
}

func passwordOnly(version []byte) amr.CredentialState {
	return amr.CredentialState{
		Epoch: 7, Password: amr.Held(version), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NoneHeld(), Other: amr.NotOffered(),
	}
}

func noRotation(c *session.Config) { c.Rotation = session.NoRotation() }
func noGrace(c *session.Config)    { c.Rotation = session.Rotating(session.NoGrace, skew, 1000) }
func noTouch(c *session.Config)    { c.TouchEvery = session.NoTouch }

// since is the fingerprint of what the subject holds now.
func (w *world) since() amr.Fingerprint {
	w.Helper()
	quiet := &creds{tape: &tape{}, state: map[string]amr.CredentialState{w.subject: w.creds.of(w.subject)}}
	f, err := w.m.Fingerprint(w.ctx, quiet, w.subject)
	if err != nil {
		w.Fatal(err)
	}
	return f
}

// signIn returns the request of a password sign-in.
func (w *world) signIn(edits ...func(*session.MintRequest)) session.MintRequest {
	w.Helper()
	req := session.MintRequest{
		Subject: w.subject, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: w.pwd}},
		Since: w.since(), AuthTime: base.Add(-time.Second), Phase: session.PhaseSignIn,
	}
	for _, edit := range edits {
		edit(&req)
	}
	return req
}

func (w *world) tryMint(req session.MintRequest, now time.Time) (session.Issued, error) {
	w.Helper()
	return w.m.Mint(w.ctx, w.st, w.creds, w.admit, req, now)
}

// mint signs the subject in at base and forgets what it took.
func (w *world) mint(edits ...func(*session.MintRequest)) session.Issued {
	w.Helper()
	return w.mintAt(base, edits...)
}

func (w *world) mintAt(now time.Time, edits ...func(*session.MintRequest)) session.Issued {
	w.Helper()
	dated := func(r *session.MintRequest) { r.AuthTime = now.Add(-time.Second) }
	got, err := w.tryMint(w.signIn(append([]func(*session.MintRequest){dated}, edits...)...), now)
	if err != nil {
		w.Fatalf("mint: %v", err)
	}
	w.forget()
	return got
}

// forget clears the journal, the events and the requests of the account check.
func (w *world) forget() {
	w.tape.reset()
	w.log.take()
	w.admit.asked, w.creds.n = nil, 0
}

func (w *world) verify(token keyring.Secret, now time.Time) (session.Session, error) {
	return w.m.Verify(w.ctx, w.st, w.creds, token, now)
}

func (w *world) verifyFamily(family string, now time.Time) (session.Session, error) {
	return w.m.VerifyFamily(w.ctx, w.st, w.creds, family, w.subject, now)
}

func (w *world) tryRefresh(token keyring.Secret, now time.Time) (session.Issued, error) {
	return w.m.Refresh(w.ctx, w.st, w.creds, w.admit, token, now)
}

func (w *world) refresh(token keyring.Secret, now time.Time) session.Issued {
	w.Helper()
	got, err := w.tryRefresh(token, now)
	if err != nil {
		w.Fatalf("refresh: %v", err)
	}
	w.forget()
	return got
}

// stepUp returns the request that repeats the proofs of s, made now.
func (w *world) stepUp(s session.Session, now time.Time) session.ReauthRequest {
	w.Helper()
	return session.ReauthRequest{
		Family: s.Family, Subject: s.Subject, Methods: slices.Clone(s.Methods), Proofs: cloneProofs(s.Proofs),
		Since: w.since(), AuthTime: now,
	}
}

func (w *world) reauth(req session.ReauthRequest, now time.Time) (session.Issued, error) {
	return w.m.Reauthenticate(w.ctx, w.st, w.creds, w.admit, req, now)
}

func (w *world) restamp(req session.RestampRequest, now time.Time) (session.Issued, error) {
	return w.m.Restamp(w.ctx, w.st, w.creds, w.admit, req, now)
}

// record reads the family past the journal.
func (w *world) record(family string) session.Record {
	w.Helper()
	r, err := w.st.mem.Get(context.Background(), family)
	if err != nil {
		w.Fatalf("the family is gone: %v", err)
	}
	return r
}

// row reads the token row of token past the journal; ok is false when there is
// none.
func (w *world) row(token keyring.Secret) (row session.TokenRow, ok bool) {
	w.Helper()
	digests, err := w.ring.Candidates("session.token", []byte(token.Reveal()))
	if err != nil {
		w.Fatal(err)
	}
	_, row, err = w.st.mem.Lookup(context.Background(), digests)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		w.Fatal(err)
	}
	return row, err == nil
}

func (w *world) requireState(why, family string, want session.State) {
	w.Helper()
	if got := w.record(family).State; got != want {
		w.Fatalf("%s: the family is in state %d, want %d", why, got, want)
	}
}

// requireNoWrite requires that no call that writes was made since the journal
// was cleared.
func (w *world) requireNoWrite(why string) {
	w.Helper()
	if got := w.tape.written(); len(got) != 0 {
		w.Fatalf("%s: the store was written: %v", why, got)
	}
}

func (w *world) requireCalls(why string, want ...string) {
	w.Helper()
	if got := w.tape.methods(); !slices.Equal(got, want) {
		w.Fatalf("%s: calls\n got %v\nwant %v", why, got, want)
	}
}

// requireRefusal requires that err matches sentinel and no other, carries
// reason, and that one refusal with it was recorded for family, which is taken
// from the events.
func (w *world) requireRefusal(why string, err, sentinel error, reason audit.Reason, family string) {
	w.Helper()
	requireOnly(w, why, err, sentinel)
	requireReason(w, why, err, reason)
	want := audit.SessionRefused{Family: family, Reason: reason}
	events := w.log.take()
	if n := len(events); n == 0 || events[n-1] != audit.Event(want) {
		w.Fatalf("%s: events %+v, want the last to be %+v", why, events, want)
	}
	if n := count[audit.SessionRefused](events); n != 1 {
		w.Fatalf("%s: %d refusals recorded, want 1", why, n)
	}
}

func count[E audit.Event](events []audit.Event) int {
	n := 0
	for _, e := range events {
		if _, ok := e.(E); ok {
			n++
		}
	}
	return n
}

func requireReason(t testing.TB, why string, err error, reason audit.Reason) {
	t.Helper()
	var refused *session.RefusedError
	if errors.As(err, &refused) {
		if refused.Reason != reason {
			t.Fatalf("%s: reason %q, want %q", why, refused.Reason, reason)
		}
		return
	}
	if !strings.Contains(err.Error(), ": "+string(reason)) {
		t.Fatalf("%s: error %q, want reason %q", why, err, reason)
	}
}

// allSentinels are the errors a caller tells answers apart by.
var allSentinels = []error{
	session.ErrInvalidSession, session.ErrRefused, session.ErrRetry, session.ErrConflict, session.ErrPurged,
	store.ErrDuplicate, audit.ErrNotRecorded, keyring.ErrOpen,
}

// requireOnly requires that err matches each of want and no other sentinel.
func requireOnly(t testing.TB, why string, err error, want ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error, want one that matches %v", why, want)
	}
	for _, s := range allSentinels {
		if got, wanted := errors.Is(err, s), slices.Contains(want, s); got != wanted {
			t.Fatalf("%s: error %q matches %q: %v, want %v", why, err, s, got, wanted)
		}
	}
	var refused *session.RefusedError
	if got, wanted := errors.As(err, &refused), slices.Contains(want, session.ErrRefused); got != wanted {
		t.Fatalf("%s: error %q is a RefusedError: %v, want %v", why, err, got, wanted)
	}
}

// requireInfra requires an error that matches no sentinel.
func requireInfra(t testing.TB, why string, err error) {
	t.Helper()
	requireOnly(t, why, err)
}

// requireZero requires that nothing was handed out beside an error.
func requireZero(t testing.TB, why string, got session.Issued) {
	t.Helper()
	if !got.Token.IsZero() || fmt.Sprint(got) != fmt.Sprint(session.Issued{}) {
		t.Fatalf("%s: a value was returned beside the error: %+v", why, got)
	}
}

// keyIDOf returns the key a fingerprint names.
func keyIDOf(t testing.TB, f amr.Fingerprint) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(f))
	if err != nil {
		t.Fatal(err)
	}
	id, ok := keyring.Digest(raw).KeyID()
	if !ok {
		t.Fatal("the fingerprint is not a digest")
	}
	return id
}
