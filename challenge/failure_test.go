package challenge_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

var errDown = errors.New("database down")

// storeCalls are the store methods each call of a Manager reaches.
var storeCalls = map[string][]string{
	"Start": {"Create"}, "Peek": {"Find"}, "Open": {"Find", "Spend"}, "OpenRecovery": {"Find", "Spend"},
	"Recheck": {"Find"}, "Advance": {"Advance"}, "Complete": {"Consume"}, "SpendOneShot": {"Charge"},
	"CompleteOneShot": {"Refund"}, "Discard": {"Discard"},
}

// A store that fails in the middle of a ceremony grants nothing, whether it had
// written by then or not.
func TestStoreFailure_GrantsNothing(t *testing.T) {
	t.Parallel()
	for name, methods := range storeCalls {
		for _, method := range methods {
			for _, wrote := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s fails after its write %v", name, method, wrote), func(t *testing.T) {
					t.Parallel()
					w := newWorld(t)
					w.ready()
					if wrote {
						w.st.failAfter[method] = errDown // a good answer stands beside it
					} else {
						w.st.fail[method] = errDown
					}
					got, err := everyCall(w, w.m, w.st, w.now)[name]()
					w.wantPlain(err)
					if !isZero(got) {
						t.Errorf("a result beside the failure: %+v", got)
					}
					if !errors.Is(err, errDown) || !strings.HasPrefix(err.Error(), "challenge: ") {
						t.Errorf("error %q hides its cause or its package", err)
					}
					if calls := names(w.st.take()); !strings.HasSuffix(calls, method) {
						t.Errorf("calls %q went on after %s failed", calls, method)
					}
				})
			}
		}
	}
}

type wrapped struct{ cause error }

func (w wrapped) Error() string { return "wrapped: " + w.cause.Error() }
func (w wrapped) Unwrap() error { return w.cause }

func TestStoreFailure_MatchesNoSentinel(t *testing.T) {
	t.Parallel()
	ours := []error{challenge.ErrInvalidChallenge, challenge.ErrLocked, challenge.ErrProofRequired, audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen}
	causes := map[string]error{
		"not found": store.ErrNotFound, "canceled": context.Canceled,
		"locked error": &challenge.LockedError{Subject: alice, Class: challenge.SignIn},
	}
	for _, sentinel := range ours {
		causes[sentinel.Error()] = sentinel
		causes["wrapped "+sentinel.Error()] = wrapped{sentinel}
	}
	for call, methods := range storeCalls {
		for _, method := range methods {
			for name, cause := range causes {
				if method == "Find" && errors.Is(cause, store.ErrNotFound) {
					continue // the one answer Find may give
				}
				t.Run(call+"/"+method+"/"+name, func(t *testing.T) {
					t.Parallel()
					w := newWorld(t)
					w.ready()
					w.st.fail[method] = cause
					got, err := everyCall(w, w.m, w.st, w.now)[call]()
					if err == nil || !isZero(got) {
						t.Fatalf("%+v, %v", got, err)
					}
					for _, sentinel := range ours {
						if errors.Is(err, sentinel) {
							t.Errorf("error %q matches %q", err, sentinel)
						}
					}
					if !strings.Contains(err.Error(), cause.Error()) {
						t.Errorf("error %q does not say what failed", err)
					}
					flat := slices.ContainsFunc(ours, func(s error) bool { return errors.Is(cause, s) })
					if errors.Is(err, cause) == flat {
						t.Errorf("error %q: its cause is reachable: %v", err, !flat)
					}
					if events := w.log.take(); len(events) != 0 {
						t.Errorf("events %+v", events)
					}
				})
			}
		}
	}
}

// A commit whose acknowledgement is lost and the retry of the call that made it:
// the attempt goes back once.
func TestStoreFailure_ReceiptsAreNeverReturnedTwice(t *testing.T) {
	t.Parallel()
	for name, method := range map[string]string{"Advance": "Advance", "Complete": "Consume", "CompleteOneShot": "Refund"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.start(alice, challenge.StepUp)
			w.open(h.Token, challenge.ExpectStepUp(action, session))
			a := w.open(h.Token, challenge.ExpectStepUp(action, session))
			o := w.spendOneShot()
			code, key := w.person(alice).code(), w.person(alice).passkey()
			run := map[string]func() error{
				"Advance": func() error {
					_, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &code}, w.now)
					return err
				},
				"Complete":        func() error { _, err := w.complete(a, &key); return err },
				"CompleteOneShot": func() error { _, err := w.finish(o, key); return err },
			}[name]
			w.st.failAfter[method] = errDown
			w.quiet()
			w.wantPlain(run())
			w.wantUsed(whole(alice, challenge.StepUp), 2)
			delete(w.st.failAfter, method)
			for range 3 {
				w.wantInvalid(run(), audit.ReasonUsed)
			}
			w.wantUsed(whole(alice, challenge.StepUp), 2)
			w.wantUsed(perSession(alice, session), 2)
		})
	}
}

// brokenRecord is a record no Manager can have written.
type brokenRecord struct {
	name  string
	class challenge.Class
	edit  func(w *world, r *challenge.Record)
}

func brokenRecords() []brokenRecord {
	edit := func(f func(r *challenge.Record)) func(*world, *challenge.Record) {
		return func(_ *world, r *challenge.Record) { f(r) }
	}
	rows := []brokenRecord{
		{"no digest", challenge.SignIn, edit(func(r *challenge.Record) { r.Token = nil })},
		{"another digest", challenge.SignIn, func(w *world, r *challenge.Record) {
			d, err := w.ring.Digest("challenge.token", random(w, 43))
			if err != nil {
				w.Fatal(err)
			}
			r.Token = d
		}},
		{"digest of a dropped key", challenge.SignIn, edit(func(r *challenge.Record) {
			r.Token = slices.Concat([]byte{1, 2, 'k', '9'}, r.Token[4:])
		})},
		{"no id", challenge.SignIn, edit(func(r *challenge.Record) { r.ID = "" })},
		{"a short id", challenge.SignIn, edit(func(r *challenge.Record) { r.ID = r.ID[1:] })},
		{"a long id", challenge.SignIn, edit(func(r *challenge.Record) { r.ID += "A" })},
		{"class 0", challenge.SignIn, edit(func(r *challenge.Record) { r.Class = challenge.ClassUnset })},
		{"class 5", challenge.SignIn, edit(func(r *challenge.Record) { r.Class = 5 })},
		{"class 255", challenge.SignIn, edit(func(r *challenge.Record) { r.Class = 255 })},
		{"a negative count", challenge.SignIn, edit(func(r *challenge.Record) { r.Attempts = -1 })},
		{"step-up without an action", challenge.StepUp, edit(func(r *challenge.Record) { r.Action = "" })},
		{"step-up without a session", challenge.StepUp, edit(func(r *challenge.Record) { r.Session = "" })},
	}
	for name, subject := range unstorable() {
		rows = append(rows, brokenRecord{"subject " + name, challenge.SignIn, edit(func(r *challenge.Record) { r.Subject = subject })})
	}
	for _, class := range classes {
		rows = append(rows,
			brokenRecord{"never created", class, edit(func(r *challenge.Record) { r.CreatedAt = time.Time{} })},
			brokenRecord{"no expiry", class, edit(func(r *challenge.Record) { r.ExpiresAt = time.Time{} })},
			brokenRecord{"no hard expiry", class, edit(func(r *challenge.Record) { r.HardExpiresAt = time.Time{} })},
			brokenRecord{"expired now", class, func(w *world, r *challenge.Record) { r.ExpiresAt = w.now.Truncate(tick) }},
			brokenRecord{"past the hard expiry", class, edit(func(r *challenge.Record) { r.ExpiresAt = r.HardExpiresAt.Add(tick) })})
		if class == challenge.StepUp {
			continue
		}
		rows = append(rows,
			brokenRecord{"an action", class, edit(func(r *challenge.Record) { r.Action = action })},
			brokenRecord{"a session", class, edit(func(r *challenge.Record) { r.Session = session })},
			brokenRecord{"no Since", class, edit(func(r *challenge.Record) { r.Since = "" })},
			brokenRecord{"no method", class, edit(func(r *challenge.Record) { r.Methods = nil })},
			brokenRecord{"no proof", class, edit(func(r *challenge.Record) { r.Proofs = nil })})
	}
	// A kind that this release does not know was written by a later one, or by
	// nobody: passed over, it would leave a proof that no rule judges.
	for _, class := range classes {
		for name, proof := range map[string]amr.Proof{
			"of no kind":          {ID: []byte("a")},
			"of the kind 7":       {Kind: amr.OtherInput + 1, ID: []byte("a")},
			"of the kind 255":     {Kind: 255, ID: []byte("a")},
			"that names no input": {Kind: amr.PasswordInput},
		} {
			rows = append(rows, brokenRecord{"a proof " + name, class, edit(func(r *challenge.Record) { r.Proofs = append(r.Proofs, proof) })})
		}
	}
	return rows
}

// A record that breaks the contract is a fault of the store: it opens nothing,
// and it is no refusal of the person, whose challenge may be good.
func TestStoreAnswer_MalformedRecordIsAFault(t *testing.T) {
	t.Parallel()
	for _, tc := range brokenRecords() {
		t.Run(tc.class.String()+" "+tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h, e := w.begin(alice, tc.class)
			a, err := w.spend(tc.class, h.Token, e)
			if err != nil {
				t.Fatal(err)
			}
			w.quiet()
			broken := func(r challenge.Record) challenge.Record { tc.edit(w, &r); return r }
			w.st.find = broken
			r, err := w.m.Peek(w.ctx, w.st, h.Token, e, w.now)
			w.wantPlain(err)
			got, err := w.spend(tc.class, h.Token, e)
			w.wantPlain(err)
			w.wantPlain(w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now))
			if calls := names(w.st.take()); calls != "Find Find Find" {
				t.Errorf("calls %q: an attempt was spent on it", calls)
			}
			w.st.find = nil
			w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { res.Record = broken(res.Record); return res }
			later, err := w.spend(tc.class, h.Token, e)
			w.wantPlain(err)
			if !isZero(r) || !isZero(got) || !isZero(later) {
				t.Error("a result beside the fault")
			}
		})
	}
}

// The record a spend answers is the one that was found: what it is good for was
// checked on that one.
func TestStoreAnswer_SpentRecordIsTheOneFound(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		class challenge.Class
		edit  func(*challenge.Record)
	}{
		"another id":      {challenge.SignIn, func(r *challenge.Record) { r.ID = strings.Repeat("A", 22) }},
		"another subject": {challenge.SignIn, func(r *challenge.Record) { r.Subject = bob }},
		"another class":   {challenge.SignIn, func(r *challenge.Record) { r.Class = challenge.FederatedSignIn }},
		"another action":  {challenge.StepUp, func(r *challenge.Record) { r.Action = "account.delete" }},
		"another session": {challenge.StepUp, func(r *challenge.Record) { r.Session = other }},
		"another stage":   {challenge.SignIn, func(r *challenge.Record) { r.Stage = "enrolled" }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h, e := w.begin(alice, tc.class)
			w.quiet()
			w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { tc.edit(&res.Record); return res }
			a, err := w.m.Open(w.ctx, w.st, h.Token, e, w.now)
			w.wantPlain(err)
			if !isZero(a) {
				t.Error("an attempt beside the fault")
			}
		})
	}
}

func TestStoreAnswer_SpendResultIsChecked(t *testing.T) {
	t.Parallel()
	rows := map[string]func(res *challenge.SpendResult){
		"outcome 4":            func(res *challenge.SpendResult) { res.Outcome = 4 },
		"outcome 255":          func(res *challenge.SpendResult) { res.Outcome = 255 },
		"no receipts":          func(res *challenge.SpendResult) { res.Receipts = nil },
		"a receipt too few":    func(res *challenge.SpendResult) { res.Receipts = res.Receipts[:1] },
		"a receipt too many":   func(res *challenge.SpendResult) { res.Receipts = append(res.Receipts, res.Receipts[0]) },
		"another counter":      func(res *challenge.SpendResult) { res.Receipts[1].Counter.Subject = bob },
		"another order":        func(res *challenge.SpendResult) { slices.Reverse(res.Receipts) },
		"a window at now":      func(res *challenge.SpendResult) { res.Receipts[1].WindowEnds = start },
		"no window":            func(res *challenge.SpendResult) { res.Receipts[0].WindowEnds = time.Time{} },
		"locked until nothing": func(res *challenge.SpendResult) { *res = challenge.SpendResult{Outcome: challenge.OutcomeLocked} },
		"locked until now": func(res *challenge.SpendResult) {
			*res = challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: start}
		},
		"a refusal, zero":          func(res *challenge.SpendResult) { *res = challenge.SpendResult{} },
		"a refusal with receipts":  func(res *challenge.SpendResult) { res.Outcome = challenge.OutcomeRefused },
		"exhausted since":          func(res *challenge.SpendResult) { res.Outcome = challenge.OutcomeExhausted },
		"locked beside its record": func(res *challenge.SpendResult) { res.Outcome, res.RetryAt = challenge.OutcomeLocked, start.Add(tick) },
	}
	for name, edit := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.start(alice, challenge.StepUp)
			w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { edit(&res); return res }
			for by, run := range map[string]func() (any, error){
				"Open": func() (any, error) {
					return w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectStepUp(action, session), w.now)
				},
				"SpendOneShot": func() (any, error) { return w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now) },
			} {
				w.quiet()
				got, err := run()
				if !isZero(got) {
					t.Errorf("%s: a result beside the error", by)
				}
				switch {
				case name == "exhausted since" && by == "SpendOneShot":
					w.wantPlain(err) // TestChargeExhaustedIsAStoreFault
				case strings.HasPrefix(name, "a refusal"), name == "exhausted since":
					if e := w.wantInvalid(err, audit.ReasonUsed); e.Subject != alice || e.Class != "step_up" {
						t.Errorf("%s: event %+v", by, e)
					}
				case name == "locked beside its record":
					w.wantLocked(err, alice, challenge.StepUp, start.Add(tick))
				default:
					w.wantPlain(err)
				}
			}
		})
	}
}

// A one-shot has no challenge, so "no attempt left" is no answer Charge can give.
// A store that gives it is broken and refuses nobody: read as a refusal it would
// record an attack on the subject that nobody made (CWE-754).
func TestChargeExhaustedIsAStoreFault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.st.spend = func(challenge.SpendResult) challenge.SpendResult {
		return challenge.SpendResult{Outcome: challenge.OutcomeExhausted}
	}
	o, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
	w.wantPlain(err)
	if !isZero(o) {
		t.Error("an attempt beside the fault")
	}
}

// racing answers Find from one store and lets another request in before Spend.
func TestOpen_RefusedBetweenFindAndSpend(t *testing.T) {
	t.Parallel()
	for name, between := range map[string]func(w *world, handle keyring.Secret){
		"superseded": func(w *world, _ keyring.Secret) { w.start(alice, challenge.SignIn) },
		"exhausted": func(w *world, handle keyring.Secret) {
			for range signInBudget.PerChallenge {
				w.open(handle, challenge.ExpectSignIn())
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.start(alice, challenge.SignIn)
			w.st.after["Find"] = func() { between(w, h.Token); w.log.take() }
			w.quiet()
			a, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			w.wantInvalid(err, audit.ReasonUsed)
			if !isZero(a) {
				t.Error("an attempt beside the refusal")
			}
		})
	}
}

// Whatever the policy says of a method, one that no proof names is refused
// before the store is asked.
func TestPolicyWithoutAMethodRefusesIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *challenge.Config) { c.Policy = amr.Standard() })
	h := w.start(alice, challenge.SignIn)
	a := w.openRecovery(h.Token, challenge.ExpectSignIn())
	w.quiet()
	code := w.person(alice).sheetCode()
	_, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &code}, w.now)
	w.wantUntouched(err)
}
