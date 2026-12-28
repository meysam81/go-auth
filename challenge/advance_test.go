package challenge_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
)

func TestAdvance_WritesTheWholeStep(t *testing.T) {
	t.Parallel()
	code := func(w *world) *challenge.Proven { p := w.person(alice).code(); return &p }
	none := func(*world) *challenge.Proven { return nil }
	for name, tc := range map[string]struct {
		proven func(*world) *challenge.Proven
		stage  string
		facts  []byte
	}{
		"a proof": {proven: code}, "a stage": {proven: none, stage: "two"}, "facts": {proven: none, facts: []byte("new")},
		"a proof and a stage": {proven: code, stage: "two"}, "a proof and facts": {proven: code, facts: []byte("new")},
		"a stage and facts": {proven: none, stage: "two", facts: []byte("new")},
		"all":               {proven: code, stage: "two", facts: []byte("new")},
	} {
		for _, class := range classes[:3] {
			t.Run(class.String()+" "+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				req := w.request(alice, class)
				req.Stage, req.Facts = "one", []byte("old")
				h := w.startWith(req)
				e := challenge.ExpectSignIn()
				if class == challenge.StepUp {
					e = challenge.ExpectStepUp(action, session)
				}
				a := w.open(h.Token, e.At("one"))
				receipts := argument[challenge.SpendRequest](w, "Spend").Charges
				_, ends := w.used(whole(alice, class))
				w.log.take()
				w.at(base.Add(time.Minute))
				later := start.Add(time.Minute)
				p := tc.proven(w)
				next := w.advance(a, challenge.Step{Proven: p, Stage: tc.stage, Facts: tc.facts})
				r := a.Record()
				want := challenge.Advance{
					ID: r.ID, Subject: alice, Session: req.Session, Class: class, Token: r.Token,
					Stage: "one", Methods: r.Methods, Proofs: r.Proofs, Facts: []byte("old"), ExpiresAt: later.Add(stageTTL),
				}
				if tc.stage != "" {
					want.Stage = tc.stage
				}
				if tc.facts != nil {
					want.Facts = tc.facts
				}
				if p != nil {
					want.Methods, want.Proofs = append(want.Methods, amr.OTP), append(want.Proofs, p.Proof)
					want.ResetAttempts = true
					for _, c := range receipts {
						want.Refund = append(want.Refund, challenge.Receipt{Counter: c.Counter, WindowEnds: ends})
					}
				}
				got := argument[challenge.Advance](w, "Advance")
				want.Next = got.Next
				if at := roundtrip.Diff(got, want); at != "" {
					t.Errorf("%s: Advance was given %+v, want %+v", at, got, want)
				}
				if got.Next.Equal(got.Token) || next.ID != h.ID || !next.ExpiresAt.Equal(want.ExpiresAt) {
					t.Errorf("hand-off %+v", next)
				}
				if events := w.log.take(); len(events) != 0 {
					t.Errorf("events %+v, want none", events)
				}
				again := w.open(next.Token, e.At(want.Stage)).Record()
				if again.ID != h.ID || !again.CreatedAt.Equal(start) || !again.HardExpiresAt.Equal(start.Add(hardTTL)) || !bytes.Equal(again.Facts, want.Facts) {
					t.Errorf("the next token opens %+v", again)
				}
			})
		}
	}
}

// A store answers a wrong subject or session as a challenge that is not there, so
// the manager names those of the record it found, and never what the caller expects
// or what another challenge has.
func TestAdvance_NamesTheSubjectAndSessionOfTheRecord(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		for name, step := range map[string]func(w *world) challenge.Step{
			"a proof": func(w *world) challenge.Step { p := w.person(alice).code(); return challenge.Step{Proven: &p} },
			"a stage": func(*world) challenge.Step { return challenge.Step{Stage: "next"} },
			"facts":   func(*world) challenge.Step { return challenge.Step{Facts: []byte("new")} },
			"all": func(w *world) challenge.Step {
				p := w.person(alice).code()
				return challenge.Step{Proven: &p, Stage: "next", Facts: []byte("new")}
			},
		} {
			t.Run(class.String()+" "+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				h, e := w.begin(alice, class)
				w.begin(bob, class)
				if class == challenge.StepUp {
					w.of = other
					w.start(alice, class)
				}
				found, ok := w.stored(h.Token)
				if !ok || found.Subject != alice || (found.Session == session) != (class == challenge.StepUp) {
					t.Fatalf("the store holds %+v, %v", found, ok)
				}
				a, err := w.spend(class, h.Token, e)
				if err != nil {
					t.Fatal(err)
				}
				w.st.take()
				next := w.advance(a, step(w))
				given := argument[challenge.Advance](w, "Advance")
				if given.ID != found.ID || given.Subject != found.Subject || given.Session != found.Session {
					t.Errorf("Advance names challenge %q of %q and session %q, the store holds %q of %q and %q",
						given.ID, given.Subject, given.Session, found.ID, found.Subject, found.Session)
				}
				moved, ok := w.stored(next.Token)
				if !ok || moved.ID != found.ID || moved.Subject != found.Subject || moved.Session != found.Session {
					t.Fatalf("the hand-off finds %+v, %v", moved, ok)
				}
				if _, err = w.spend(class, next.Token, e.At(moved.Stage)); err != nil {
					t.Errorf("the hand-off does not open: %v", err)
				}
			})
		}
	}
}

func TestAdvancedTokenIsDead(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h, e := w.begin(alice, class)
			a, err := w.spend(class, h.Token, e)
			if err != nil {
				t.Fatal(err)
			}
			next := w.advance(a, challenge.Step{Stage: "next"})
			w.quiet()
			w.wantDead(h.Token, a, e, audit.ReasonUnknown)
			if r, ok := w.stored(next.Token); !ok || r.Stage != "next" {
				t.Errorf("the new token finds %+v, %v", r, ok)
			}
		})
	}
}

func TestStepNeverPassesHardExpiry(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *challenge.Config) { c.SignIn.PerChallenge, c.SignIn.PerSubject = 10, 100 })
	hard := start.Add(hardTTL)
	step := func(handle keyring.Secret, stage, next string) challenge.Handoff {
		t.Helper()
		return w.advance(w.open(handle, challenge.ExpectSignIn().At(stage)), challenge.Step{Stage: next})
	}
	h := step(w.start(alice, challenge.SignIn).Token, "", "0")
	if want := start.Add(stageTTL); !h.ExpiresAt.Equal(want) {
		t.Errorf("a step lives until %v, want %v", h.ExpiresAt, want)
	}
	for i := 1; i <= 20; i++ {
		w.at(h.ExpiresAt.Add(-tick))
		last := w.now.Add(stageTTL).After(hard)
		h = step(h.Token, fmt.Sprint(i-1), fmt.Sprint(i))
		if h.ExpiresAt.After(hard) {
			t.Fatalf("step %d lives until %v, past %v", i, h.ExpiresAt, hard)
		}
		if last {
			if !h.ExpiresAt.Equal(hard) {
				t.Errorf("the step that would pass the end lives until %v, want %v", h.ExpiresAt, hard)
			}
			w.at(hard.Add(-tick))
			h = step(h.Token, fmt.Sprint(i), "end")
			if !h.ExpiresAt.Equal(hard) {
				t.Errorf("a step 1 µs before the end lives until %v", h.ExpiresAt)
			}
			break
		}
	}
	if !h.ExpiresAt.Equal(hard) {
		t.Fatal("the steps never reached the hard expiry")
	}
	a := w.open(h.Token, challenge.ExpectSignIn().At("end"))
	w.at(hard).quiet()
	w.wantDead(h.Token, a, challenge.ExpectSignIn().At("end"), audit.ReasonUnknown)
}

func TestAdvance_RefusesAStepThatChangesNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		stage, had string
		facts, has []byte
		changes    bool
	}{
		"nothing":                 {},
		"the recorded stage":      {had: "one", stage: "one"},
		"the recorded facts":      {has: []byte("f"), facts: []byte("f")},
		"both recorded":           {had: "one", stage: "one", has: []byte("f"), facts: []byte("f")},
		"empty facts over none":   {facts: []byte{}},
		"another stage":           {had: "one", stage: "two", changes: true},
		"other facts":             {has: []byte("f"), facts: []byte("g"), changes: true},
		"clearing the facts":      {has: []byte("f"), facts: []byte{}, changes: true},
		"a stage, the same facts": {has: []byte("f"), facts: []byte("f"), stage: "one", changes: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			req := w.request(alice, challenge.SignIn)
			req.Stage, req.Facts = tc.had, tc.has
			h := w.startWith(req)
			a := w.open(h.Token, challenge.ExpectSignIn().At(tc.had))
			w.quiet()
			next, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Stage: tc.stage, Facts: tc.facts}, w.now)
			if !tc.changes {
				w.wantUntouched(err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r, _ := w.stored(next.Token); tc.facts != nil && !bytes.Equal(r.Facts, tc.facts) {
				t.Errorf("facts %q, want %q", r.Facts, tc.facts)
			}
		})
	}
}

// both runs Advance and Complete of a with one proof.
func (w *world) both(a challenge.Attempt, p challenge.Proven) map[string]error {
	_, step := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &p, Stage: "next"}, w.now)
	_, end := w.complete(a, &p)
	return map[string]error{"Advance": step, "Complete": end}
}

func TestAdvanceRefusals(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]challenge.Step{
		"facts over":  {Facts: make([]byte, 2049)},
		"stage over":  {Stage: strings.Repeat("s", 65)},
		"facts and s": {Facts: make([]byte, 2049), Stage: "next"},
	} {
		w := newWorld(t)
		w.ready()
		h, err := w.m.Advance(w.ctx, w.st, w.liveAttempt, s, w.now)
		w.wantUntouched(err)
		if !isZero(h) {
			t.Errorf("%s: a hand-off beside an error", name)
		}
	}
	w := newWorld(t)
	w.ready()
	w.advance(w.liveAttempt, challenge.Step{Stage: strings.Repeat("s", 64), Facts: make([]byte, 2048)})
	w.quiet()
	_, err := w.m.Advance(w.ctx, w.st, challenge.Attempt{}, challenge.Step{Stage: "next"}, w.now)
	w.wantUntouched(err)
	for _, class := range classes {
		for _, bad := range badProven {
			t.Run(class.String()+" "+bad.name, func(t *testing.T) {
				t.Parallel()
				w, a := newWorldAt(t, class)
				_, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &bad.of(w.person(alice))[0], Stage: "next"}, w.now)
				w.wantUntouched(err)
			})
		}
	}
}

func newWorldAt(t *testing.T, class challenge.Class) (*world, challenge.Attempt) {
	t.Helper()
	w := newWorld(t)
	h, e := w.begin(alice, class)
	a, err := w.spend(class, h.Token, e)
	if err != nil {
		t.Fatal(err)
	}
	w.quiet()
	return w, a
}

func TestCompleteRefusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	code := w.person(alice).code()
	done, err := w.m.Complete(w.ctx, w.st, w.person(alice).state(), challenge.Attempt{}, &code, w.now)
	w.wantUntouched(err)
	if !isZero(done) {
		t.Error("a completion beside an error")
	}
	w.wantUntouched(w.m.Recheck(w.ctx, w.st, w.person(alice).state(), challenge.Attempt{}, w.now))
	for _, class := range classes {
		for _, bad := range badProven {
			t.Run(class.String()+" "+bad.name, func(t *testing.T) {
				t.Parallel()
				w, a := newWorldAt(t, class)
				_, err := w.complete(a, &bad.of(w.person(alice))[0])
				w.wantUntouched(err)
			})
		}
	}
}

// A federated proof on a challenge of the password path would complete it with
// the budget of the other class.
func TestFederatedProofStaysOutOfSignIn(t *testing.T) {
	t.Parallel()
	w, a := newWorldAt(t, challenge.SignIn)
	for name, err := range w.both(a, w.person(alice).fed()) {
		if err == nil {
			t.Fatalf("%s accepts it", name)
		}
		w.wantUntouched(err)
	}
	// Beside the federated method any other may stand.
	w, a = newWorldAt(t, challenge.FederatedSignIn)
	code := w.person(alice).code()
	if _, err := w.complete(a, &code); err != nil {
		t.Error(err)
	}
}

func TestStepWithoutProofNeitherRefundsNorResets(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	stage := ""
	for i := range signInBudget.PerChallenge {
		a := w.open(h.Token, challenge.ExpectSignIn().At(stage))
		stage = fmt.Sprintf("resend %d", i)
		h = w.advance(a, challenge.Step{Stage: stage})
		if got := w.attempts(h.Token); got != i+1 {
			t.Fatalf("after %d steps the challenge counts %d", i+1, got)
		}
		w.wantUsed(whole(alice, challenge.SignIn), i+1)
	}
	w.quiet()
	_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn().At(stage), w.now)
	w.wantInvalid(err, audit.ReasonUsed)

	w = newWorld(t)
	h = w.start(alice, challenge.StepUp)
	for range 2 {
		w.open(h.Token, challenge.ExpectStepUp(action, session))
	}
	known := w.person(alice).known()
	h = w.advance(w.open(h.Token, challenge.ExpectStepUp(action, session)), challenge.Step{Proven: &known})
	if got := w.attempts(h.Token); got != 0 {
		t.Errorf("a step with a proof leaves %d attempts", got)
	}
	w.wantUsed(perSession(alice, session), 2)
	w.wantUsed(whole(alice, challenge.StepUp), 2)
}

func TestProofRequiredThenAdvance(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	h := w.start(alice, challenge.StepUp)
	a := w.open(h.Token, challenge.ExpectStepUp(action, session))
	known := p.known()
	before := w.snapshot(h.Token)
	w.quiet()
	for range 2 { // asking again changes nothing
		done, err := w.complete(a, &known)
		w.wantProofRequired(err)
		if !isZero(done) {
			t.Error("a completion beside an error")
		}
	}
	if calls := w.st.take(); len(calls) != 0 {
		t.Errorf("a refused completion called %s", names(calls))
	}
	if after := w.snapshot(h.Token); after != before {
		t.Errorf("a refused completion wrote:\n%s\n%s", before, after)
	}
	next := w.advance(a, challenge.Step{Proven: &known})
	w.wantUsed(whole(alice, challenge.StepUp), 0)
	code := p.code()
	done, err := w.complete(w.open(next.Token, challenge.ExpectStepUp(action, session)), &code)
	if err != nil || !slices.Equal(done.Methods, []amr.Method{amr.PWD, amr.OTP}) {
		t.Errorf("Complete = %+v, %v", done, err)
	}
	w.wantUsed(whole(alice, challenge.StepUp), 0)
	w.wantUsed(perSession(alice, session), 0)
}

func TestSecondCodeOfASheetIsNotASecondProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t, possession)
	p := w.person(alice)
	code := p.sheetCode()
	second := p.sheetCode()
	second.Proof.ID = random(t, 16) // another code, or another sheet
	h := w.startRecovery(alice)
	a := w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed"))
	before := w.snapshot(h.Token)
	w.quiet()
	for _, again := range []challenge.Proven{code, second} {
		for _, err := range w.both(a, again) {
			if err == nil {
				t.Fatal("a second code is a second proof")
			}
			wantOnly(t, err, challenge.ErrProofRequired)
		}
		w.quiet()
	}
	if _, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &code}, w.now); err != nil {
		w.wantProofRequired(err)
	}
	if after := w.snapshot(h.Token); after != before {
		t.Error("a repeated proof changed something")
	}
	o, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
	if err != nil {
		t.Fatal(err)
	}
	w.quiet()
	_, err = w.m.CompleteOneShot(w.ctx, w.st, p.state(), o, []challenge.Proven{p.known(), code, code}, w.now)
	w.wantProofRequired(err)
	// mfa may come again: it says how the key was used, not what was proved.
	key, soft := p.passkey(), synced(p)
	if _, err = w.m.CompleteOneShot(w.ctx, w.st, p.state(), o, []challenge.Proven{key, soft}, w.now); err != nil {
		t.Error(err)
	}
}
