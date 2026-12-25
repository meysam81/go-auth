package challenge_test

import (
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

// A guess at a recovery code must not spend the sign-in budget, nor the other
// way round: each budget bounds one kind of guess.
func TestRecoveryCodeNeedsOpenRecovery(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w, a := newWorldAt(t, class)
		for name, err := range w.both(a, w.person(alice).sheetCode()) {
			if err == nil {
				t.Fatalf("%v: %s accepts it", class, name)
			}
			w.wantUntouched(err)
		}
	}
	// A step-up has one budget, whatever is proved.
	w, a := newWorldAt(t, challenge.StepUp)
	code := w.person(alice).sheetCode()
	next := w.advance(a, challenge.Step{Proven: &code})
	if r, _ := w.stored(next.Token); r.Class != challenge.StepUp {
		t.Errorf("a step-up became %v", r.Class)
	}
}

// Enough proofs do not make a recovery code of a sign-in attempt acceptable.
func TestRecoveryCodeCompletesOnlyFromOpenRecovery(t *testing.T) {
	t.Parallel()
	w := newWorld(t, possession)
	h := w.start(alice, challenge.SignIn)
	code := w.person(alice).sheetCode()
	a, b := w.open(h.Token, challenge.ExpectSignIn()), w.openRecovery(h.Token, challenge.ExpectSignIn())
	w.quiet()
	_, err := w.complete(a, &code)
	w.wantUntouched(err)
	done, err := w.complete(b, &code)
	if err != nil || done.Class != challenge.SignIn { // only a step moves a record
		t.Errorf("Complete = %+v, %v", done, err)
	}
}

func TestOpenRefusesRecoveryRecord(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.startRecovery(alice)
	before := w.snapshot(h.Token)
	w.quiet()
	_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn().At("mailed"), w.now)
	if e := w.wantInvalid(err, audit.ReasonInput); e.Class != "recovery" {
		t.Errorf("event %+v", e)
	}
	if after := w.snapshot(h.Token); after != before {
		t.Error("something was spent")
	}
	if r, err := w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectSignIn().At("mailed"), w.now); err != nil || r.Class != challenge.Recovery {
		t.Errorf("Peek = %+v, %v", r, err)
	}
	w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed"))
}

func TestNewSignInKeepsStagedRecovery(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w := newWorld(t)
		h := w.start(alice, class)
		code := w.person(alice).sheetCode()
		moved := w.advance(w.openRecovery(h.Token, challenge.ExpectSignIn()), challenge.Step{Proven: &code, Stage: "mailed"})
		if r, _ := w.stored(moved.Token); r.Class != challenge.Recovery {
			t.Fatalf("%v: the exchange is of class %v", class, r.Class)
		}
		of := w.startRecovery(bob)
		// Whoever holds the password signs in again, as often as they like.
		for range 3 {
			w.start(alice, class)
		}
		if _, ok := w.stored(moved.Token); !ok {
			t.Errorf("%v: a new sign-in replaced a recovery whose code is spent", class)
		}
		// Only another spent code does.
		again := w.startRecovery(alice)
		if _, ok := w.stored(moved.Token); ok {
			t.Errorf("%v: two recoveries of one subject are open", class)
		}
		for name, h := range map[string]challenge.Handoff{"the new one": again, "another subject's": of} {
			if _, ok := w.stored(h.Token); !ok {
				t.Errorf("%v: %s is gone", class, name)
			}
		}
	}
}

func TestStepWithoutProofStaysInSignInSlot(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w := newWorld(t)
		h := w.start(alice, class)
		next := w.advance(w.openRecovery(h.Token, challenge.ExpectSignIn()), challenge.Step{Stage: "asked"})
		if r, _ := w.stored(next.Token); r.Class != class {
			t.Errorf("a step without a code moved %v to %v", class, r.Class)
		}
		// Nor does a step with another proof.
		otp := w.person(alice).code()
		next = w.advance(w.open(next.Token, challenge.ExpectSignIn().At("asked")), challenge.Step{Proven: &otp})
		if r, _ := w.stored(next.Token); r.Class != class {
			t.Errorf("a one-time code moved %v to %v", class, r.Class)
		}
		w.start(alice, class)
		if _, ok := w.stored(next.Token); ok {
			t.Errorf("%v: two sign-ins are open", class)
		}
	}
}

// The recovery exchange of the contract, whose method the policy does not class:
// it counts for nothing, and the exchange ends with the new authenticator. One
// that began at an identity provider keeps its federated method.
func TestRecovery_EndsWithTheNewFactor(t *testing.T) {
	t.Parallel()
	for class, first := range map[challenge.Class]amr.Method{challenge.SignIn: amr.PWD, challenge.FederatedSignIn: amr.FED} {
		w := newWorld(t)
		p := w.person(alice)
		sheet := p.sheetCode()
		h := w.advance(w.openRecovery(w.start(alice, class).Token, challenge.ExpectSignIn()), challenge.Step{Proven: &sheet, Stage: "mailed"})
		a := w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed"))
		w.quiet()
		_, err := w.complete(a, nil)
		w.wantProofRequired(err)
		p.totp = random(t, 16) // the new one
		code := p.code()
		done, err := w.complete(a, &code)
		if err != nil || done.Class != challenge.Recovery || !slices.Equal(done.Methods, []amr.Method{first, codeSheet, amr.OTP}) {
			t.Errorf("%v: Complete = %+v, %v", class, done, err)
		}
	}
}

// CWE-307. A sign-in whose one-time code was taken on an attempt of OpenRecovery
// too would give a guesser the budget of recovery beside that of the sign-in for
// the same six digits. Only a recovery code is proved there until one is spent.
func TestOneFactorCannotSpendTwoBudgets(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w := newWorld(t)
		p := w.person(alice)
		h := w.start(alice, class)
		stage := ""
		for _, next := range []string{"asked", "asked again"} { // a step without a proof changes nothing
			e := challenge.ExpectSignIn().At(stage)
			a := w.openRecovery(h.Token, e)
			for kind, given := range map[string]challenge.Proven{
				"one-time code": p.code(), "passkey": p.passkey(), "security key": p.presence(),
			} {
				w.quiet()
				for name, err := range w.both(a, given) {
					if err == nil {
						t.Fatalf("%v at %q: %s takes a %s", class, stage, name, kind)
					}
					w.wantUntouched(err)
				}
			}
			h, stage = w.advance(a, challenge.Step{Stage: next}), next
		}
		// The sign-in budget pays for it, and a spent recovery code opens the rest.
		e, code, sheet := challenge.ExpectSignIn().At(stage), p.code(), p.sheetCode()
		h = w.advance(w.openRecovery(h.Token, e), challenge.Step{Proven: &sheet})
		if _, err := w.complete(w.openRecovery(h.Token, e), &code); err != nil {
			t.Errorf("%v: after the recovery code: %v", class, err)
		}
		if _, err := w.complete(w.open(w.start(alice, class).Token, challenge.ExpectSignIn()), &code); err != nil {
			t.Errorf("%v: on an attempt of Open: %v", class, err)
		}
	}
}
