package challenge_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

func TestRecheckRefusesDiscardedSupersededAndExpiredChallenge(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		between func(w *world, h challenge.Handoff)
		why     audit.Reason
	}{
		"nothing": {between: func(*world, challenge.Handoff) {}},
		"another subject discarded": {between: func(w *world, _ challenge.Handoff) {
			if err := w.m.Discard(w.ctx, w.st, bob, w.now); err != nil {
				w.Fatal(err)
			}
		}},
		"discarded": {why: audit.ReasonUnknown, between: func(w *world, _ challenge.Handoff) {
			if err := w.m.Discard(w.ctx, w.st, alice, w.now); err != nil {
				w.Fatal(err)
			}
		}},
		"superseded": {why: audit.ReasonUnknown, between: func(w *world, _ challenge.Handoff) { w.startRecovery(alice) }},
		"advanced by another request": {why: audit.ReasonUnknown, between: func(w *world, h challenge.Handoff) {
			w.advance(w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed")), challenge.Step{Stage: "next"})
		}},
		"completed by another request": {why: audit.ReasonUnknown, between: func(w *world, h challenge.Handoff) {
			code := w.person(alice).code()
			if _, err := w.complete(w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed")), &code); err != nil {
				w.Fatal(err)
			}
		}},
		"expired": {why: audit.ReasonUnknown, between: func(w *world, h challenge.Handoff) { w.at(h.ExpiresAt) }},
		"password changed": {why: audit.ReasonCredentialChanged, between: func(w *world, _ challenge.Handoff) {
			w.person(alice).phrase = amr.PasswordVersion(9)
		}},
		"sheet replaced":  {why: audit.ReasonCredentialChanged, between: func(w *world, _ challenge.Handoff) { w.person(alice).sheet = random(w, 16) }},
		"sheet suspended": {why: audit.ReasonCredentialChanged, between: func(w *world, _ challenge.Handoff) { w.person(alice).suspended = w.person(alice).sheet }},
		// The floor is Complete's to judge: at this point the exchange has not met
		// it.
		"a factor added": {between: func(w *world, _ challenge.Handoff) { w.person(alice).totp = random(w, 16) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.startRecovery(alice)
			a := w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed"))
			tc.between(w, h)
			w.quiet()
			err := w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now)
			if got := names(w.st.take()); got != "Find" {
				t.Errorf("calls %q", got)
			}
			if tc.why == "" {
				if err != nil {
					t.Error(err)
				}
				if events := w.log.take(); len(events) != 0 {
					t.Errorf("events %+v", events)
				}
				return
			}
			if e := w.wantInvalid(err, tc.why); e.Subject != alice || e.Class != "recovery" {
				t.Errorf("event %+v", e)
			}
		})
	}
}

// Nothing backs an empty set: a step that writes a credential comes after the
// first proof is recorded, not before (CWE-306).
func TestRecheckRefusesAStepUpWithoutProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.StepUp)
	a := w.open(h.Token, challenge.ExpectStepUp(action, session))
	w.quiet()
	p := w.person(alice)
	w.wantInvalid(w.m.Recheck(w.ctx, w.st, p.state(), a, w.now), audit.ReasonCredentialChanged)
	known := p.known()
	next, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Proven: &known}, w.now)
	if err != nil {
		t.Fatal(err)
	}
	a = w.open(next.Token, challenge.ExpectStepUp(action, session))
	if err := w.m.Recheck(w.ctx, w.st, p.state(), a, w.now); err != nil {
		t.Errorf("Recheck after the first proof: %v", err)
	}
}
