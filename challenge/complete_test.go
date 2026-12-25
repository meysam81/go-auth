package challenge_test

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

func TestCompleteWithoutProofNeedsAStage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.request(alice, challenge.StepUp)
	req.Proven = []challenge.Proven{w.person(alice).passkey()} // would be enough
	h := w.startWith(req)
	a := w.open(h.Token, challenge.ExpectStepUp(action, session))
	w.quiet()
	_, err := w.complete(a, nil)
	w.wantUntouched(err)
	next := w.advance(a, challenge.Step{Stage: "confirmed"})
	b := w.open(next.Token, challenge.ExpectStepUp(action, session).At("confirmed"))
	w.quiet()
	done, err := w.complete(b, nil)
	if err != nil || !slices.Equal(done.Methods, []amr.Method{amr.HWK, amr.MFA}) {
		t.Errorf("Complete = %+v, %v", done, err)
	}
	if got := argument[consumeArgs](w, "Consume"); got.Refund != nil {
		t.Errorf("a completion that proved nothing gave back %+v", got.Refund)
	}
	w.wantUsed(whole(alice, challenge.StepUp), 2)
}

func TestRemovedCredentialRefusesCompletion(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(p *person){
		"password changed":        func(p *person) { p.password = amr.PasswordVersion(4) },
		"password removed":        func(p *person) { p.password = nil },
		"password suspended":      func(p *person) { p.suspended = p.password },
		"passkey removed":         func(p *person) { p.key = nil },
		"passkey suspended":       func(p *person) { p.suspended = p.key },
		"authenticator replaced":  func(p *person) { p.totp = []byte("another secret") },
		"authenticator removed":   func(p *person) { p.totp = nil },
		"authenticator suspended": func(p *person) { p.suspended = p.totp },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			p := w.person(alice)
			req := w.request(alice, challenge.SignIn)
			req.Proven = append(req.Proven, p.presence())
			h := w.startWith(req)
			a := w.open(h.Token, challenge.ExpectSignIn())
			code := p.code()
			change(p)
			w.quiet()
			_, err := w.complete(a, &code)
			w.wantProofRequired(err)
			if calls := w.st.take(); len(calls) != 0 {
				t.Errorf("a refused completion called %s", names(calls))
			}
			if _, ok := w.stored(h.Token); !ok {
				t.Error("the challenge is consumed")
			}
		})
	}
}

func TestComplete_ReturnsTheExchange(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			p := w.person(alice)
			req := w.request(alice, class)
			if class == challenge.Recovery {
				req = w.request(alice, challenge.SignIn)
			}
			req.Facts, req.Since = []byte("facts"), "since-7"
			h, e := w.startWith(req), challenge.ExpectSignIn()
			proof, first := p.code(), req.Proven
			switch class {
			case challenge.StepUp:
				e, proof = challenge.ExpectStepUp(action, session), p.passkey()
			case challenge.Recovery:
				code := p.sheetCode()
				h = w.advance(w.openRecovery(h.Token, e), challenge.Step{Proven: &code, Stage: "mailed"})
				e, first = e.At("mailed"), append(first, code)
			default:
			}
			a, err := w.spend(class, h.Token, e)
			if err != nil {
				t.Fatal(err)
			}
			_, ends := w.used(whole(alice, class))
			w.quiet()
			done, err := w.complete(a, &proof)
			if err != nil {
				t.Fatal(err)
			}
			want := challenge.Completion{Subject: alice, Class: class, Action: req.Action, Session: req.Session, Since: "since-7", Facts: []byte("facts")}
			for _, s := range append(first, proof) {
				want.Methods, want.Proofs = append(want.Methods, s.Methods...), append(want.Proofs, s.Proof)
			}
			if at := roundtrip.Diff(done, want); at != "" {
				t.Errorf("%s: %+v, want %+v", at, done, want)
			}
			if events := w.log.take(); len(events) != 1 || roundtrip.Diff(events[0], audit.ChallengeCompleted{Subject: alice, Class: class.String(), Action: req.Action, Methods: want.Methods}) != "" {
				t.Errorf("events %+v", events)
			}
			consumed := argument[consumeArgs](w, "Consume")
			if r := a.Record(); consumed.ID != h.ID || !consumed.Token.Equal(r.Token) {
				t.Errorf("consumed %+v", consumed)
			}
			for _, receipt := range consumed.Refund {
				if !receipt.WindowEnds.Equal(ends) {
					t.Errorf("receipt %+v", receipt)
				}
			}
			w.wantUsed(whole(alice, class), 0)
			w.wantUsed(perSession(alice, session), 0)
			if _, ok := w.stored(h.Token); ok {
				t.Error("the challenge is still open")
			}
		})
	}
}

// CWE-367: one proof completes one exchange, whoever else presents it at the
// same moment.
func TestComplete_SingleWinner(t *testing.T) {
	t.Parallel()
	t.Run("forced", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		h := w.start(alice, challenge.SignIn)
		a, b := w.open(h.Token, challenge.ExpectSignIn()), w.open(h.Token, challenge.ExpectSignIn())
		code := w.person(alice).code()
		w.quiet()
		seam := mutant.NewSeam()
		w.st.before["Consume"] = seam.Between
		var first, second error
		ran, err := seam.Race(
			func() { _, first = w.complete(a, &code) },
			func() { _, second = w.complete(b, &code) },
		)
		if err != nil || !ran {
			t.Fatalf("the race did not run: %v, %v", ran, err)
		}
		if second != nil {
			t.Errorf("the second, which came first to the store: %v", second)
		}
		wantOnly(t, first, challenge.ErrInvalidChallenge)
		w.wantOneCompletion(1)
	})
	for name, attempts := range map[string]int{"one attempt": 1, "two attempts": 2} {
		t.Run("32 at once of "+name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.start(alice, challenge.SignIn)
			held := make([]challenge.Attempt, attempts)
			for i := range held {
				held[i] = w.open(h.Token, challenge.ExpectSignIn())
			}
			code := w.person(alice).code()
			w.quiet()
			errs := make([]error, 32)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { _, errs[i] = w.complete(held[i%attempts], &code) })
			}
			wg.Wait()
			won := 0
			for _, err := range errs {
				if err == nil {
					won++
				} else if !errors.Is(err, challenge.ErrInvalidChallenge) {
					t.Error(err)
				}
			}
			if won != 1 {
				t.Errorf("%d completions of one challenge", won)
			}
			w.wantOneCompletion(31)
			w.wantUsed(whole(alice, challenge.SignIn), attempts-1)
		})
	}
}

func (w *world) wantOneCompletion(refused int) {
	w.Helper()
	completed, used := 0, 0
	for _, e := range w.log.take() {
		switch e := e.(type) {
		case audit.ChallengeCompleted:
			completed++
		case audit.ChallengeRefused:
			if e.Reason == audit.ReasonUsed {
				used++
			}
		}
	}
	if completed != 1 || used != refused {
		w.Errorf("%d completed and %d used events, want 1 and %d", completed, used, refused)
	}
}

func TestAttempt_LastOneMayStillComplete(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		w := newWorld(t)
		h, e := w.begin(alice, class)
		var a challenge.Attempt
		for range budgetOf(class).PerChallenge {
			var err error
			if a, err = w.spend(class, h.Token, e); err != nil {
				t.Fatal(err)
			}
		}
		key := w.person(alice).passkey()
		if _, err := w.complete(a, &key); err != nil {
			t.Errorf("%v: the last attempt: %v", class, err)
		}
	}
}
