package challenge_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
)

// The attack: guess without end while the store's answer to a spend does not show
// the attempt counted, or shows one past the limit (CWE-307, CWE-754). No attempt
// comes out of such an answer.
func TestOpen_AnswerAgainstTheSpendContractIsAFault_CWE307(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		limit := budgetOf(class).PerChallenge
		for _, tc := range []struct {
			name    string
			earlier int // attempts counted before
			edit    func(r *challenge.Record)
			good    bool
		}{
			{"counted", 0, func(*challenge.Record) {}, true},
			{"not counted, the first", 0, func(r *challenge.Record) { r.Attempts-- }, false},
			{"not counted, a later one", 1, func(r *challenge.Record) { r.Attempts-- }, false},
			{"fewer than before", 1, func(r *challenge.Record) { r.Attempts = 0 }, false},
			// Others opened it between the reading and the spend.
			{"the last of the limit", 0, func(r *challenge.Record) { r.Attempts = limit }, true},
			{"one past the limit", 0, func(r *challenge.Record) { r.Attempts = limit + 1 }, false},
			{"another Since", 0, func(r *challenge.Record) { r.Since = "since-2" }, false},
			{"a method nobody proved", 0, func(r *challenge.Record) { r.Methods = append(r.Methods, amr.HWK) }, false},
			{"a proof nobody gave", 0, func(r *challenge.Record) {
				r.Proofs = append(r.Proofs, amr.Proof{Kind: amr.PasskeyInput, ID: []byte("key")})
			}, false},
			{"other facts", 0, func(r *challenge.Record) { r.Facts = []byte("other") }, false},
			{"a later hard expiry", 0, func(r *challenge.Record) { r.HardExpiresAt = r.HardExpiresAt.Add(tick) }, false},
			{"the same instant in another zone", 0, func(r *challenge.Record) {
				r.HardExpiresAt = r.HardExpiresAt.In(time.FixedZone("", 3600))
			}, true},
		} {
			t.Run(fmt.Sprintf("%v, %s", class, tc.name), func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				h, e := w.begin(alice, class)
				for range tc.earlier {
					if _, err := w.spend(class, h.Token, e); err != nil {
						t.Fatal(err)
					}
				}
				w.quiet()
				w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { tc.edit(&res.Record); return res }
				a, err := w.spend(class, h.Token, e)
				if tc.good {
					if err != nil || isZero(a) {
						t.Fatalf("a good answer: %v", err)
					}
					return
				}
				w.wantPlain(err)
				if !isZero(a) {
					t.Error("an attempt beside the fault")
				}
			})
		}
	}
}

// A changed proof of the same length is another record too.
func TestOpen_AnswerWithAnotherProofIsAFault(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(p *amr.Proof){
		"another kind": func(p *amr.Proof) { p.Kind = amr.OtherInput },
		"another id":   func(p *amr.Proof) { p.ID = []byte("another") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := w.start(alice, challenge.SignIn)
			w.quiet()
			w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { edit(&res.Record.Proofs[0]); return res }
			a, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			w.wantPlain(err)
			if !isZero(a) {
				t.Error("an attempt beside the fault")
			}
		})
	}
}

// The limit is that of the budget the call spends: a sign-in that is opened for
// recovery is held to the limit of Recovery.
func TestOpenRecovery_AnswerIsHeldToTheRecoveryLimit(t *testing.T) {
	t.Parallel()
	const signIn, recovery = 9, 4
	for attempts, good := range map[int]bool{recovery: true, recovery + 1: false, signIn: false} {
		w := newWorld(t, func(c *challenge.Config) {
			c.SignIn.PerChallenge, c.SignIn.PerSubject = signIn, 2*signIn
			c.Recovery.PerChallenge, c.Recovery.PerSubject = recovery, 2*recovery
		})
		h := w.start(alice, challenge.SignIn)
		w.quiet()
		w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { res.Record.Attempts = attempts; return res }
		a, err := w.m.OpenRecovery(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		if good {
			if err != nil {
				t.Errorf("attempt %d of %d: %v", attempts, recovery, err)
			}
			continue
		}
		w.wantPlain(err)
		if !isZero(a) {
			t.Errorf("attempt %d of %d came out", attempts, recovery)
		}
	}
}
