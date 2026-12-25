package token_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

// managerOver returns a Manager of the same purpose over another ring.
func managerOver(tb testing.TB, keys ...keyring.Key) *token.Manager {
	tb.Helper()
	cfg := config(tb)
	cfg.Ring = ringOf(tb, keys...)
	return newManager(tb, cfg)
}

func TestConsume_AfterRotation(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	before, rotated, dropped := managerOver(t, k1), managerOver(t, k2, k1), managerOver(t, k2)
	for _, v := range verifiers {
		st := newSpy()
		tok := issue(t, before, st, subject)
		g, err := v.call(t.Context(), dropped, st, tok, now)
		wantRefused(t, v.name+" without the old key", g, err)
		// The refusal spent nothing: the token works once its key is back.
		g, err = v.call(t.Context(), rotated, st, tok, now)
		wantGrant(t, v.name+" with the old key VerifyOnly", subject, g, err)
	}
}

// Two instances at neighboring steps of a two-phase rotation share one store.
func TestConsume_RotationInFlight(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	old, phase1, phase2, after := managerOver(t, k1), managerOver(t, k1, k2), managerOver(t, k2, k1), managerOver(t, k2)
	for _, pair := range [][2]*token.Manager{{old, phase1}, {phase1, phase2}} {
		for _, order := range [][2]*token.Manager{pair, {pair[1], pair[0]}} {
			st := newSpy()
			tok := issue(t, order[0], st, subject)
			g, err := order[1].Check(t.Context(), st, tok, now)
			wantGrant(t, "Check by the other instance", subject, g, err)
			g, err = order[1].Consume(t.Context(), st, tok, now)
			wantGrant(t, "Consume by the other instance", subject, g, err)
			for _, m := range order {
				g, err = m.Consume(t.Context(), st, tok, now)
				wantRefused(t, "the second Consume", g, err)
			}
		}
	}
	// The last step ends what was still made under the old key, and only that.
	st := newSpy()
	fresh := issue(t, phase2, st, subject)
	g, err := after.Consume(t.Context(), st, fresh, now)
	wantGrant(t, "a token of the new key after the old one is gone", subject, g, err)
}
