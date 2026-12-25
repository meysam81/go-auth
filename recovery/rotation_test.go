package recovery_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

// instance is the scene's manager on another ring: another process that serves
// from the same store.
func (s *scene) instance(tb testing.TB, ring *keyring.Ring) *scene {
	tb.Helper()
	cfg := s.cfg
	cfg.Ring = ring
	return &scene{m: newManager(tb, cfg), st: s.st, log: s.log, cfg: cfg}
}

// rollout is one service while a key is replaced: before it, while the new key is
// known everywhere, once it is active, and when the old one is gone.
type rollout struct{ old, phase1, phase2, after *scene }

func newRollout(tb testing.TB) rollout {
	tb.Helper()
	k1, k2 := keyOf(tb, "k1"), keyOf(tb, "k2")
	s := newScene(tb)
	return rollout{
		old:    s.instance(tb, ringOf(tb, k1)),
		phase1: s.instance(tb, ringOf(tb, k1, k2)),
		phase2: s.instance(tb, ringOf(tb, k2, k1)),
		after:  s.instance(tb, ringOf(tb, k2)),
	}
}

func TestOldKeySheetSpendsAfterPromotion(t *testing.T) {
	t.Parallel()
	r := newRollout(t)
	codes := r.old.generated(t, subject).Codes
	r.phase1.spend(t, "an old sheet before the promotion", subject, codes[0].Reveal())
	r.phase2.spend(t, "an old sheet after the promotion", subject, codes[1].Reveal())
	// The attack: spend a code again on an instance that has another active key.
	for _, spent := range codes[:2] {
		for _, s := range []*scene{r.old, r.phase1, r.phase2} {
			s.refused(t, "a code spent on another instance", subject, spent.Reveal(), audit.ReasonUnknown)
		}
	}
	codes = r.phase2.generated(t, subject).Codes
	r.phase1.spend(t, "a new sheet on an instance that waits for the promotion", subject, codes[0].Reveal())
	r.phase2.refused(t, "a code spent on another instance", subject, codes[0].Reveal(), audit.ReasonUnknown)
	r.after.spend(t, "a new sheet once the old key is gone", subject, codes[1].Reveal())
}

func TestSpend_EveryRingKeyIsAsked(t *testing.T) {
	t.Parallel()
	keys := []keyring.Key{keyOf(t, "k1"), keyOf(t, "k2"), keyOf(t, "k3"), keyOf(t, "k4")}
	s := newScene(t)
	all := s.instance(t, ringOf(t, keys...))
	for _, k := range keys {
		code := s.instance(t, ringOf(t, k)).generated(t, subject).Codes[0].Reveal()
		if err := all.m.Check(t.Context(), all.st, subject, code, now); err != nil {
			t.Errorf("a sheet made under %s: Check: %v", k.ID, err)
		}
		all.spend(t, "a sheet made under "+k.ID, subject, code)
	}
}

// A code names no key, so nothing tells one of a dropped key from a wrong one.
func TestDroppedKeyVoidsTheSheet(t *testing.T) {
	t.Parallel()
	r := newRollout(t)
	codes := r.old.generated(t, subject).Codes
	for _, code := range codes {
		r.after.refused(t, "a sheet whose key is gone", subject, code.Reveal(), audit.ReasonUnknown)
	}
	if left := r.after.held(t, subject).Remaining; left != count {
		t.Errorf("%d codes are left, want %d", left, count)
	}
	if in := recovery.FingerprintInputs(r.after.held(t, subject)); !in.Any() {
		t.Error("the sheet is no longer held")
	}
	r.phase2.spend(t, "the key is back", subject, codes[0].Reveal())
}
