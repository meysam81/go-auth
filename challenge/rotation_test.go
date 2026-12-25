package challenge_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Two instances at different steps of a two-phase rotation accept each other's
// tokens.
func TestRotation_TokenInFlight(t *testing.T) {
	t.Parallel()
	oldKey, newKey := keyOf(t, "old"), keyOf(t, "new")
	before := func(c *challenge.Config) { c.Ring = ringOf(t, oldKey, newKey) } // the new key is shipped
	w := newWorld(t, before)
	cfg := w.cfg
	cfg.Ring = ringOf(t, newKey, oldKey) // and promoted
	after := newManager(t, cfg)
	for name, m := range map[string][2]*challenge.Manager{"forward": {w.m, after}, "back": {after, w.m}} {
		h, err := m[0].Start(w.ctx, w.st, w.request(alice, challenge.SignIn), w.now)
		if err != nil {
			t.Fatal(err)
		}
		w.quiet()
		a, err := m[1].Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		asked := argument[[]keyring.Digest](w, "Find")
		active := map[*challenge.Manager]string{w.m: "old", after: "new"}[m[1]]
		if first, _ := asked[0].KeyID(); len(asked) != 2 || first != active {
			t.Errorf("%s: %d digests were asked for, the first of key %q", name, len(asked), first)
		}
		code := w.person(alice).code()
		if _, err = m[1].Complete(w.ctx, w.st, w.person(alice).state(), a, &code, w.now); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		w.quiet()
		for _, again := range m {
			_, err = again.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			w.wantInvalid(err, audit.ReasonUnknown)
		}
	}
}

func TestRotation_AdvanceMovesToTheActiveKey(t *testing.T) {
	t.Parallel()
	oldKey, newKey := keyOf(t, "old"), keyOf(t, "new")
	w := newWorld(t, func(c *challenge.Config) { c.Ring = ringOf(t, oldKey) })
	h := w.start(alice, challenge.SignIn)
	w.cfg.Ring = ringOf(t, newKey, oldKey)
	w.ring, w.m = w.cfg.Ring, newManager(t, w.cfg)
	a := w.open(h.Token, challenge.ExpectSignIn())
	w.quiet()
	next := w.advance(a, challenge.Step{Stage: "next"})
	s := argument[challenge.Advance](w, "Advance")
	if from, _ := s.Token.KeyID(); from != "old" {
		t.Errorf("the step replaces a digest of key %q", from)
	}
	if to, _ := s.Next.KeyID(); to != "new" {
		t.Errorf("the next digest is of key %q", to)
	}
	w.cfg.Ring = ringOf(t, newKey) // the old key is gone, and the exchange goes on
	w.ring, w.m = w.cfg.Ring, newManager(t, w.cfg)
	w.open(next.Token, challenge.ExpectSignIn().At("next"))
}

func TestRotation_DroppedKeyRefuses(t *testing.T) {
	t.Parallel()
	oldKey, newKey := keyOf(t, "old"), keyOf(t, "new")
	w := newWorld(t, func(c *challenge.Config) { c.Ring = ringOf(t, oldKey, newKey) })
	with := w.m
	h := w.start(alice, challenge.SignIn)
	before := w.snapshot(h.Token)
	cfg := w.cfg
	cfg.Ring = ringOf(t, newKey)
	w.m = newManager(t, cfg)
	w.quiet()
	_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	w.wantInvalid(err, audit.ReasonUnknown)
	if after := w.snapshot(h.Token); after != before {
		t.Error("something was spent")
	}
	w.m = with
	w.open(h.Token, challenge.ExpectSignIn())
}
