package attempt

import (
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// untouched is a store that no call may reach.
type untouched struct{ t *testing.T }

func (u untouched) called() { u.t.Helper(); u.t.Error("the store was called") }

func (u untouched) Hit(context.Context, string, time.Duration, time.Time) (Count, error) {
	u.called()
	return Count{}, nil
}

func (u untouched) Peek(context.Context, string, time.Time) (Count, error) {
	u.called()
	return Count{}, nil
}
func (u untouched) Reset(context.Context, string) error            { u.called(); return nil }
func (u untouched) Mark(context.Context, string, time.Time) error  { u.called(); return nil }
func (u untouched) Marked(context.Context, []string) (bool, error) { u.called(); return false, nil }
func (u untouched) Unmark(context.Context, []string) error         { u.called(); return nil }

type unlogged struct{ t *testing.T }

func (u unlogged) Log(context.Context, audit.Event) error {
	u.t.Error("an event was recorded")
	return nil
}

// A key that cannot be made refuses the call before anything is spent or
// recorded. The constructors rule it out, so the ring is taken away afterwards.
func TestKeyError_RefusesBeforeStorage(t *testing.T) {
	t.Parallel()
	limit := Limit{Max: 1, Window: time.Hour}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "k", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(Config{Ring: ring, Audit: unlogged{t}, Name: "mail", Limit: limit})
	if err != nil {
		t.Fatal(err)
	}
	l.budget.ring = nil
	if k, err := l.Key("part"); err == nil || k != (Key{}) {
		t.Errorf("Key = %v, %v, want an error", k, err)
	}

	client, now := netip.MustParseAddr("2001:db8::1"), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		of    func(g *PasswordGuard) *budget
		calls string // the methods that use its keys
	}{
		{"pair", func(g *PasswordGuard) *budget { return &g.pair }, "Begin Succeeded Lift"},
		{"identifier", func(g *PasswordGuard) *budget { return &g.ident }, "Begin Succeeded Lift"},
		{"narrow", func(g *PasswordGuard) *budget { return &g.narrow }, "Begin ChargeSources"},
		{"wide", func(g *PasswordGuard) *budget { return &g.wide }, "Begin ChargeSources"},
	} {
		g, err := NewPasswordGuard(PasswordConfig{
			Ring: ring, Audit: unlogged{t}, Name: "sign-in", Pair: limit, SourceNarrow: limit, SourceWide: limit,
			Identifier: Thresholds{Friction: 1, Ceiling: 2, Stop: 3, Window: time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		tc.of(g).ring = nil
		s, ctx := untouched{t}, t.Context()
		if gate, err := g.Begin(ctx, s, s, "who", client, now); err == nil || gate != (Gate{}) {
			t.Errorf("%s: Begin = %+v, %v, want an error and the zero Gate", tc.name, gate, err)
		}
		if tc.calls == "Begin ChargeSources" {
			if err := g.ChargeSources(ctx, s, client, Proceed, false, now); err == nil {
				t.Errorf("%s: ChargeSources: no error", tc.name)
			}
			continue
		}
		if err := g.Succeeded(ctx, s, "who", client); err == nil {
			t.Errorf("%s: Succeeded: no error", tc.name)
		}
		if err := g.Lift(ctx, s, s, "who", client); err == nil {
			t.Errorf("%s: Lift: no error", tc.name)
		}
	}
}
