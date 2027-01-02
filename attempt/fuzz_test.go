package attempt_test

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

// Two lists of parts give one key exactly when they are equal, and a list with an
// empty part gives none.
func FuzzKey_FramingSeparatesParts(f *testing.F) {
	f.Add("a", "bc", "", uint8(1))
	f.Add("ab", "c", "d", uint8(1))
	f.Add("\x00\x00\x00\x01a", "b", "c", uint8(4))
	f.Add("owner@example.com", "192.0.2.1/32", "x", uint8(200))
	l := newRig(f, attempt.Limit{Max: 1, Window: time.Hour}).Limiter
	f.Fuzz(func(t *testing.T, a, b, c string, cut uint8) {
		whole := a + b + c
		at := min(int(cut), len(whole))
		lists := [][]string{{a, b, c}, {a + b, c}, {a, b + c}, {whole}, {whole[:at], whole[at:]}, {c, b, a}}
		type made struct {
			parts []string
			key   attempt.Key
		}
		var earlier []made
		for _, parts := range lists {
			k, err := l.Key(parts...)
			if refused := slices.Contains(parts, ""); refused != (err != nil) || refused != (k == attempt.Key{}) {
				t.Fatalf("Key(%q) = %v, %v", parts, k, err)
			}
			if err != nil {
				continue
			}
			for _, e := range earlier {
				if same := slices.Equal(parts, e.parts); same != (k == e.key) {
					t.Fatalf("%q and %q: one key %v, want %v", parts, e.parts, k == e.key, same)
				}
			}
			earlier = append(earlier, made{parts, k})
		}
	})
}

func FuzzNetwork(f *testing.F) {
	mapped := four.As16()
	first, wide := six.As16(), netip.MustParseAddr("fe80::1").As16()
	f.Add([]byte{192, 0, 2, 1}, "")
	f.Add(mapped[:], "eth0")
	f.Add(first[:], "")
	f.Add(wide[:], "eth0")
	f.Add([]byte{1, 2, 3}, "")
	f.Fuzz(func(t *testing.T, b []byte, zone string) {
		a, ok := netip.AddrFromSlice(b)
		a = a.WithZone(zone)
		n := attempt.Network(a)
		narrow, wide := n.Strings()
		if !ok {
			if n != (attempt.Networks{}) || narrow != "" || wide != "" {
				t.Fatalf("Network of %d bytes = %+v", len(b), n)
			}
			return
		}
		plain := a.WithZone("").Unmap()
		is4 := plain.Is4()
		bits := map[bool]int{true: 32, false: 64}[is4]
		if n.Narrow.Bits() != bits || !n.Narrow.Contains(plain) || n.Narrow != n.Narrow.Masked() {
			t.Fatalf("Narrow of %v = %v", a, n.Narrow)
		}
		if is4 == n.Wide.IsValid() || is4 != (wide == "") {
			t.Fatalf("Wide of %v = %v, %q", a, n.Wide, wide)
		}
		if !is4 && (n.Wide.Bits() != 48 || !n.Wide.Contains(plain) || n.Wide != n.Wide.Masked()) {
			t.Fatalf("Wide of %v = %v", a, n.Wide)
		}
		for s, p := range map[string]netip.Prefix{narrow: n.Narrow, wide: n.Wide} {
			if back, err := netip.ParsePrefix(s); s != "" && (err != nil || back != p) {
				t.Fatalf("%q reads back as %v, %v, want %v", s, back, err, p)
			}
		}
		if again := attempt.Network(n.Narrow.Addr()); again != n {
			t.Fatalf("Network of the first address of %v = %+v, want %+v", n.Narrow, again, n)
		}
	})
}

// Whatever a store answers, Hit passes only for one to Max hits of an open
// window, and refuses only for more of them.
func FuzzLimiter_FaultyCountIsNeverAPass(f *testing.F) {
	f.Add(0, int64(time.Hour), uint16(5))
	f.Add(1, int64(0), uint16(5))
	f.Add(1, int64(1), uint16(1))
	f.Add(5, int64(time.Hour), uint16(5))
	f.Add(6, int64(time.Hour), uint16(5))
	f.Add(-1, int64(-1), uint16(0))
	ring := newRings(f).old
	f.Fuzz(func(t *testing.T, n int, closeOffset int64, limit uint16) {
		highest := max(int(limit), 1) // a Limiter allows no fewer
		l := newLimiter(t, attempt.Config{Ring: ring, Audit: audit.Discard(), Name: "mail", Limit: attempt.Limit{Max: highest, Window: time.Hour}})
		answer := attempt.Count{N: n, ResetAt: future.Add(time.Duration(closeOffset))}
		store := &probeStore{answer: func(int, call, attempt.Count) attempt.Count { return answer }}
		k := keyOf(t, l, "subject")
		open := closeOffset > 0
		for _, tc := range []struct {
			method string
			do     func() (attempt.Count, error)
			passes bool
			spent  bool
		}{
			{"Hit", func() (attempt.Count, error) { return l.Hit(t.Context(), store, k, future) }, open && n >= 1 && n <= highest, open && n > highest},
			{"Peek", func() (attempt.Count, error) { return l.Peek(t.Context(), store, k, future) }, open && n >= 1 && n < highest, open && n >= highest},
		} {
			got, err := tc.do()
			if (err == nil) != tc.passes || errors.Is(err, attempt.ErrExceeded) != tc.spent {
				t.Fatalf("%s of a store that answers %+v, limit %d: error = %v", tc.method, answer, highest, err)
			}
			want := answer
			if !tc.passes && !tc.spent {
				want = attempt.Count{}
			}
			if got != want {
				t.Fatalf("%s = %+v, want %+v", tc.method, got, want)
			}
		}
	})
}

// modelWindow is a window of the model.
type modelWindow struct {
	n      int
	closes time.Time
}

// model is the guard and its store written again from the contract, over plain
// names. failAt is the store call that fails, from 0; no call does when it is
// negative.
type model struct {
	windows map[string]modelWindow
	marks   map[string]bool
	failAt  int
}

// fails counts one store call and reports whether it is the one that fails.
func (m *model) fails() bool {
	m.failAt--
	return m.failAt == -1
}

func (m *model) held(name string, now time.Time) modelWindow {
	if w := m.windows[name]; w.closes.After(now) {
		return w
	}
	return modelWindow{}
}

func (m *model) hit(name string, length time.Duration, now time.Time) (modelWindow, bool) {
	if m.fails() {
		return modelWindow{}, false
	}
	w := m.held(name, now)
	if w.n == 0 {
		w.closes = now.Add(length)
	}
	w.n++
	m.windows[name] = w
	return w, true
}

// modelClient is a client of the model: its networks by name.
type modelClient struct {
	addr         netip.Addr
	narrow, wide string
}

func (m *model) begin(id string, c modelClient, now time.Time) (attempt.Gate, bool) {
	var retry time.Time
	for _, s := range []struct {
		name string
		most int
	}{{c.narrow, 3}, {c.wide, 4}} {
		if s.name == "" {
			continue
		}
		if m.fails() {
			return attempt.Gate{}, false
		}
		if w := m.held(s.name, now); w.n >= s.most && w.closes.After(retry) {
			retry = w.closes
		}
	}
	if !retry.IsZero() {
		return attempt.Gate{Decision: attempt.Blocked, RetryAt: retry}, true
	}
	pair, ok := m.hit(id+" "+c.narrow, 15*time.Minute, now)
	if !ok {
		return attempt.Gate{}, false
	}
	if pair.n > 2 {
		return attempt.Gate{Decision: attempt.Blocked, RetryAt: pair.closes}, true
	}
	if m.fails() { // Marked
		return attempt.Gate{}, false
	}
	marked := m.marks[id]
	ident, ok := m.hit(id, 2*time.Hour, now)
	if !ok {
		return attempt.Gate{}, false
	}
	if marked || ident.n > 4 {
		if m.fails() { // Mark
			return attempt.Gate{}, false
		}
		m.marks[id] = true
	}
	switch {
	case ident.n > 7:
		return attempt.Gate{Decision: attempt.Closed}, true
	case marked || ident.n > 4:
		return attempt.Gate{Decision: attempt.Ceiling}, true
	case ident.n > 2:
		return attempt.Gate{Decision: attempt.Friction}, true
	}
	return attempt.Gate{Decision: attempt.Proceed}, true
}

func (m *model) charge(c modelClient, now time.Time) bool {
	_, narrow := m.hit(c.narrow, time.Hour, now)
	if c.wide == "" {
		return narrow
	}
	_, wide := m.hit(c.wide, 90*time.Minute, now)
	return narrow && wide
}

// FuzzPasswordGuard_AgainstModel reads each byte as an attempt, a charge, a
// success, a lift, a sweep, a step of the clock or a store failure, over two
// identifiers and three clients, two of them in one /48.
func FuzzPasswordGuard_AgainstModel(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 0})
	f.Add([]byte{1, 1, 1, 17, 17, 33, 33, 6, 1, 17, 33})
	f.Add([]byte{0, 0, 16, 16, 32, 32, 14, 0, 16, 32, 6, 5, 0, 3, 0, 4, 0})
	f.Add([]byte{7, 23, 39, 55, 71, 87, 103, 119, 135, 0, 2, 18, 34, 22, 0, 30, 0})
	// A right password that is refused as a mismatch, at every decision, and stale decisions.
	f.Add([]byte{129, 129, 145, 145, 161, 161, 129, 129, 145, 145, 161, 161, 3, 129})
	f.Add([]byte{2, 34, 66, 98, 130, 162, 194, 226, 10, 42, 74, 106})
	rs := newRings(f)
	ids := []string{who, "nobody@example.com"}
	marks := make(map[string]string) // the store key of each identifier's mark
	for _, id := range ids {
		marks[id] = refKey(rs.k2, "k2", "attempt.guard.sign-in.ident", id)
	}
	clients := []modelClient{
		{four, "four", ""},
		{six, "six a", "six"},
		{netip.MustParseAddr("2001:db8:1:3::9"), "six b", "six"},
	}
	steps := []time.Duration{time.Minute, 20 * time.Minute, 61 * time.Minute, 3 * time.Hour, -time.Minute, -time.Hour, 91 * day, time.Microsecond}
	f.Fuzz(func(t *testing.T, ops []byte) {
		store := &probeStore{}
		events := &recorder{store: store}
		g := newGuard(t, attempt.PasswordConfig{
			Ring: rs.phase2, Audit: events, Name: "sign-in",
			Pair:         attempt.Limit{Max: 2, Window: 15 * time.Minute},
			Identifier:   attempt.Thresholds{Friction: 2, Ceiling: 4, Stop: 7, Window: 2 * time.Hour},
			SourceNarrow: attempt.Limit{Max: 3, Window: time.Hour},
			SourceWide:   attempt.Limit{Max: 4, Window: 90 * time.Minute},
		})
		m := &model{windows: make(map[string]modelWindow), marks: make(map[string]bool)}
		ctx, now := t.Context(), future.Truncate(time.Microsecond)
		for i, op := range ops[:min(len(ops), 256)] {
			kind, id, c := op%8, ids[op/8%2], clients[op/16%3]
			failAt := -1
			if kind == 7 {
				failAt = int(op / 8 % 8)
			}
			m.failAt = failAt
			store.forget()
			store.fail = failCall(failAt, errStore)
			settled := func(what string, err error, ok bool) {
				if (err == nil) != ok {
					t.Fatalf("op %d, %s: error = %v, want success %v", i, what, err, ok)
				}
			}
			switch kind {
			case 0, 1, 7: // an attempt; after 1, with a wrong password
				gate, err := g.Begin(ctx, store, store, id, c.addr, now)
				want, ok := m.begin(id, c, now)
				settled("Begin", err, ok)
				if gate.Decision != want.Decision || !gate.RetryAt.Equal(want.RetryAt) {
					t.Fatalf("op %d: Gate = %+v, want %+v", i, gate, want)
				}
				if kind == 1 && gate.Decision != attempt.Blocked && gate.Decision != attempt.DecisionUnset {
					charge(t, g, m, store, events, c, gate.Decision, op&128 != 0, now, i)
				}
			case 2: // a charge under any decision, a stale one, of which one hit may fail
				m.failAt = int(op / 8 % 4)
				store.fail = failCall(m.failAt, errStore)
				d := []attempt.Decision{attempt.Proceed, attempt.Friction, attempt.Ceiling, attempt.Closed}[op/32%4]
				charge(t, g, m, store, events, c, d, op&128 != 0, now, i)
			case 3:
				settled("Succeeded", g.Succeeded(ctx, store, id, c.addr), true)
				delete(m.windows, id)
				delete(m.windows, id+" "+c.narrow)
			case 4:
				settled("Lift", g.Lift(ctx, store, store, id, c.addr), true)
				delete(m.marks, id)
				delete(m.windows, id)
				delete(m.windows, id+" "+c.narrow)
			case 5: // which also shows to a clock that is set back later
				if _, err := store.Sweep(ctx, now, 1000); err != nil {
					t.Fatal(err)
				}
				for name, w := range m.windows {
					if !w.closes.After(now) {
						delete(m.windows, name)
					}
				}
			case 6:
				now = now.Add(steps[op/8%8])
			}
			for _, id := range ids {
				marked, err := store.MemoryStore.Marked(ctx, []string{marks[id]})
				if err != nil || marked != m.marks[id] {
					t.Fatalf("op %d: marked = %v, %v, want %v", i, marked, err, m.marks[id])
				}
			}
		}
	})
}

// charge settles an attempt that did not sign in, against the model: a match is
// counted as a mismatch is, and only Closed takes none.
func charge(t *testing.T, g *attempt.PasswordGuard, m *model, store *probeStore, events *recorder,
	c modelClient, d attempt.Decision, matched bool, now time.Time, i int,
) {
	t.Helper()
	events.events() // forget what came before
	calls := len(store.made())
	err := g.ChargeSources(t.Context(), store, c.addr, d, matched, now)
	if d == attempt.Closed && matched {
		if recorded := events.events(); err == nil || len(recorded) != 0 || len(store.made()) != calls {
			t.Fatalf("op %d: a match at Closed: error = %v, events %+v, %d calls", i, err, recorded, len(store.made())-calls)
		}
		return
	}
	if ok := m.charge(c, now); (err == nil) != ok {
		t.Fatalf("op %d, ChargeSources(%d, %t): error = %v, want success %v", i, d, matched, err, ok)
	}
	name := map[attempt.Decision]string{attempt.Proceed: "proceed", attempt.Friction: "friction", attempt.Ceiling: "ceiling", attempt.Closed: "closed"}[d]
	got := events.events()
	if len(got) != 1 || got[0] != (audit.PasswordRefused{Decision: name, Matched: matched}) {
		t.Fatalf("op %d: events of the charge = %+v", i, got)
	}
	want := 1
	if c.wide != "" {
		want = 2
	}
	if made := store.made()[calls:]; len(made) != want {
		t.Fatalf("op %d, ChargeSources(%d, %t): calls = %+v", i, d, matched, made)
	}
}
