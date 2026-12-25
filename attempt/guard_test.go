package attempt_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const who = "owner@example.com"

var (
	four = netip.MustParseAddr("192.0.2.1")
	six  = netip.MustParseAddr("2001:db8:1:2::9")
)

// passwordConfig is the guard of these tests. Friction, Ceiling and Stop are
// above Pair.Max, so one source reaches none of them.
func passwordConfig(ring *keyring.Ring, log audit.Logger) attempt.PasswordConfig {
	return attempt.PasswordConfig{
		Ring:         ring,
		Audit:        log,
		Name:         "sign-in",
		Pair:         attempt.Limit{Max: 5, Window: 15 * time.Minute},
		Identifier:   attempt.Thresholds{Friction: 6, Ceiling: 10, Stop: 20, Window: day},
		SourceNarrow: attempt.Limit{Max: 8, Window: time.Hour},
		SourceWide:   attempt.Limit{Max: 12, Window: 2 * time.Hour},
	}
}

func newGuard(tb testing.TB, cfg attempt.PasswordConfig) *attempt.PasswordGuard {
	tb.Helper()
	g, err := attempt.NewPasswordGuard(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return g
}

// guardRig is a guard with the store and the logger around it.
type guardRig struct {
	*attempt.PasswordGuard
	rings rings
	store *probeStore
	log   *recorder
}

func newGuardRig(tb testing.TB, edits ...func(*attempt.PasswordConfig)) *guardRig {
	tb.Helper()
	store := &probeStore{}
	r := &guardRig{rings: newRings(tb), store: store, log: &recorder{store: store}}
	cfg := passwordConfig(r.rings.old, r.log)
	for _, edit := range edits {
		edit(&cfg)
	}
	r.PasswordGuard = newGuard(tb, cfg)
	return r
}

// keyOf is the store key of a guard budget under k1, the active key of the ring
// a guardRig has.
func (r *guardRig) keyOf(budget string, parts ...string) string {
	return refKey(r.rings.k1, "k1", "attempt.guard.sign-in."+budget, parts...)
}

func (r *guardRig) begin(t *testing.T, identifier string, client netip.Addr, now time.Time) attempt.Gate {
	t.Helper()
	gate, err := r.Begin(t.Context(), r.store, r.store, identifier, client, now)
	if err != nil {
		t.Fatalf("Begin(%s, %v): %v", identifier, client, err)
	}
	return gate
}

// fill puts hits in a window of key that closes at closes.
func (r *guardRig) fill(tb testing.TB, key string, hits int, closes time.Time) {
	tb.Helper()
	opened := closes.Add(-time.Minute)
	for range hits {
		if _, err := r.store.MemoryStore.Hit(tb.Context(), key, time.Minute, opened); err != nil {
			tb.Fatal(err)
		}
	}
}

// spent is the count of key at now.
func (r *guardRig) spent(t *testing.T, key string, now time.Time) int {
	t.Helper()
	c, err := r.store.MemoryStore.Peek(t.Context(), key, now)
	if err != nil {
		t.Fatal(err)
	}
	return c.N
}

func (r *guardRig) isMarked(t *testing.T, key string) bool {
	t.Helper()
	marked, err := r.store.MemoryStore.Marked(t.Context(), []string{key})
	if err != nil {
		t.Fatal(err)
	}
	return marked
}

// source returns a different IPv4 client for each i.
func source(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
}

func requireGate(t *testing.T, why string, got attempt.Gate, d attempt.Decision, retry time.Time) {
	t.Helper()
	if got.Decision != d || !got.RetryAt.Equal(retry) {
		t.Errorf("%s: Gate = %+v, want decision %d and RetryAt %v", why, got, d, retry)
	}
}

// A deployment may keep Stop as a plain number in its settings, so the value
// that means "never stop comparing" is part of the contract.
func TestNoStop_IsMinusOne(t *testing.T) {
	t.Parallel()
	if attempt.NoStop != -1 {
		t.Errorf("NoStop = %d, want -1", attempt.NoStop)
	}
}

func TestNewPasswordGuard_Refusals(t *testing.T) {
	t.Parallel()
	ring := newRings(t).old
	valid := func() attempt.PasswordConfig { return passwordConfig(ring, audit.Discard()) }
	newGuard(t, valid())

	type refusal struct {
		name, field string
		edit        func(*attempt.PasswordConfig)
	}
	refusals := make([]refusal, 0, 64)
	add := func(name, field string, edit func(*attempt.PasswordConfig)) {
		refusals = append(refusals, refusal{name, field, edit})
	}
	add("nil ring", "Ring", func(c *attempt.PasswordConfig) { c.Ring = nil })
	add("zero ring", "Ring", func(c *attempt.PasswordConfig) { c.Ring = &keyring.Ring{} })
	add("nil logger", "Audit", func(c *attempt.PasswordConfig) { c.Audit = nil })
	add("typed nil logger", "Audit", func(c *attempt.PasswordConfig) { c.Audit = (*recorder)(nil) })
	for why, name := range badNames(40) {
		add("name: "+why, "Name", func(c *attempt.PasswordConfig) { c.Name = name })
	}
	limits := map[string]func(*attempt.PasswordConfig) *attempt.Limit{
		"Pair":         func(c *attempt.PasswordConfig) *attempt.Limit { return &c.Pair },
		"SourceNarrow": func(c *attempt.PasswordConfig) *attempt.Limit { return &c.SourceNarrow },
		"SourceWide":   func(c *attempt.PasswordConfig) *attempt.Limit { return &c.SourceWide },
	}
	for field, limit := range limits {
		for _, n := range []int{-1, 0, 1_000_001} {
			add(fmt.Sprintf("%s.Max %d", field, n), field+".Max", func(c *attempt.PasswordConfig) { limit(c).Max = n })
		}
		for _, w := range []time.Duration{0, time.Second - 1, 31*day + 1} {
			add(fmt.Sprintf("%s.Window %v", field, w), field+".Window", func(c *attempt.PasswordConfig) { limit(c).Window = w })
		}
	}
	for _, n := range []int{-1, 0} {
		add(fmt.Sprintf("Friction %d", n), "Identifier.Friction", func(c *attempt.PasswordConfig) { c.Identifier.Friction = n })
	}
	for _, n := range []int{-1, 0, 5, 6, 101} {
		add(fmt.Sprintf("Ceiling %d above a Friction of 6", n), "Identifier.Ceiling", func(c *attempt.PasswordConfig) {
			c.Identifier.Ceiling, c.Identifier.Stop = n, attempt.NoStop
		})
	}
	for _, n := range []int{-2, 0, 9, 10, 1_000_001} {
		add(fmt.Sprintf("Stop %d above a Ceiling of 10", n), "Identifier.Stop", func(c *attempt.PasswordConfig) { c.Identifier.Stop = n })
	}
	for _, w := range []time.Duration{0, time.Hour - 1, 90*day + 1} {
		add(fmt.Sprintf("Identifier.Window %v", w), "Identifier.Window", func(c *attempt.PasswordConfig) { c.Identifier.Window = w })
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := valid()
			tc.edit(&cfg)
			g, err := attempt.NewPasswordGuard(cfg)
			requirePlain(t, "NewPasswordGuard", err)
			if g != nil {
				t.Error("NewPasswordGuard returned a guard beside its error")
			}
			if err != nil && !strings.Contains(err.Error(), "PasswordConfig."+tc.field) {
				t.Errorf("error %q does not name the field %s", err, tc.field)
			}
		})
	}

	accepted := []func(*attempt.PasswordConfig){
		func(c *attempt.PasswordConfig) { c.Identifier.Friction = 1 },
		func(c *attempt.PasswordConfig) { c.Identifier.Ceiling, c.Identifier.Stop = 100, 101 },
		func(c *attempt.PasswordConfig) { c.Identifier.Ceiling, c.Identifier.Stop = 7, 8 },
		func(c *attempt.PasswordConfig) { c.Identifier.Stop = 1_000_000 },
		func(c *attempt.PasswordConfig) { c.Identifier.Stop = attempt.NoStop },
		func(c *attempt.PasswordConfig) { c.Identifier.Window = time.Hour },
		func(c *attempt.PasswordConfig) { c.Identifier.Window = 90 * day },
	}
	for _, name := range goodNames(40) {
		accepted = append(accepted, func(c *attempt.PasswordConfig) { c.Name = name })
	}
	for limit := range maps.Values(limits) {
		accepted = append(accepted,
			func(c *attempt.PasswordConfig) { *limit(c) = attempt.Limit{Max: 1, Window: time.Second} },
			func(c *attempt.PasswordConfig) { *limit(c) = attempt.Limit{Max: 1_000_000, Window: 31 * day} },
		)
	}
	for _, edit := range accepted {
		cfg := valid()
		edit(&cfg)
		newGuard(t, cfg)
	}
}

func TestBegin_CallOrder(t *testing.T) {
	t.Parallel()
	const narrow4, narrow6, wide6 = "192.0.2.1/32", "2001:db8:1:2::/64", "2001:db8:1::/48"
	for _, tc := range []struct {
		name    string
		client  netip.Addr
		prepare func(r *guardRig, k func(budget string, parts ...string) string)
		want    func(k, k1 func(budget string, parts ...string) string) []call
	}{
		{"IPv4", four, nil, func(k, k1 func(string, ...string) string) []call {
			return []call{
				{"Peek", []string{k("narrow", narrow4)}, future},
				{"Hit", []string{k("pair", who, narrow4)}, future},
				{"Marked", []string{k("ident", who), k1("ident", who)}, time.Time{}},
				{"Hit", []string{k("ident", who)}, future},
			}
		}},
		{"IPv6", six, nil, func(k, k1 func(string, ...string) string) []call {
			return []call{
				{"Peek", []string{k("narrow", narrow6)}, future},
				{"Peek", []string{k("wide", wide6)}, future},
				{"Hit", []string{k("pair", who, narrow6)}, future},
				{"Marked", []string{k("ident", who), k1("ident", who)}, time.Time{}},
				{"Hit", []string{k("ident", who)}, future},
			}
		}},
		{"past the ceiling", four, func(r *guardRig, k func(string, ...string) string) {
			r.fill(t, k("ident", who), 10, future.Add(time.Hour))
		}, func(k, k1 func(string, ...string) string) []call {
			return []call{
				{"Peek", []string{k("narrow", narrow4)}, future},
				{"Hit", []string{k("pair", who, narrow4)}, future},
				{"Marked", []string{k("ident", who), k1("ident", who)}, time.Time{}},
				{"Hit", []string{k("ident", who)}, future},
				{"Mark", []string{k("ident", who)}, future},
			}
		}},
		{"a reached source", six, func(r *guardRig, k func(string, ...string) string) {
			r.fill(t, k("narrow", narrow6), 8, future.Add(time.Hour))
		}, func(k, _ func(string, ...string) string) []call {
			return []call{
				{"Peek", []string{k("narrow", narrow6)}, future},
				{"Peek", []string{k("wide", wide6)}, future},
			}
		}},
		{"an exceeded pair", four, func(r *guardRig, k func(string, ...string) string) {
			r.fill(t, k("pair", who, narrow4), 5, future.Add(time.Hour))
		}, func(k, _ func(string, ...string) string) []call {
			return []call{
				{"Peek", []string{k("narrow", narrow4)}, future},
				{"Hit", []string{k("pair", who, narrow4)}, future},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// k2 is active and given last: its key comes first all the same.
			r := newGuardRig(t)
			r.PasswordGuard = newGuard(t, passwordConfig(r.rings.phase2, r.log))
			k := func(budget string, parts ...string) string {
				return refKey(r.rings.k2, "k2", "attempt.guard.sign-in."+budget, parts...)
			}
			if tc.prepare != nil {
				tc.prepare(r, k)
			}
			r.begin(t, who, tc.client, future)
			same := func(a, b call) bool {
				return a.method == b.method && slices.Equal(a.keys, b.keys) && a.now.Equal(b.now)
			}
			if got, want := r.store.made(), tc.want(k, r.keyOf); !slices.EqualFunc(got, want, same) {
				t.Errorf("store calls = %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestBegin_DecisionBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		n, stop    int
		want, held attempt.Decision // without and with a mark
	}{
		{1, 20, attempt.Proceed, attempt.Ceiling},
		{6, 20, attempt.Proceed, attempt.Ceiling},
		{7, 20, attempt.Friction, attempt.Ceiling},
		{10, 20, attempt.Friction, attempt.Ceiling},
		{11, 20, attempt.Ceiling, attempt.Ceiling},
		{20, 20, attempt.Ceiling, attempt.Ceiling},
		{21, 20, attempt.Closed, attempt.Closed},
		{21, attempt.NoStop, attempt.Ceiling, attempt.Ceiling},
		{1_000_001, attempt.NoStop, attempt.Ceiling, attempt.Ceiling},
	} {
		for _, marked := range []bool{false, true} {
			t.Run(fmt.Sprintf("n=%d stop=%d marked=%v", tc.n, tc.stop, marked), func(t *testing.T) {
				t.Parallel()
				r := newGuardRig(t, func(c *attempt.PasswordConfig) { c.Identifier.Stop = tc.stop })
				ident, want := r.keyOf("ident", who), tc.want
				if marked {
					want = tc.held
					if err := r.store.MemoryStore.Mark(t.Context(), ident, past); err != nil {
						t.Fatal(err)
					}
				}
				r.store.answer = func(_ int, c call, got attempt.Count) attempt.Count {
					if c.method == "Hit" && c.keys[0] == ident {
						got.N = tc.n
					}
					return got
				}
				requireGate(t, "Begin", r.begin(t, who, four, future), want, time.Time{})
			})
		}
	}
}

func TestBegin_BlockedSaysWhenToReturn(t *testing.T) {
	t.Parallel()
	soon, late := future.Add(10*time.Minute), future.Add(50*time.Minute)
	for _, tc := range []struct {
		name               string
		pair, narrow, wide time.Time // the close of a budget that is used up
		want               time.Time
	}{
		{name: "pair", pair: soon, want: soon},
		{name: "narrow", narrow: soon, want: soon},
		{name: "wide", wide: soon, want: soon},
		{name: "both, the narrow one later", narrow: late, wide: soon, want: late},
		{name: "both, the wide one later", narrow: soon, wide: late, want: late},
		{name: "source before pair", narrow: soon, pair: late, want: soon},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			narrow, wide := attempt.Network(six).Strings()
			for _, b := range []struct {
				key    string
				hits   int
				closes time.Time
			}{
				{r.keyOf("pair", who, narrow), 5, tc.pair},
				{r.keyOf("narrow", narrow), 8, tc.narrow},
				{r.keyOf("wide", wide), 12, tc.wide},
			} {
				if b.closes.IsZero() { // one below the limit does not block
					r.fill(t, b.key, b.hits-1, future.Add(time.Second))
					continue
				}
				r.fill(t, b.key, b.hits, b.closes)
			}
			requireGate(t, "Begin", r.begin(t, who, six, future), attempt.Blocked, tc.want)
		})
	}
}

func TestBegin_BlockedSpendsNothingFurther(t *testing.T) {
	t.Parallel()
	narrow, _ := attempt.Network(four).Strings()

	bySource := newGuardRig(t)
	bySource.fill(t, bySource.keyOf("narrow", narrow), 8, future.Add(time.Hour))
	requireGate(t, "a reached source", bySource.begin(t, who, four, future), attempt.Blocked, future.Add(time.Hour))
	for budget, key := range map[string]string{"pair": bySource.keyOf("pair", who, narrow), "identifier": bySource.keyOf("ident", who)} {
		if n := bySource.spent(t, key, future); n != 0 {
			t.Errorf("a reached source spent %d of the %s", n, budget)
		}
	}
	if n := bySource.spent(t, bySource.keyOf("narrow", narrow), future); n != 8 {
		t.Errorf("a blocked attempt changed the source count to %d", n)
	}

	byPair := newGuardRig(t)
	byPair.fill(t, byPair.keyOf("pair", who, narrow), 5, future.Add(time.Hour))
	requireGate(t, "an exceeded pair", byPair.begin(t, who, four, future), attempt.Blocked, future.Add(time.Hour))
	if n := byPair.spent(t, byPair.keyOf("ident", who), future); n != 0 {
		t.Errorf("an exceeded pair spent %d of the identifier", n)
	}
	for _, c := range byPair.store.made() {
		if c.method == "Marked" {
			t.Error("an exceeded pair read the mark")
		}
	}
}

// The attack: guesses sent at the same moment all read a budget that none of
// them has spent yet (CWE-307). Every caller is held after its first call on the
// pair's key until all have made theirs.
func TestBegin_ParallelGuessesCannotPassThePair(t *testing.T) {
	t.Parallel()
	const callers = 64
	r := newGuardRig(t, func(c *attempt.PasswordConfig) { c.SourceNarrow.Max = 1000 })
	narrow, _ := attempt.Network(four).Strings()
	pair := r.keyOf("pair", who, narrow)
	var arrived atomic.Int32
	var late atomic.Bool
	all := make(chan struct{})
	r.store.after = func(c call) {
		if c.keys[0] != pair {
			return
		}
		if arrived.Add(1) == callers {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(10 * time.Second):
			late.Store(true)
		}
	}
	gates, errs := make([]attempt.Gate, callers), make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { gates[i], errs[i] = r.Begin(t.Context(), r.store, r.store, who, four, future) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if late.Load() {
		t.Fatal("the callers were never held together, so nothing is proved")
	}
	passed := 0
	for _, gate := range gates {
		if gate.Decision != attempt.Blocked {
			passed++
		}
	}
	if passed != 5 {
		t.Errorf("%d of %d parallel guesses passed the pair, want 5", passed, callers)
	}
}

// The attack: one client locks an owner out by failing under their identifier
// (CWE-645).
func TestBegin_OneSourceCannotExceedPairMaxOnIdentifier(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for range 1000 {
		r.begin(t, who, four, future)
	}
	if n := r.spent(t, r.keyOf("ident", who), future); n != 5 {
		t.Errorf("one source spent %d of the identifier, want 5", n)
	}
	requireGate(t, "the owner from another source", r.begin(t, who, source(1), future), attempt.Proceed, time.Time{})
}

// The attack: one client written two ways has two budgets (CWE-307).
func TestBegin_MappedAddressSharesTheBudget(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	mapped := netip.AddrFrom16(four.As16())
	r.begin(t, who, mapped, future)
	r.begin(t, who, four, future)
	narrow, _ := attempt.Network(four).Strings()
	if n := r.spent(t, r.keyOf("pair", who, narrow), future); n != 2 {
		t.Errorf("the pair counts %d of 2 attempts of one client", n)
	}
	r.fill(t, r.keyOf("narrow", narrow), 8, future.Add(time.Hour))
	for _, client := range []netip.Addr{four, mapped} {
		requireGate(t, client.String(), r.begin(t, who, client, future), attempt.Blocked, future.Add(time.Hour))
	}
}

// The attack: a stranger asks for a hundred identifiers and reads from the
// answers which of them name an account (CWE-204). The guard is not told, so the
// same history must give the same of everything, again after every window closed.
func TestBegin_SameAnswersForUnknownIdentifier(t *testing.T) {
	t.Parallel()
	type step struct {
		method string
		keys   int
		now    time.Time
	}
	rs := newRings(t)
	history := func(identifier string) ([]attempt.Gate, []step, []audit.Event) {
		r := newGuardRig(t)
		r.PasswordGuard = newGuard(t, passwordConfig(rs.phase1, r.log))
		gates := make([]attempt.Gate, 0, 54)
		for _, start := range []time.Time{future, future.Add(100 * day)} {
			for range 7 { // the last two are over the pair
				gates = append(gates, r.begin(t, identifier, four, start))
			}
			for i := range 20 {
				gates = append(gates, r.begin(t, identifier, source(i), start))
			}
			if _, err := r.store.Sweep(t.Context(), start.Add(99*day), 1000); err != nil {
				t.Fatal(err)
			}
		}
		made := r.store.made()
		steps := make([]step, 0, len(made))
		for _, c := range made {
			steps = append(steps, step{c.method, len(c.keys), c.now})
		}
		return gates, steps, r.log.events()
	}
	gates, steps, events := history(who)
	otherGates, otherSteps, otherEvents := history("nobody@example.com")
	if !slices.Equal(gates, otherGates) {
		t.Errorf("gates differ:\n%+v\n%+v", gates, otherGates)
	}
	if !slices.Equal(steps, otherSteps) {
		t.Errorf("store calls differ:\n%+v\n%+v", steps, otherSteps)
	}
	if !slices.Equal(events, otherEvents) {
		t.Errorf("events differ:\n%+v\n%+v", events, otherEvents)
	}
	seen := make(map[attempt.Decision]bool)
	for _, gate := range gates {
		seen[gate.Decision] = true
	}
	for _, d := range []attempt.Decision{attempt.Proceed, attempt.Friction, attempt.Ceiling, attempt.Closed, attempt.Blocked} {
		if !seen[d] {
			t.Errorf("the history never reached decision %d", d)
		}
	}
	if gates[len(gates)/2].Decision != attempt.Ceiling {
		t.Errorf("the first attempt after every window closed = %+v, want Ceiling", gates[len(gates)/2])
	}
}

// pastTheCeiling makes 11 attempts from different sources, one more than the
// ceiling, and returns the last gate.
func (r *guardRig) pastTheCeiling(t *testing.T, now time.Time) attempt.Gate {
	t.Helper()
	var gate attempt.Gate
	for i := range 11 {
		gate = r.begin(t, who, source(i), now)
	}
	requireGate(t, "the attempt past the ceiling", gate, attempt.Ceiling, time.Time{})
	return gate
}

// The attack: guess up to the ceiling, wait for the window to close, and go on
// as if nothing had happened.
func TestBegin_MarkOutlivesTheWindow(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	r.pastTheCeiling(t, future)
	later := future.Add(91 * day)
	if n, err := r.store.Sweep(t.Context(), later, 1000); err != nil || n == 0 {
		t.Fatalf("Sweep = %d, %v, want the closed windows", n, err)
	}
	requireGate(t, "91 days later", r.begin(t, who, source(50), later), attempt.Ceiling, time.Time{})
	if n := r.spent(t, r.keyOf("ident", who), later); n != 1 {
		t.Errorf("the identifier counts %d, want the first hit of a new window", n)
	}
}

func TestBegin_MarkIsWrittenBeforeTheDecision(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	ident := r.keyOf("ident", who)
	for i := range 11 {
		gate := r.begin(t, who, source(i), future)
		if marked, want := r.isMarked(t, ident), i == 10; marked != want {
			t.Errorf("attempt %d, answered %d: marked = %v, want %v", i+1, gate.Decision, marked, want)
		}
	}
}

func TestBegin_RefusesWithoutTouchingStorage(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for name, begin := range map[string]func(ctx context.Context) (attempt.Gate, error){
		"an empty identifier": func(ctx context.Context) (attempt.Gate, error) {
			return r.Begin(ctx, r.store, r.store, "", four, future)
		},
		"an invalid client": func(ctx context.Context) (attempt.Gate, error) {
			return r.Begin(ctx, r.store, r.store, who, netip.Addr{}, future)
		},
		"no counter, which is a store":   func(ctx context.Context) (attempt.Gate, error) { return r.Begin(ctx, nil, r.store, who, four, future) },
		"no marks, which are in a store": func(ctx context.Context) (attempt.Gate, error) { return r.Begin(ctx, r.store, nil, who, four, future) },
	} {
		gate, err := begin(t.Context())
		requirePlain(t, name, err)
		requireNames(t, err, name[strings.LastIndex(name, " ")+1:])
		requireGate(t, name, gate, attempt.DecisionUnset, time.Time{})
	}
	if calls := r.store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
	r.log.want(t, "refused arguments")
}

func TestGuard_UnusableRefuses(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for name, g := range map[string]*attempt.PasswordGuard{"nil": nil, "zero": {}} {
		gate, err := g.Begin(t.Context(), r.store, r.store, who, four, future)
		requirePlain(t, "Begin of a "+name+" guard", err)
		requireNames(t, err, "NewPasswordGuard")
		requireGate(t, name, gate, attempt.DecisionUnset, time.Time{})
		requirePlain(t, "ChargeSources of a "+name+" guard", g.ChargeSources(t.Context(), r.store, four, attempt.Proceed, false, future))
		requirePlain(t, "Succeeded of a "+name+" guard", g.Succeeded(t.Context(), r.store, who, four))
		requirePlain(t, "Lift of a "+name+" guard", g.Lift(t.Context(), r.store, r.store, who, four))
	}
	if calls := r.store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
}

// refused makes one attempt with a wrong password: it begins and, unless it is
// blocked, charges the sources.
func (r *guardRig) refused(t *testing.T, identifier string, client netip.Addr, now time.Time) attempt.Gate {
	t.Helper()
	gate := r.begin(t, identifier, client, now)
	if gate.Decision == attempt.Blocked {
		return gate
	}
	if err := r.ChargeSources(t.Context(), r.store, client, gate.Decision, false, now); err != nil {
		t.Fatal(err)
	}
	return gate
}

// The attack: guess at other accounts and sign in to an own one in between, so
// that the success refills the budget of the source (CWE-307).
func TestBegin_ValidAccountDoesNotRefillSource(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for i := range 8 {
		requireGate(t, "a guess", r.refused(t, fmt.Sprintf("victim%d@example.com", i), four, future), attempt.Proceed, time.Time{})
		if i == 7 {
			break // the source is used up, for the own account too
		}
		requireGate(t, "the own account", r.begin(t, who, four, future), attempt.Proceed, time.Time{})
		if err := r.Succeeded(t.Context(), r.store, who, four); err != nil {
			t.Fatal(err)
		}
	}
	for _, identifier := range []string{"victim9@example.com", who} {
		requireGate(t, identifier, r.begin(t, identifier, four, future), attempt.Blocked, future.Add(time.Hour))
	}
}

// The attack: a client that holds a /48 takes a fresh /64 for each guess.
func TestBegin_IPv6BudgetsBothNetworks(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	client := func(i int) netip.Addr {
		b := netip.MustParseAddr("2001:db8:1::1").As16()
		b[7] = byte(i) // the /64
		return netip.AddrFrom16(b)
	}
	for i := range 12 {
		requireGate(t, "a guess", r.refused(t, fmt.Sprintf("victim%d@example.com", i), client(i), future), attempt.Proceed, time.Time{})
	}
	requireGate(t, "a fresh /64 of the /48", r.begin(t, who, client(200), future), attempt.Blocked, future.Add(2*time.Hour))
	requireGate(t, "another /48", r.begin(t, who, netip.MustParseAddr("2001:db8:2::1"), future), attempt.Proceed, time.Time{})

	// One /64 is stopped by its own, smaller budget.
	one := newGuardRig(t)
	for i := range 8 {
		one.refused(t, fmt.Sprintf("victim%d@example.com", i), six, future)
	}
	requireGate(t, "one /64", one.begin(t, who, six, future), attempt.Blocked, future.Add(time.Hour))

	ipv4 := newGuardRig(t)
	ipv4.refused(t, who, four, future)
	for _, c := range ipv4.store.made() {
		for _, key := range c.keys {
			if key == ipv4.keyOf("wide", "") || key == ipv4.keyOf("wide", "192.0.2.1/32") {
				t.Errorf("%s touched a wide key for an IPv4 client", c.method)
			}
		}
	}
	if n := len(ipv4.store.made()); n != 5 {
		t.Errorf("a refused IPv4 attempt made %d store calls, want 5: none for a wide network", n)
	}
}
