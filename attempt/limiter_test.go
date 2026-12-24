package attempt_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// limiterRig is a limiter with the store and the logger around it.
type limiterRig struct {
	*attempt.Limiter
	store *probeStore
	log   *recorder
	key   attempt.Key
}

func newLimiter(tb testing.TB, cfg attempt.Config) *attempt.Limiter {
	tb.Helper()
	l, err := attempt.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return l
}

func keyOf(tb testing.TB, l *attempt.Limiter, parts ...string) attempt.Key {
	tb.Helper()
	k, err := l.Key(parts...)
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func newRig(tb testing.TB, limit attempt.Limit) *limiterRig {
	tb.Helper()
	store := &probeStore{}
	log := &recorder{store: store}
	l := newLimiter(tb, attempt.Config{Ring: newRings(tb).old, Audit: log, Name: "mail", Limit: limit})
	return &limiterRig{Limiter: l, store: store, log: log, key: keyOf(tb, l, "subject")}
}

// badNames are names outside the alphabet, and one longer than limit.
func badNames(limit int) map[string]string {
	return map[string]string{
		"empty": "", "too long": strings.Repeat("a", limit+1), "upper case": "Mail", "space": "a b",
		"slash": "a/b", "not ASCII": "\u00e9", "NUL": "a\x00", "newline at the end": "mail\n",
	}
}

// goodNames are every character of the alphabet alone, and one name of limit.
func goodNames(limit int) []string {
	names := []string{".", "_", "-", strings.Repeat("a", limit)}
	for c := 'a'; c <= 'z'; c++ {
		names = append(names, string(c))
	}
	for c := '0'; c <= '9'; c++ {
		names = append(names, string(c))
	}
	return names
}

func TestNewLimiter_Refusals(t *testing.T) {
	t.Parallel()
	ring := newRings(t).old
	valid := func() attempt.Config {
		return attempt.Config{Ring: ring, Audit: audit.Discard(), Name: "mail", Limit: attempt.Limit{Max: 5, Window: time.Hour}}
	}
	newLimiter(t, valid())

	type refusal struct {
		name, field string
		edit        func(*attempt.Config)
	}
	refusals := make([]refusal, 0, 20)
	refusals = append(refusals, []refusal{
		{"nil ring", "Ring", func(c *attempt.Config) { c.Ring = nil }},
		{"zero ring", "Ring", func(c *attempt.Config) { c.Ring = &keyring.Ring{} }},
		{"nil logger", "Audit", func(c *attempt.Config) { c.Audit = nil }},
		{"typed nil logger", "Audit", func(c *attempt.Config) { c.Audit = (*recorder)(nil) }},
	}...)
	for why, name := range badNames(48) {
		refusals = append(refusals, refusal{"name: " + why, "Name", func(c *attempt.Config) { c.Name = name }})
	}
	for _, n := range []int{-1, 0, 1_000_001} {
		refusals = append(refusals, refusal{fmt.Sprintf("max %d", n), "Limit.Max", func(c *attempt.Config) { c.Limit.Max = n }})
	}
	for _, w := range []time.Duration{-time.Hour, 0, time.Second - 1, 31*day + 1} {
		refusals = append(refusals, refusal{"window " + w.String(), "Limit.Window", func(c *attempt.Config) { c.Limit.Window = w }})
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := valid()
			tc.edit(&cfg)
			l, err := attempt.New(cfg)
			requirePlain(t, "New", err)
			if l != nil {
				t.Error("New returned a limiter beside its error")
			}
			if err != nil && !strings.Contains(err.Error(), "Config."+tc.field) {
				t.Errorf("error %q does not name the field %s", err, tc.field)
			}
		})
	}

	for _, name := range goodNames(48) {
		cfg := valid()
		cfg.Name = name
		newLimiter(t, cfg)
	}
	for _, limit := range []attempt.Limit{{Max: 1, Window: time.Second}, {Max: 1_000_000, Window: 31 * day}} {
		cfg := valid()
		cfg.Limit = limit
		newLimiter(t, cfg)
	}
}

func TestLimiter_HitBoundary(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 3, Window: time.Hour})
	closes := future.Add(time.Hour)
	for n := 1; n <= 5; n++ {
		got, err := r.Hit(t.Context(), r.store, r.key, future)
		if want := (attempt.Count{N: n, ResetAt: closes}); got != want {
			t.Errorf("hit %d: Count = %+v, want %+v", n, got, want)
		}
		if n <= 3 && err != nil || n > 3 && !errors.Is(err, attempt.ErrExceeded) {
			t.Errorf("hit %d with a limit of 3: error = %v", n, err)
		}
	}
	if got, err := r.Hit(t.Context(), r.store, r.key, closes); err != nil || got.N != 1 {
		t.Errorf("a hit at the close = %+v, %v, want the first of a new window", got, err)
	}
}

func TestLimiter_PeekBoundary(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 3, Window: time.Hour})
	if got, err := r.Peek(t.Context(), r.store, r.key, future); err != nil || got != (attempt.Count{}) {
		t.Errorf("Peek of an unknown key = %+v, %v, want the zero Count", got, err)
	}
	for n := 1; n <= 4; n++ {
		if _, err := r.store.MemoryStore.Hit(t.Context(), r.store.made()[0].keys[0], time.Hour, future); err != nil {
			t.Fatal(err)
		}
		for range 2 { // a peek spends nothing
			got, err := r.Peek(t.Context(), r.store, r.key, future)
			if want := (attempt.Count{N: n, ResetAt: future.Add(time.Hour)}); got != want {
				t.Errorf("Peek after %d hits = %+v, want %+v", n, got, want)
			}
			if n < 3 && err != nil || n >= 3 && !errors.Is(err, attempt.ErrExceeded) {
				t.Errorf("Peek after %d hits with a limit of 3: error = %v", n, err)
			}
		}
	}
}

// limiterCalls are the methods of a limiter that take a key and a store.
func limiterCalls(ctx context.Context, l *attempt.Limiter, s attempt.PeekingCounter, k attempt.Key, now time.Time) map[string]error {
	_, hit := l.Hit(ctx, s, k, now)
	_, peek := l.Peek(ctx, s, k, now)
	return map[string]error{"Hit": hit, "Peek": peek, "Reset": l.Reset(ctx, s, k)}
}

// The attack: one budget is spent, or refilled, with the key of another.
func TestLimiter_RefusesForeignAndZeroKeys(t *testing.T) {
	t.Parallel()
	rs := newRings(t)
	limit := attempt.Limit{Max: 3, Window: time.Hour}
	store := &probeStore{}
	log := &recorder{store: store}
	l := newLimiter(t, attempt.Config{Ring: rs.old, Audit: log, Name: "mail", Limit: limit})
	other := newLimiter(t, attempt.Config{Ring: rs.old, Audit: log, Name: "requests", Limit: limit})
	twin := newLimiter(t, attempt.Config{Ring: rs.old, Audit: log, Name: "mail", Limit: limit})
	namesake := newLimiter(t, attempt.Config{Ring: rs.after, Audit: log, Name: "mail", Limit: limit})
	for name, k := range map[string]attempt.Key{
		"zero key":                                      {},
		"key of another name":                           keyOf(t, other, "subject"),
		"key of a second limiter like it":               keyOf(t, twin, "subject"),
		"key of a limiter of that name on another ring": keyOf(t, namesake, "subject"),
	} {
		for method, err := range limiterCalls(t.Context(), l, store, k, future) {
			requirePlain(t, method+" with a "+name, err)
		}
	}
	if calls := store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
	log.want(t, "refused keys")
}

// The attack: a store that is broken or overloaded answers nonsense, and a
// budget that takes it for "no attempts yet" is off (CWE-636, CWE-307).
func TestLimiter_StoreFaultIsNeverAPass(t *testing.T) {
	t.Parallel()
	ok := future.Add(time.Hour)
	elsewhere := time.Time{}.In(time.FixedZone("+01", 3600))
	const hit, peek = "Hit", "Peek"
	for _, tc := range []struct {
		method, name string
		answer       attempt.Count
		err          error
		pass         bool
	}{
		{hit, "no hit", attempt.Count{N: 0, ResetAt: ok}, nil, false},
		{hit, "the zero Count", attempt.Count{}, nil, false},
		{hit, "a negative count", attempt.Count{N: -1, ResetAt: ok}, nil, false},
		{hit, "a close at now", attempt.Count{N: 1, ResetAt: future}, nil, false},
		{hit, "a close before now", attempt.Count{N: 1, ResetAt: future.Add(-1)}, nil, false},
		{hit, "no close", attempt.Count{N: 1}, nil, false},
		{hit, "over the limit in a closed window", attempt.Count{N: 9, ResetAt: future}, nil, false},
		{hit, "an error", attempt.Count{N: 1, ResetAt: ok}, errStore, false},
		{hit, "an error that wraps ErrExceeded", attempt.Count{N: 1, ResetAt: ok}, fmt.Errorf("row: %w", attempt.ErrExceeded), false},
		{hit, "a close just after now", attempt.Count{N: 1, ResetAt: future.Add(1)}, nil, true},
		{hit, "a close far beyond the window", attempt.Count{N: 1, ResetAt: future.Add(1000 * day)}, nil, true},

		{peek, "no hit beside a close", attempt.Count{N: 0, ResetAt: ok}, nil, false},
		{peek, "hits without a close", attempt.Count{N: 2}, nil, false},
		{peek, "hits with a close at now", attempt.Count{N: 2, ResetAt: future}, nil, false},
		{peek, "hits with a close before now", attempt.Count{N: 2, ResetAt: future.Add(-1)}, nil, false},
		{peek, "a negative count", attempt.Count{N: -1, ResetAt: ok}, nil, false},
		{peek, "a negative count without a close", attempt.Count{N: -1}, nil, false},
		{peek, "an error", attempt.Count{}, errStore, false},
		{peek, "an error that wraps ErrExceeded", attempt.Count{}, fmt.Errorf("row: %w", attempt.ErrExceeded), false},
		{peek, "the zero Count", attempt.Count{}, nil, true},
		{peek, "the zero Count in another location", attempt.Count{ResetAt: elsewhere}, nil, true},
		{peek, "a close far beyond the window", attempt.Count{N: 1, ResetAt: future.Add(1000 * day)}, nil, true},
	} {
		t.Run(tc.method+" "+tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, attempt.Limit{Max: 3, Window: time.Hour})
			r.store.answer = func(int, call, attempt.Count) attempt.Count { return tc.answer }
			r.store.fail = func(int, call) error { return tc.err }
			do := func() (attempt.Count, error) { return r.Hit(t.Context(), r.store, r.key, future) }
			if tc.method == peek {
				do = func() (attempt.Count, error) { return r.Peek(t.Context(), r.store, r.key, future) }
			}
			got, err := do()
			switch {
			case tc.pass && (err != nil || got.N != tc.answer.N || !got.ResetAt.Equal(tc.answer.ResetAt)):
				t.Errorf("= %+v, %v, want %+v", got, err, tc.answer)
			case !tc.pass:
				requirePlain(t, tc.method, err)
				if got != (attempt.Count{}) {
					t.Errorf("Count beside the error = %+v, want the zero Count", got)
				}
			}
			r.log.want(t, "a store fault")
		})
	}
}

func TestLimiter_StoreErrorIsWrapped(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 3, Window: time.Hour})
	r.store.fail = func(int, call) error { return errStore }
	for method, err := range limiterCalls(t.Context(), r.Limiter, r.store, r.key, future) {
		if !errors.Is(err, errStore) {
			t.Errorf("%s: error = %v, want one that wraps the store's own", method, err)
		}
	}
	// One that matches the refusal stays readable, and is no refusal.
	r.store.fail = func(int, call) error { return fmt.Errorf("row 7: %w", attempt.ErrExceeded) }
	for method, err := range limiterCalls(t.Context(), r.Limiter, r.store, r.key, future) {
		requirePlain(t, method, err)
		if err != nil && !strings.Contains(err.Error(), "row 7") {
			t.Errorf("%s: error %q dropped the text of the store's error", method, err)
		}
	}
}

func TestLimiter_ResetForgetsItsKeyOnly(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	other := keyOf(t, r.Limiter, "another subject")
	for _, k := range []attempt.Key{r.key, other} {
		if _, err := r.Hit(t.Context(), r.store, k, future); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Reset(t.Context(), r.store, r.key); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Hit(t.Context(), r.store, r.key, future); err != nil || got.N != 1 {
		t.Errorf("a hit after the reset = %+v, %v, want the first", got, err)
	}
	if got, err := r.Hit(t.Context(), r.store, other, future); !errors.Is(err, attempt.ErrExceeded) || got.N != 2 {
		t.Errorf("a hit of another key = %+v, %v, want the second", got, err)
	}
}

func TestLimiter_NilStoreIsAnError(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	for method, err := range limiterCalls(t.Context(), r.Limiter, nil, r.key, future) {
		requirePlain(t, method+" without a store", err)
	}
}

func TestLimiter_UnusableRefuses(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	for name, l := range map[string]*attempt.Limiter{"nil": nil, "zero": {}} {
		k, err := l.Key("subject")
		requirePlain(t, "Key of a "+name+" limiter", err)
		requireNames(t, err, "use New")
		if k != (attempt.Key{}) {
			t.Errorf("Key of a %s limiter returned a key beside its error", name)
		}
		for _, k := range []attempt.Key{{}, r.key} {
			for method, err := range limiterCalls(t.Context(), l, r.store, k, future) {
				requirePlain(t, method+" of a "+name+" limiter", err)
			}
		}
	}
	if calls := r.store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
}

// The attack: whoever knows an address asks for reset mails until its budget is
// spent, and the owner's step-up mail is refused with it.
func TestMailBudgets_AreApart(t *testing.T) {
	t.Parallel()
	ring, store := newRings(t).old, &probeStore{}
	budget := func(name string) *attempt.Limiter {
		return newLimiter(t, attempt.Config{Ring: ring, Audit: audit.Discard(), Name: name, Limit: attempt.Limit{Max: 2, Window: time.Hour}})
	}
	send := func(l *attempt.Limiter, part string) error {
		_, err := l.Hit(t.Context(), store, keyOf(t, l, part), future)
		return err
	}
	reset, stepUp, source := budget("reset"), budget("step-up"), budget("reset.source")
	for range 2 {
		if err := errors.Join(send(reset, "owner@example.com"), send(source, "192.0.2.1/32")); err != nil {
			t.Fatal(err)
		}
	}
	if err := send(reset, "owner@example.com"); !errors.Is(err, attempt.ErrExceeded) {
		t.Fatalf("a third reset mail: error = %v, want ErrExceeded", err)
	}
	for range 2 {
		if err := send(stepUp, "owner@example.com"); err != nil {
			t.Errorf("the step-up mail of the same recipient: %v", err)
		}
		if err := send(reset, "another@example.com"); err != nil {
			t.Errorf("the reset mail of another recipient: %v", err)
		}
	}
	if err := send(source, "192.0.2.1/32"); !errors.Is(err, attempt.ErrExceeded) {
		t.Errorf("a third mail from one source: error = %v, want ErrExceeded", err)
	}
}
