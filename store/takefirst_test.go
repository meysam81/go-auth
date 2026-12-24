package store_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/store"
)

var takeNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type baseTake struct {
	ctx      context.Context // compared, never used
	id, kind string
	now      time.Time
}

// recordingStore records each call and answers every Take with flow and err.
type recordingStore struct {
	flow  store.Flow
	err   error
	takes []baseTake
	puts  int
	mu    sync.Mutex
}

func (s *recordingStore) Put(context.Context, string, store.Flow, time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	return nil
}

func (s *recordingStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.takes = append(s.takes, baseTake{ctx: ctx, id: id, kind: kind, now: now})
	return s.flow, s.err
}

func (s *recordingStore) calls() (takes []baseTake, puts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]baseTake(nil), s.takes...), s.puts
}

func newFlowID(tb testing.TB) string {
	tb.Helper()
	id, err := store.NewFlowID()
	if err != nil {
		tb.Fatalf("NewFlowID: %v", err)
	}
	return id
}

func takenFlow() store.Flow {
	return store.Flow{Kind: "k", Payload: []byte("payload"), ExpiresAt: takeNow.Add(time.Minute)}
}

func requireFlow(t *testing.T, got store.Flow, err error) {
	t.Helper()
	want := takenFlow()
	if err != nil || got.Kind != want.Kind || !bytes.Equal(got.Payload, want.Payload) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("Take = (%+v, %v), want (%+v, nil)", got, err, want)
	}
}

// requireTakeError fails unless err satisfies want and the flow is zero.
func requireTakeError(t *testing.T, got store.Flow, err error, want func(error) bool, what string) {
	t.Helper()
	if !want(err) || got.Kind != "" || got.Payload != nil || !got.ExpiresAt.IsZero() {
		t.Fatalf("Take = (%+v, %v), want the zero Flow and %s", got, err, what)
	}
}

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }

// isPlain reports whether err is an error that matches no sentinel.
func isPlain(err error) bool {
	return err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrDuplicate)
}

func TestTakeFirst_TakesAtOnceWithTheGivenArguments(t *testing.T) {
	t.Parallel()
	type key struct{}
	ctx := context.WithValue(t.Context(), key{}, "the caller's")
	base := &recordingStore{flow: takenFlow()}
	id := newFlowID(t)

	taken := store.TakeFirst(ctx, base, id, "k", takeNow)
	want := baseTake{ctx: ctx, id: id, kind: "k", now: takeNow}
	if takes, _ := base.calls(); len(takes) != 1 || takes[0] != want {
		t.Fatalf("before the returned store was used, the base store saw %+v, want one Take of %+v", takes, want)
	}
	got, err := taken.Take(t.Context(), id, "k", takeNow)
	requireFlow(t, got, err)
	got, err = taken.Take(t.Context(), id, "k", takeNow)
	requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
	if takes, _ := base.calls(); len(takes) != 1 {
		t.Fatalf("the returned store called the base store: %d Takes, want 1", len(takes))
	}
}

// The attack: a client names an application's own flow to a Finish. Without
// the grammar check TakeFirst would be a way around it, and burn the flow
// (CWE-639).
func TestTakeFirst_ApplicationIDMakesNoStoreCall(t *testing.T) {
	t.Parallel()
	offer := store.AppFlowID("offer")
	a := func(n int) string { return strings.Repeat("A", n) }
	for _, id := range []string{offer, "", a(42), a(44), a(21) + "." + a(21)} {
		base := &recordingStore{flow: takenFlow()}
		got, err := store.TakeFirst(t.Context(), base, id, "k", takeNow).Take(t.Context(), id, "k", takeNow)
		requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
		if takes, puts := base.calls(); len(takes) != 0 || puts != 0 {
			t.Errorf("id %q made %d Take and %d Put calls, want none", id, len(takes), puts)
		}
	}

	flows := flowtest.NewMemoryStore()
	if err := flows.Put(t.Context(), offer, takenFlow(), takeNow); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_, err := store.TakeFirst(t.Context(), flows, offer, "k", takeNow).Take(t.Context(), offer, "k", takeNow)
	if !isNotFound(err) {
		t.Fatalf("Take of an application's flow error = %v, want store.ErrNotFound", err)
	}
	got, err := flows.Take(t.Context(), offer, "k", takeNow)
	requireFlow(t, got, err)
}

// Every flow, an expired one included, is unexpired against a zero now
// (CWE-613).
func TestTakeFirst_ZeroNowMakesNoStoreCall(t *testing.T) {
	t.Parallel()
	base := &recordingStore{flow: takenFlow()}
	id := newFlowID(t)
	taken := store.TakeFirst(t.Context(), base, id, "k", time.Time{})
	got, err := taken.Take(t.Context(), id, "k", takeNow)
	requireTakeError(t, got, err, isPlain, "an error that matches no sentinel")
	if takes, puts := base.calls(); len(takes) != 0 || puts != 0 {
		t.Fatalf("a zero now made %d Take and %d Put calls, want none", len(takes), puts)
	}

	// The id is judged first: a malformed one is an unknown flow, whatever now is.
	got, err = store.TakeFirst(t.Context(), base, "app.offer", "k", time.Time{}).Take(t.Context(), "app.offer", "k", takeNow)
	requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
}

// The attack: one captured response finishes twice, or in two requests at once
// (replay, CWE-294; a race between check and use, CWE-367).
func TestTakeFirst_AnswersOnce(t *testing.T) {
	t.Parallel()
	id, other := newFlowID(t), newFlowID(t)
	taken := store.TakeFirst(t.Context(), &recordingStore{flow: takenFlow()}, id, "k", takeNow)
	for _, tc := range []struct{ id, kind string }{{other, "k"}, {id, "other"}, {id, ""}, {"", "k"}} {
		got, err := taken.Take(t.Context(), tc.id, tc.kind, takeNow)
		requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
	}

	const callers = 32
	var wg sync.WaitGroup
	var won, notFound atomic.Int32
	start := make(chan struct{})
	for range callers {
		wg.Go(func() {
			<-start
			switch f, err := taken.Take(t.Context(), id, "k", takeNow); {
			case err == nil && string(f.Payload) == "payload":
				won.Add(1)
			case isNotFound(err):
				notFound.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if won.Load() != 1 || notFound.Load() != callers-1 {
		t.Fatalf("%d concurrent Takes: %d won, %d ErrNotFound, want 1 and %d", callers, won.Load(), notFound.Load(), callers-1)
	}
	got, err := taken.Take(t.Context(), id, "k", takeNow)
	requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
}

// Expiry was decided at the real take, so a ceremony that runs past the
// flow's expiry inside its transaction still completes.
func TestTakeFirst_ReturnedStoreIgnoresNow(t *testing.T) {
	t.Parallel()
	for name, now := range map[string]time.Time{
		"past the expiry": takeNow.Add(time.Hour),
		"before the take": takeNow.Add(-time.Hour),
		"zero":            {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := newFlowID(t)
			taken := store.TakeFirst(t.Context(), &recordingStore{flow: takenFlow()}, id, "k", takeNow)
			got, err := taken.Take(t.Context(), id, "k", now)
			requireFlow(t, got, err)
		})
	}
}

// A store that is down must not read as an unknown flow, and never hands out
// what it returned beside the error (failing open, CWE-636).
func TestTakeFirst_KeepsTheStoreError(t *testing.T) {
	t.Parallel()
	down := errors.New("database is down")
	for name, tc := range map[string]struct {
		err  error
		want func(error) bool
	}{
		"not found": {store.ErrNotFound, isNotFound},
		"outage":    {down, func(err error) bool { return errors.Is(err, down) && isPlain(err) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := newFlowID(t)
			taken := store.TakeFirst(t.Context(), &recordingStore{flow: takenFlow(), err: tc.err}, id, "k", takeNow)
			got, err := taken.Take(t.Context(), id, "k", takeNow)
			requireTakeError(t, got, err, tc.want, "the store's error")
			got, err = taken.Take(t.Context(), id, "k", takeNow)
			requireTakeError(t, got, err, isNotFound, "store.ErrNotFound")
		})
	}
}

func TestTakeFirst_PutWritesNothing(t *testing.T) {
	t.Parallel()
	id := newFlowID(t)
	for name, tc := range map[string]struct {
		id     string
		now    time.Time
		noBase bool
	}{
		"taken":      {id: id, now: takeNow},
		"refused id": {id: "app.offer", now: takeNow},
		"zero now":   {id: id},
		"nil store":  {id: id, now: takeNow, noBase: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := &recordingStore{flow: takenFlow()}
			var flows store.FlowStore = base
			if tc.noBase {
				flows = nil
			}
			taken := store.TakeFirst(t.Context(), flows, tc.id, "k", tc.now)
			if err := taken.Put(t.Context(), newFlowID(t), takenFlow(), takeNow); !isPlain(err) {
				t.Errorf("Put error = %v, want an error that matches no sentinel", err)
			}
			if _, puts := base.calls(); puts != 0 {
				t.Errorf("the base store saw %d Puts, want none", puts)
			}
		})
	}
}

// A missing store is a mistake in the program, never an unknown flow.
func TestTakeFirst_NilStoreAlwaysFails(t *testing.T) {
	t.Parallel()
	id := newFlowID(t)
	for _, first := range []string{id, "app.offer"} {
		taken := store.TakeFirst(t.Context(), nil, first, "k", takeNow)
		for _, next := range []string{first, first, newFlowID(t)} {
			got, err := taken.Take(t.Context(), next, "k", takeNow)
			requireTakeError(t, got, err, isPlain, "an error that matches no sentinel")
		}
		if err := taken.Put(t.Context(), id, takenFlow(), takeNow); !isPlain(err) {
			t.Errorf("Put error = %v, want an error that matches no sentinel", err)
		}
	}
}
