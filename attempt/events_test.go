package attempt_test

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

var errSink = errors.New("sink: disk full")

func TestLimiterEvents(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 2, Window: time.Hour})
	ranOut := audit.AttemptsExceeded{Budget: "mail"}
	hit := func(why string, want ...audit.Event) {
		t.Helper()
		_, err := r.Hit(t.Context(), r.store, r.key, future)
		if refused := errors.Is(err, attempt.ErrExceeded); refused != (len(want) > 0) {
			t.Errorf("%s: error = %v", why, err)
		}
		r.log.want(t, why, want...)
	}
	peek := func(why string, want ...audit.Event) {
		t.Helper()
		_, err := r.Peek(t.Context(), r.store, r.key, future)
		if refused := errors.Is(err, attempt.ErrExceeded); refused != (len(want) > 0) {
			t.Errorf("%s: error = %v", why, err)
		}
		r.log.want(t, why, want...)
	}
	hit("a hit below the limit")
	peek("a peek below the limit")
	hit("a hit at the limit")
	peek("a peek at the limit", ranOut)
	hit("a hit above the limit", ranOut)
	hit("a second hit above the limit", ranOut)
	peek("a peek above the limit", ranOut)
	if err := r.Reset(t.Context(), r.store, r.key); err != nil {
		t.Error(err)
	}
	r.log.want(t, "a reset")
}

// The attack: whoever fills the disk of the log turns every refusal into a
// server error, or into a pass.
func TestLimiter_ExceededWithoutAnEventStaysExceeded(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	if _, err := r.Hit(t.Context(), r.store, r.key, future); err != nil {
		t.Fatal(err)
	}
	r.log.setFail(errSink)
	peeked, peekErr := r.Peek(t.Context(), r.store, r.key, future)
	hit, hitErr := r.Hit(t.Context(), r.store, r.key, future)
	for _, tc := range []struct {
		method string
		got    attempt.Count
		n      int
		err    error
	}{{"Peek", peeked, 1, peekErr}, {"Hit", hit, 2, hitErr}} {
		if !errors.Is(tc.err, attempt.ErrExceeded) || !errors.Is(tc.err, audit.ErrNotRecorded) {
			t.Errorf("%s: error = %v, want ErrExceeded and audit.ErrNotRecorded", tc.method, tc.err)
		}
		if want := (attempt.Count{N: tc.n, ResetAt: future.Add(time.Hour)}); tc.got != want {
			t.Errorf("%s: Count = %+v, want %+v", tc.method, tc.got, want)
		}
	}
	r.log.setFail(nil)
	if _, err := r.Hit(t.Context(), r.store, r.key, future); !errors.Is(err, attempt.ErrExceeded) || errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("with the sink back: error = %v, want ErrExceeded alone", err)
	}
}

func TestBeginEvents(t *testing.T) {
	t.Parallel()
	narrow, wide := attempt.Network(six).Strings()
	ranOut := func(scope, decision string) audit.Event {
		return audit.AttemptsExceeded{Budget: "sign-in", Scope: scope, Decision: decision}
	}
	closes := future.Add(time.Hour)
	for _, tc := range []struct {
		name               string
		pair, narrow, wide int // hits before
		ident              int
		marked             bool
		want               []audit.Event
	}{
		{name: "proceed"},
		{name: "friction", ident: 6},
		{name: "blocked by the pair", pair: 5, want: []audit.Event{ranOut("pair", "blocked")}},
		{name: "blocked by the narrow network", narrow: 8, want: []audit.Event{ranOut("source", "blocked")}},
		{name: "blocked by the wide network", wide: 12, want: []audit.Event{ranOut("source", "blocked")}},
		{name: "blocked by both networks", narrow: 8, wide: 12, want: []audit.Event{ranOut("source", "blocked")}},
		{name: "ceiling", ident: 10, want: []audit.Event{audit.StepUpMarked{}, ranOut("identifier", "ceiling")}},
		{name: "ceiling of a marked identifier", marked: true, want: []audit.Event{ranOut("identifier", "ceiling")}},
		{name: "closed", ident: 20, want: []audit.Event{audit.StepUpMarked{}, ranOut("identifier", "closed")}},
		{name: "closed, a marked identifier", ident: 20, marked: true, want: []audit.Event{ranOut("identifier", "closed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			r.fill(t, r.keyOf("pair", who, narrow), tc.pair, closes)
			r.fill(t, r.keyOf("narrow", narrow), tc.narrow, closes)
			r.fill(t, r.keyOf("wide", wide), tc.wide, closes)
			r.fill(t, r.keyOf("ident", who), tc.ident, closes)
			if tc.marked {
				if err := r.store.MemoryStore.Mark(t.Context(), r.keyOf("ident", who), past); err != nil {
					t.Fatal(err)
				}
			}
			r.begin(t, who, six, future)
			r.log.want(t, "Begin", tc.want...)
		})
	}
}
