package attempt_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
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
		if tc.err != nil && (!strings.Contains(tc.err.Error(), "mail") || !strings.Contains(tc.err.Error(), errSink.Error())) {
			t.Errorf("%s: error %q does not name its budget and the error of the sink", tc.method, tc.err)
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

// The attack: read the addresses of the users out of the log (CWE-532). A
// whole history is searched, field by field, for the identifier, the address, its
// networks and every store key.
func TestPasswordEvents_NameNoIdentifier(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for i := range 21 { // to Closed
		r.refused(t, who, source(i), future)
	}
	for range 13 { // to Blocked by the pair, then by the source
		r.refused(t, who, six, future)
	}
	if err := errors.Join(
		r.Succeeded(t.Context(), r.store, who, six),
		r.Lift(t.Context(), r.store, r.store, who, six),
	); err != nil {
		t.Fatal(err)
	}
	secret := []string{who, "owner", "example.com", "198.51", "2001:db8", "v1."}
	for _, c := range r.store.made() {
		secret = append(secret, c.keys...)
	}
	kinds := make(map[audit.Kind]bool)
	for _, e := range r.log.events() {
		kinds[e.Kind()] = true
		v := reflect.ValueOf(e)
		for i := range v.NumField() {
			name, text := v.Type().Field(i).Name, fmt.Sprint(v.Field(i).Interface())
			for _, s := range secret {
				if strings.Contains(text, s) {
					t.Errorf("%s of %s is %q, which names %q", name, e.Kind(), text, s)
				}
			}
			known := map[string]string{
				"Budget": "sign-in", "Scope": "pair source identifier", "Matched": "false true",
				"Decision": "proceed friction ceiling closed blocked",
			}[name]
			if !strings.Contains(" "+known+" ", " "+text+" ") {
				t.Errorf("%s of %s is %q, want one of: %s", name, e.Kind(), text, known)
			}
		}
	}
	for _, kind := range []audit.Kind{
		audit.KindAttemptsExceeded, audit.KindPasswordRefused, audit.KindPasswordSucceeded, audit.KindStepUpMarked, audit.KindStepUpLifted,
	} {
		if !kinds[kind] {
			t.Errorf("the history never recorded %s", kind)
		}
	}
}

func TestPasswordEvents_Table(t *testing.T) {
	t.Parallel()
	for _, tc := range settledTable() {
		if !tc.ok {
			continue
		}
		r := newGuardRig(t)
		if err := r.ChargeSources(t.Context(), r.store, four, tc.d, tc.matched, future); err != nil {
			t.Fatal(err)
		}
		r.log.want(t, "ChargeSources", audit.PasswordRefused{Decision: tc.event, Matched: tc.matched})
	}
	// Both are recorded before anything is written: a success that cannot be
	// recorded gives nothing.
	for _, tc := range []struct {
		event  audit.Event
		settle func(r *guardRig) error
	}{
		{audit.PasswordSucceeded{}, func(r *guardRig) error { return r.Succeeded(t.Context(), r.store, who, four) }},
		{audit.StepUpLifted{}, func(r *guardRig) error { return r.Lift(t.Context(), r.store, r.store, who, four) }},
	} {
		r := newGuardRig(t)
		if err := tc.settle(r); err != nil {
			t.Fatal(err)
		}
		if got := r.log.taken(); len(got) != 1 || got[0].event != tc.event || got[0].calls != 0 {
			t.Errorf("recorded %+v, want %+v before the first store call", got, tc.event)
		}
	}
}

// The attack: send a guess and close the connection, so that its event is lost
// with the request (CWE-778).
func TestEvents_SurviveACancelledRequest(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request 7"))
	cancel()
	r.store.fail = func(int, call) error { return ctx.Err() } // as a store does that heeds the context
	if err := r.ChargeSources(ctx, r.store, six, attempt.Proceed, false, future); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	got := r.log.taken()
	if len(got) != 1 || got[0].event != (audit.PasswordRefused{Decision: "proceed"}) {
		t.Fatalf("recorded %+v, want the refused password", got)
	}
	if got[0].ctxErr != nil || got[0].value != "request 7" {
		t.Errorf("the logger's context: error %v, value %v, want none and the request's", got[0].ctxErr, got[0].value)
	}
}
