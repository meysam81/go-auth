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
