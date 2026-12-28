package main

import (
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hash"
)

func TestQuickPolicy_AnswersAsTheRealOne(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	typed := []byte("a long enough passphrase")
	older, err := seedRow("older@example.test", typed, "")
	if err != nil {
		t.Fatal(err)
	}
	type policyCase struct {
		policy hashing
		older  string
	}
	for name, p := range map[string]policyCase{
		"real":  {pol, older.Encoded},
		"quick": {quickPolicy{}, quickEncode(olderPrefix, typed)},
	} {
		encoded, err := p.policy.Hash(t.Context(), hash.NewPassword{Password: typed, MinRunes: minAlone})
		if err != nil {
			t.Fatalf("%s: hash: %v", name, err)
		}
		if res, verifyErr := p.policy.Verify(t.Context(), typed, encoded); verifyErr != nil || res.NeedsRehash || res.NewEncoded != "" {
			t.Errorf("%s: a match answers %+v, %v", name, res, verifyErr)
		}
		if _, verifyErr := p.policy.Verify(t.Context(), []byte("another passphrase"), encoded); !errors.Is(verifyErr, hash.ErrMismatch) {
			t.Errorf("%s: a mismatch answers %v", name, verifyErr)
		}
		if _, verifyErr := p.policy.Verify(t.Context(), typed, ""); !errors.Is(verifyErr, hash.ErrMismatch) {
			t.Errorf("%s: no string answers %v", name, verifyErr)
		}
		if equalErr := p.policy.Equalise(t.Context(), typed); !errors.Is(equalErr, hash.ErrMismatch) { //nolint:misspell // its name in package hash
			t.Errorf("%s: a dummy run answers %v", name, equalErr)
		}
		res, err := p.policy.Verify(t.Context(), typed, p.older)
		if err != nil || !res.NeedsRehash || res.NewEncoded == "" {
			t.Errorf("%s: an older string answers %+v, %v", name, res, err)
		}
		for given, want := range map[string]hash.Rejection{"too short": hash.TooShort, commonInput: hash.Blocklisted} {
			var no *hash.RejectedError
			if checkErr := p.policy.Check(t.Context(), hash.NewPassword{Password: []byte(given), MinRunes: minAlone}); !errors.As(checkErr, &no) || no.Reason != want || no.MinRunes != minAlone {
				t.Errorf("%s: %q answers %v", name, given, checkErr)
			}
		}
	}
}

// recorder is a testing.TB that fails for itself and not for the test around it.
type recorder struct {
	testing.TB
	mu       sync.Mutex
	failures []string
	cleanups []func()
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

func (r *recorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

// watch runs do as a test of its own and returns what it reported.
func watch(t *testing.T, do func(r *recorder)) string {
	t.Helper()
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			for i := len(r.cleanups) - 1; i >= 0; i-- {
				r.cleanups[i]()
			}
		}()
		do(r)
	}()
	<-done
	return strings.Join(r.failures, "\n")
}

// A race that did not happen passes any program, so the harness must report it.
func TestHarness_MissingOverlapFails(t *testing.T) {
	t.Parallel()
	const short = 200 * time.Millisecond
	reported := func(t *testing.T, got string) {
		t.Helper()
		if !strings.Contains(got, noOverlap) {
			t.Fatalf("the harness reported %q, want %q", got, noOverlap)
		}
	}
	write := func(w *world, id string) func() answer {
		return func() answer {
			if err := w.app.change(t.Context(), id, w.user(id).Epoch, "", nothing); err != nil {
				return answer{status: http.StatusInternalServerError}
			}
			return answer{status: http.StatusOK}
		}
	}

	t.Run("one of two never comes", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		reported(t, watch(t, func(r *recorder) {
			meetWithin(r, short, w.past("SELECT"), rival.past("SELECT"))
			write(w, a.id)()
		}))
	})
	t.Run("both come", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		if got := watch(t, func(r *recorder) {
			meetWithin(r, overlapLimit, w.past("SELECT"), rival.past("SELECT"))
			x, y := started(write(w, a.id)), started(write(rival, a.id))
			if x.join(r).status == y.join(r).status {
				r.Errorf("two changes at one epoch ended alike")
			}
		}); got != "" {
			t.Fatal(got)
		}
	})
	t.Run("the rival takes no lock", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		reported(t, watch(t, func(r *recorder) {
			h := w.holdFor(r, overlapLimit, "UPDATE users SET credential_epoch = credential_epoch WHERE")
			first := started(write(w, a.id))
			h.wait(r)
			defer first.join(t)
			defer h.release()
			blockedWithin(r, overlapLimit, h, rival, func() answer { rival.user(a.id); return answer{status: http.StatusOK} })
		}))
	})
	t.Run("the rival ends before the release", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		other := w.account()
		reported(t, watch(t, func(r *recorder) {
			// Nothing is held: the statement stands outside a transaction, so on SQLite nobody has
			// the lock, and on PostgreSQL the rival waits for nobody.
			h := &held{w: w, limit: overlapLimit, reached: make(chan struct{}), resume: make(chan struct{})}
			blockedWithin(r, overlapLimit, h, rival, write(rival, other.id)).join(r)
		}))
		_ = a
	})
	t.Run("nobody comes to be held", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		reported(t, watch(t, func(r *recorder) { w.holdFor(r, short, "UPDATE users").wait(r) }))
	})
}
