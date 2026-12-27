package verdicts_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

func TestAll_IsACopy(t *testing.T) {
	t.Parallel()
	list := verdicts.All()
	if len(list) == 0 {
		t.Fatal("no sentinel is registered")
	}
	first := list[0]
	list[0] = nil
	if again := verdicts.All(); again[0] != first { //nolint:errorlint // the value itself
		t.Error("whoever changes what All returns changes the list")
	}
}

// answering matches a sentinel by a method and not by what it wraps.
type answering struct{ to error }

func (a answering) Error() string        { return "answering" }
func (a answering) Is(target error) bool { return target == a.to } //nolint:errorlint // the identity of the sentinel

// driverError is the error type of a database driver.
type driverError struct{ code string }

func (e *driverError) Error() string { return "driver: " + e.code }

var errGone = errors.New("the connection is gone")

// An answer of a store counts only when it is the one the method may give and nothing
// else is with it (CWE-755).
func TestIs_OnlyTheNamedAnswer_CWE755(t *testing.T) {
	t.Parallel()
	missing, held, foreign := store.ErrNotFound, store.ErrDuplicate, session.ErrInvalidSession
	wrap := func(err error) error { return fmt.Errorf("a store: %w", err) }
	for name, tc := range map[string]struct {
		err, named error
		want       bool
	}{
		"no error":                           {nil, missing, false},
		"the answer":                         {missing, missing, true},
		"the answer, wrapped":                {wrap(wrap(missing)), missing, true},
		"a registered answer":                {held, held, true},
		"a registered answer, wrapped":       {wrap(held), held, true},
		"an answer beside a cause":           {errors.Join(missing, errGone), missing, true},
		"an answer by a method":              {answering{held}, held, true},
		"an outage":                          {errGone, missing, false},
		"another sentinel":                   {foreign, missing, false},
		"another sentinel, wrapped":          {wrap(foreign), held, false},
		"a missing record, asked for a held": {missing, held, false},
		// store.ErrNotFound is no verdict, so beside a registered answer it changes nothing;
		// the other way round it does.
		"held and missing, asked for held":    {errors.Join(held, missing), held, true},
		"held and missing, asked for missing": {errors.Join(held, missing), missing, false},
		"the answer, then another":            {errors.Join(missing, foreign), missing, false},
		"another, then the answer":            {errors.Join(foreign, missing), missing, false},
		"another deep behind the answer":      {fmt.Errorf("%w: %w", missing, wrap(errors.Join(errGone, wrap(foreign)))), missing, false},
		"another behind a registered answer":  {fmt.Errorf("%w: %w", held, wrap(foreign)), held, false},
		"another by a method":                 {errors.Join(missing, answering{foreign}), missing, false},
		"another by a typed error":            {errors.Join(missing, &session.RefusedError{}), missing, false},
	} {
		if got := verdicts.Is(tc.err, tc.named); got != tc.want {
			t.Errorf("%s: Is(%v, %v) = %v, want %v", name, tc.err, tc.named, got, tc.want)
		}
	}
}

// matchesNone requires that nobody reads err as a verdict.
func matchesNone(t *testing.T, why string, err error) {
	t.Helper()
	for _, s := range append(verdicts.All(), store.ErrNotFound) {
		if errors.Is(err, s) {
			t.Errorf("%s: %v matches %v", why, err, s)
		}
	}
}

func TestOutage_KeepsTheTextAlone_CWE755(t *testing.T) {
	t.Parallel()
	for _, s := range verdicts.All() {
		for name, err := range map[string]error{
			"bare": s, "wrapped": fmt.Errorf("a store: %w", s), "first": errors.Join(s, errGone), "last": errors.Join(errGone, s),
			"beside a missing record": errors.Join(store.ErrNotFound, s), "by a method": answering{s},
		} {
			got := verdicts.Outage(err)
			matchesNone(t, fmt.Sprintf("%v, %s", s, name), got)
			if got.Error() != err.Error() || errors.Is(got, errGone) {
				t.Errorf("%v, %s: Outage = %v, want the text of %v and nothing behind it", s, name, got, err)
			}
		}
	}
}

func TestOutage_OtherCausesStayReachable(t *testing.T) {
	t.Parallel()
	if verdicts.Outage(nil) != nil {
		t.Error("no error became one")
	}
	broken := &driverError{"57P01"}
	for name, err := range map[string]error{
		"a cancellation": context.Canceled, "a missing record": store.ErrNotFound, "a driver's error": fmt.Errorf("a store: %w", broken),
		"the text of a sentinel": errors.New(session.ErrInvalidSession.Error()),
	} {
		if got := verdicts.Outage(err); got != err { //nolint:errorlint // the value itself
			t.Errorf("%s: Outage = %#v, want the error itself", name, got)
		}
	}
	if got, ok := errors.AsType[*driverError](verdicts.Outage(fmt.Errorf("a store: %w", broken))); !ok || got != broken {
		t.Error("the driver's error is not reachable")
	}
}

// A store returns a nil pointer of its error type beside a sentinel. Its text cannot be
// read, and the call must not panic for it.
func TestOutage_NilPointerInsideTheError(t *testing.T) {
	t.Parallel()
	var none *driverError
	err := nilInside{none, session.ErrInvalidSession}
	got := verdicts.Outage(err)
	matchesNone(t, "a nil pointer inside", got)
	if got == nil || got.Error() == "" {
		t.Errorf("Outage = %v, want an error with a text", got)
	}
}

// nilInside builds its text from an error that may be a nil pointer.
type nilInside struct{ first, second error }

func (e nilInside) Error() string   { return e.first.Error() + e.second.Error() }
func (e nilInside) Unwrap() []error { return []error{e.first, e.second} }

// The types that stand for a sentinel are not in the list, and are found through it.
// This table is by hand: a new such type needs a row.
func TestOutage_TypedErrorsThatMatchASentinel_CWE755(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{
		"session.RefusedError": &session.RefusedError{Code: "c"}, "challenge.LockedError": &challenge.LockedError{Subject: "s"},
		"webauthn.CloneSuspectedError": &webauthn.CloneSuspectedError{Subject: "s"}, "hash.RejectedError": &hash.RejectedError{},
	} {
		for form, given := range map[string]error{"bare": err, "wrapped": fmt.Errorf("a store: %w", err)} {
			got := verdicts.Outage(given)
			matchesNone(t, name+", "+form, got)
			if got.Error() != given.Error() {
				t.Errorf("%s, %s: Outage = %q, want %q", name, form, got, given)
			}
			if verdicts.Is(errors.Join(store.ErrNotFound, given), store.ErrNotFound) {
				t.Errorf("%s, %s: beside a missing record it is still one", name, form)
			}
		}
	}
}

// The list is not written after the start, so any number of requests read it at once.
func TestIs_ConcurrentReads(t *testing.T) {
	t.Parallel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				if !verdicts.Is(store.ErrDuplicate, store.ErrDuplicate) || verdicts.Is(keyring.ErrOpen, store.ErrDuplicate) ||
					errors.Is(verdicts.Outage(keyring.ErrOpen), keyring.ErrOpen) || !slices.Contains(verdicts.All(), keyring.ErrOpen) {
					t.Error("a reader sees another list")
					return
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkIs(b *testing.B) {
	wrapped := fmt.Errorf("a store: %w", store.ErrNotFound)
	for name, err := range map[string]error{"NoError": nil, "Outage": errGone, "Answer": wrapped} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if verdicts.Is(err, store.ErrNotFound) != (name == "Answer") {
					b.Fatal("the wrong answer")
				}
			}
		})
	}
}

func BenchmarkOutage(b *testing.B) {
	for name, err := range map[string]error{"Plain": fmt.Errorf("a store: %w", errGone), "Sentinel": fmt.Errorf("a store: %w", session.ErrInvalidSession)} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if verdicts.Outage(err) == nil {
					b.Fatal("no error")
				}
			}
		})
	}
}
