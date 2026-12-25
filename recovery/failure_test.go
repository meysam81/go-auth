package recovery_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

var errStore = errors.New("the database is down")

// ceremony is a call of a Manager that succeeds on a store that works, the store
// call it makes and the event it logs.
type ceremony struct {
	name, calls string
	events      []audit.Event
	run         func(ctx context.Context, s *scene, code string) (any, error)
}

func ceremonies() []ceremony {
	return []ceremony{
		{"Generate", "Replace", []audit.Event{audit.RecoveryGenerated{Subject: subject, Count: count}}, func(ctx context.Context, s *scene, _ string) (any, error) {
			return s.m.Generate(ctx, s.st, subject, now)
		}},
		{"Check", "Find", nil, func(ctx context.Context, s *scene, code string) (any, error) {
			return nil, s.m.Check(ctx, s.st, subject, code, now)
		}},
		{"Spend", "Spend", []audit.Event{audit.RecoveryUsed{Subject: subject, Remaining: count - 1}}, func(ctx context.Context, s *scene, code string) (any, error) {
			return s.m.Spend(ctx, s.st, subject, code, now)
		}},
		{"Remove", "Delete", []audit.Event{audit.RecoveryRemoved{Subject: subject}}, func(ctx context.Context, s *scene, _ string) (any, error) {
			return nil, s.m.Remove(ctx, s.st, subject, now)
		}},
	}
}

// readyScene is a scene in which the subject has a sheet, and one of its codes.
func readyScene(tb testing.TB) (s *scene, code string) {
	tb.Helper()
	s = newScene(tb)
	code = s.generated(tb, subject).Codes[0].Reveal()
	s.forget()
	return s, code
}

// eachStoreCall runs every ceremony on a store that answers with fault, before it
// wrote and after.
func eachStoreCall(t *testing.T, fault error, check func(method, what string, s *scene, got any, err error)) {
	t.Helper()
	for _, c := range ceremonies() {
		for _, wrote := range []bool{false, true} {
			s, code := readyScene(t)
			if wrote {
				s.st.loses = fault
			} else {
				s.st.fails = fault
			}
			got, err := c.run(t.Context(), s, code)
			if trace := s.st.trace(); trace != c.calls {
				t.Errorf("%s: store calls %q, want %q", c.name, trace, c.calls)
			}
			check(c.calls, fmt.Sprintf("%s, after it wrote: %v", c.name, wrote), s, got, err)
		}
	}
}

// The attack: overload the database and be let in, or handed codes, by the error
// path (CWE-636).
func TestStoreFailure_GrantsNothing(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, errStore, func(_, what string, s *scene, got any, err error) {
		t.Helper()
		wantPlain(t, what, err)
		wantZero(t, what, got)
		if !errors.Is(err, errStore) {
			t.Errorf("%s: error = %v, want one that wraps the store's", what, err)
		}
		s.wantEvents(t, what)
	})
}

// An outage read as "wrong code" costs its owner an attempt, and one read as "no
// sheet" can drop a factor from the account.
func TestStoreFailure_IsNeverARefusal(t *testing.T) {
	t.Parallel()
	for _, down := range []error{errStore, context.Canceled, context.DeadlineExceeded, store.ErrDuplicate} {
		for _, c := range ceremonies()[1:3] {
			s, code := readyScene(t)
			s.st.fails = down
			// A good status beside the error is not to be believed.
			s.st.status = func(recovery.Status) recovery.Status {
				return recovery.Status{SheetID: "sheet", Remaining: 3, CreatedAt: now}
			}
			got, err := c.run(t.Context(), s, code)
			what := fmt.Sprintf("%s, and the store answers %v", c.name, down)
			wantPlain(t, what, err)
			wantZero(t, what, got)
			if !errors.Is(err, down) {
				t.Errorf("%s: error = %v", what, err)
			}
			s.wantEvents(t, what)
		}
	}
}

func TestStoreFailure_NotFoundOutOfPlace(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, store.ErrNotFound, func(method, what string, s *scene, got any, err error) {
		t.Helper()
		if method == "Find" || method == "Spend" {
			wantRefused(t, what, err) // there it means that no code matched
			return
		}
		wantPlain(t, what, err)
		wantZero(t, what, got)
		s.wantEvents(t, what)
	})
	eachStoreCall(t, fmt.Errorf("a store built on another one: %w", recovery.ErrInvalidCode), func(_, what string, s *scene, got any, err error) {
		t.Helper()
		wantPlain(t, what, err)
		wantZero(t, what, got)
		s.wantEvents(t, what)
	})
}

// The attack: commit on audit.ErrNotRecorded, because a removal that matches it
// stands, while the store removed nothing and the codes still work (CWE-636). A
// store that keeps a journal of its own may answer with that very error.
func TestStoreFailure_IsNeverAnUnrecordedEvent(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, fmt.Errorf("the journal: %w", audit.ErrNotRecorded), func(_, what string, s *scene, got any, err error) {
		t.Helper()
		wantPlain(t, what, err)
		if !strings.Contains(err.Error(), "the journal") {
			t.Errorf("%s: error = %v, want one that says what the store said", what, err)
		}
		wantZero(t, what, got)
		s.wantEvents(t, what)
	})
}

// Each rule for a stored sheet, broken alone. A fact with such a sheet would name
// no credential, or one of no known age.
func TestStoreFault_MalformedStatus(t *testing.T) {
	t.Parallel()
	good := recovery.Status{SheetID: "sheet", Remaining: 1, CreatedAt: now}
	for name, tc := range map[string]struct {
		edit     func(*recovery.Status)
		onlyFind bool
	}{
		"no id":                         {edit: func(s *recovery.Status) { s.SheetID = "" }},
		"no time":                       {edit: func(s *recovery.Status) { s.CreatedAt = time.Time{} }},
		"the zero time in another zone": {edit: func(s *recovery.Status) { s.CreatedAt = time.Time{}.In(time.FixedZone("", 3600)) }},
		"-1 codes":                      {edit: func(s *recovery.Status) { s.Remaining = -1 }},
		"no code, of an unused one":     {edit: func(s *recovery.Status) { s.Remaining = 0 }, onlyFind: true},
		"nothing at all":                {edit: func(s *recovery.Status) { *s = recovery.Status{} }},
	} {
		bad := good
		tc.edit(&bad)
		for _, c := range ceremonies()[1:3] {
			s, code := readyScene(t)
			s.st.status = func(recovery.Status) recovery.Status { return bad }
			got, err := c.run(t.Context(), s, code)
			if what := name + ": " + c.name; tc.onlyFind && c.name == "Spend" {
				if fact, ok := got.(recovery.Verified); err != nil || !ok || fact.Remaining != 0 {
					t.Errorf("%s = (%+v, %v), want a fact with none remaining", what, got, err)
				}
			} else {
				wantPlain(t, what, err)
				wantZero(t, what, got)
				s.wantEvents(t, what)
			}
		}
	}
	for _, c := range ceremonies()[1:3] {
		s, code := readyScene(t)
		s.st.status = func(recovery.Status) recovery.Status { return good }
		if _, err := c.run(t.Context(), s, code); err != nil {
			t.Errorf("%s with one code left: %v", c.name, err)
		}
	}
}
