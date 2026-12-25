package tokentest

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

const (
	// lockWindow is how long a call outside an open unit must keep waiting.
	lockWindow = 2 * time.Second
	// lockGrace is how long it may take once the unit has ended.
	lockGrace = 30 * time.Second
)

// writer is one writing call for a subject, whose outcome no other writer of the
// subject changes: it has a purpose and records of its own.
type writer struct {
	method string
	call   func(st token.Store) error // answers why the outcome is wrong
}

// writersOf stores what a call of each writing method for subject needs, under
// purposes that begin with prefix, and returns the calls.
func (s *probe) writersOf(t *testing.T, subject, prefix string) []writer {
	t.Helper()
	record := func(method string) token.Record {
		r := s.record(t, subject)
		r.Purpose = token.Purpose(prefix + "." + strings.ToLower(method))
		return r
	}
	insert, replace, imported := record("Insert"), record("Replace"), record("Import")
	consume, invalidate := record("Consume"), record("Invalidate")
	s.insert(t, consume, s.now)
	s.insert(t, invalidate, s.now)
	writers := []writer{
		{"Insert", func(st token.Store) error { return st.Insert(s.ctx, insert, s.now) }},
		{"Replace", func(st token.Store) error { return st.Replace(s.ctx, replace, s.now) }},
		{"Consume", func(st token.Store) error {
			_, err := st.Consume(s.ctx, consume.Purpose, only(consume), s.now)
			return err
		}},
		{"Invalidate", func(st token.Store) error {
			n, err := st.Invalidate(s.ctx, invalidate.Purpose, subject, s.now)
			if err == nil && n != 1 {
				err = errors.New("it counted another number than the 1 live record")
			}
			return err
		}},
	}
	if s.imports != nil {
		writers = append(writers, writer{"Import", func(st token.Store) error {
			importer, ok := st.(token.Importer)
			if !ok {
				return errors.New("the store has no Import")
			}
			return importer.Import(s.ctx, imported, only(imported), s.now)
		}})
	}
	return writers
}

// outcome is what a call outside a unit answered.
type outcome struct {
	method string
	err    error
}

// outside starts every call against the store itself, each in a goroutine of its
// own, and returns where their outcomes arrive.
func (s *probe) outside(calls []writer) chan outcome {
	done := make(chan outcome, len(calls))
	for _, w := range calls {
		go func() { done <- outcome{w.method, w.call(s.store)} }()
	}
	return done
}

// waited returns an error when a call finishes within the window.
func waited(done <-chan outcome) error {
	timer := time.NewTimer(lockWindow)
	defer timer.Stop()
	select {
	case o := <-done:
		return fmt.Errorf("%s of the same subject, called outside the unit, did not wait for it to end: the unit does not hold the lock of the subject (it answered %w)", o.method, orNil(o.err))
	case <-timer.C:
		return nil
	}
}

var errNone = errors.New("no error")

// orNil makes err something an error can wrap.
func orNil(err error) error {
	if err == nil {
		return errNone
	}
	return err
}

// finished requires that n calls finish without an error soon after the unit has
// ended.
func finished(t *testing.T, done <-chan outcome, n int) {
	t.Helper()
	timer := time.NewTimer(lockGrace)
	defer timer.Stop()
	for range n {
		select {
		case o := <-done:
			must(t, o.method+" outside the unit, after it committed", o.err)
		case <-timer.C:
			t.Fatalf("a call outside the unit did not finish within %v of its commit", lockGrace)
		}
	}
}

// unit runs fn in a transaction over the store under test and returns what Unit
// did. fn never ends its goroutine.
func (s *probe) unit(t *testing.T, fn func(bound token.Store) error) error {
	t.Helper()
	runs := 0
	err := s.h.Unit(t, s.store, func(bound token.Store) error {
		runs++
		if problems := s.h.Capabilities.problems(bound); len(problems) > 0 {
			return errors.New("the store bound to the unit: " + strings.Join(problems, "; "))
		}
		return fn(bound)
	})
	if runs != 1 {
		t.Fatalf("Unit ran its function %d times, want once", runs)
	}
	return err
}

// Without the lock, or with one that ends before the transaction does, two
// issues that run at once leave two live tokens (CWE-367). One window proves the
// inner method against all outer ones: they are of five purposes, so a lock for
// each purpose fails too.
func unitHoldsTheSubjectLock(t *testing.T, s *probe) {
	for i, method := range s.h.methods() {
		t.Run(method, func(t *testing.T) {
			own := newProbe(t, s.h, s.h.New(t))
			subject := own.subject(t)
			inner, outer := own.writersOf(t, subject, "inner")[i], own.writersOf(t, subject, "outer")
			var done chan outcome
			must(t, "a unit that holds one "+method, own.unit(t, func(bound token.Store) error {
				if err := inner.call(bound); err != nil {
					return err
				}
				done = own.outside(outer)
				return waited(done)
			}))
			finished(t, done, len(outer))
		})
	}
}

// A reset spends its token and then ends the others, while another link is asked
// for. The new link waits, and is the only one that works.
func unitConsumeThenInvalidate(t *testing.T, s *probe) {
	subject := s.subject(t)
	presented, other, next := s.inserted(t, subject), s.inserted(t, subject), s.record(t, subject)
	var done chan outcome
	count := 0
	must(t, "a unit of Consume and Invalidate", s.unit(t, func(bound token.Store) error {
		if _, err := bound.Consume(s.ctx, presented.Purpose, only(presented), s.now); err != nil {
			return err
		}
		done = s.outside([]writer{{"Replace", func(st token.Store) error { return st.Replace(s.ctx, next, s.now) }}})
		if err := waited(done); err != nil {
			return err
		}
		var err error
		count, err = bound.Invalidate(s.ctx, suitePurpose, subject, s.now)
		return err
	}))
	finished(t, done, 1)
	if count != 1 {
		t.Fatalf("Invalidate after a Consume in one unit counted %d, want the 1 other token", count)
	}
	s.spent(t, "the token that was presented", presented)
	s.spent(t, "the other token", other)
	s.consume(t, "the token of the Replace that waited", only(next), next, s.now)
}

var errRollBack = errors.New("tokentest: roll this unit back")

func unitRollsBack(t *testing.T, s *probe) {
	subject := s.subject(t)
	spent, invalidated, added := s.inserted(t, subject), s.record(t, subject), s.record(t, subject)
	invalidated.Purpose = otherPurpose
	s.insert(t, invalidated, s.now)
	err := s.unit(t, func(bound token.Store) error {
		if _, err := bound.Consume(s.ctx, spent.Purpose, only(spent), s.now); err != nil {
			return err
		}
		if err := bound.Insert(s.ctx, added, s.now); err != nil {
			return err
		}
		if _, err := bound.Invalidate(s.ctx, otherPurpose, subject, s.now); err != nil {
			return err
		}
		return errRollBack
	})
	if !errors.Is(err, errRollBack) {
		t.Fatalf("Unit answered %v, want the error of its function", err)
	}
	s.consume(t, "a token consumed in a unit that rolled back", only(spent), spent, s.now)
	s.consume(t, "a token invalidated in a unit that rolled back", only(invalidated), invalidated, s.now)
	s.consumeNotFound(t, "a token inserted in a unit that rolled back", added.Purpose, only(added), s.now)
	s.insert(t, added, s.now)
}

// On a store bound to a transaction every method is a savepoint, so one that is
// refused leaves nothing behind when the caller commits all the same.
func unitRefusedReplace(t *testing.T, s *probe) {
	older := s.inserted(t, s.subject(t))
	next := s.inserted(t, s.subject(t))
	next.Subject = older.Subject
	var refusal error
	must(t, "a unit that holds a refused Replace", s.unit(t, func(bound token.Store) error {
		refusal = bound.Replace(s.ctx, next, s.now)
		return nil
	}))
	requireAlone(t, "Replace of a held digest in a unit", refusal, store.ErrDuplicate)
	s.consume(t, "the older token after a refused Replace that was committed", only(older), older, s.now)
}
