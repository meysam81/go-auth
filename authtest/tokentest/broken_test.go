package tokentest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

type (
	writeFunc      func(s *brokenStore, r token.Record, now time.Time) error
	readFunc       func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error)
	invalidateFunc func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error)
	importFunc     func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error
)

// broken is one rule taken out of a store: the memory store with the methods
// given here in place of its own, or, with locks, a unitStore.
type broken struct {
	name, fails     string
	insert, replace writeFunc
	consume, find   readFunc
	invalidate      invalidateFunc
	imports         importFunc
	other           string      // the method an undeclared fault races against, when it is another
	seam            string      // the method that is not atomic; "" declares them all atomic
	undeclared      bool        // it claims to be atomic and is not
	locks           *lockFaults // of a unitStore
}

// brokenStore is wrong in its logic only: every access takes the lock, or the
// race detector would end the child for another reason than the suite.
type brokenStore struct {
	MemoryStore
	broken  *broken
	between func()
	gates   *gates          // of an undeclared race, in the subtest that must catch it
	claimed map[string]bool // what a call of several steps holds against its own kind
}

func (s *brokenStore) Insert(_ context.Context, r token.Record, now time.Time) error {
	insert := s.broken.insert
	if insert == nil {
		insert = (*brokenStore).rightInsert
	}
	return insert(s, r, now)
}

func (s *brokenStore) Replace(_ context.Context, r token.Record, now time.Time) error {
	replace := s.broken.replace
	if replace == nil {
		replace = (*brokenStore).rightReplace
	}
	s.comeSecond("Replace", r.Subject)
	err := replace(s, r, now)
	s.gates.arrive("Replace " + r.Subject)
	return err
}

func (s *brokenStore) Consume(_ context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	consume := s.broken.consume
	if consume == nil {
		consume = (*brokenStore).rightConsume
	}
	s.comeSecond("Consume", s.subjectOf(digests))
	r, err := consume(s, p, digests, now)
	if err == nil {
		s.gates.arrive("Consume " + r.Subject)
	}
	return r, err
}

func (s *brokenStore) Invalidate(_ context.Context, p token.Purpose, subject string, now time.Time) (int, error) {
	invalidate := s.broken.invalidate
	if invalidate == nil {
		invalidate = (*brokenStore).rightInvalidate
	}
	s.comeSecond("Invalidate", subject)
	n, err := invalidate(s, p, subject, now)
	s.gates.arrive("Invalidate " + subject)
	return n, err
}

func (s *brokenStore) Import(_ context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	imports := s.broken.imports
	if imports == nil {
		imports = (*brokenStore).rightImport
	}
	return imports(s, r, digests, now)
}

func (s *brokenStore) Find(_ context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	find := s.broken.find
	if find == nil {
		find = (*brokenStore).rightFind
	}
	return find(s, p, digests, now)
}

// The right methods are those of the memory store.

func (s *brokenStore) rightInsert(r token.Record, now time.Time) error {
	return s.MemoryStore.Insert(context.Background(), r, now)
}

func (s *brokenStore) rightReplace(r token.Record, now time.Time) error {
	return s.MemoryStore.Replace(context.Background(), r, now)
}

func (s *brokenStore) rightConsume(p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	return s.MemoryStore.Consume(context.Background(), p, digests, now)
}

func (s *brokenStore) rightInvalidate(p token.Purpose, subject string, now time.Time) (int, error) {
	return s.MemoryStore.Invalidate(context.Background(), p, subject, now)
}

func (s *brokenStore) rightImport(r token.Record, digests []keyring.Digest, now time.Time) error {
	return s.MemoryStore.Import(context.Background(), r, digests, now)
}

func (s *brokenStore) rightFind(p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	return s.MemoryStore.Find(context.Background(), p, digests, now)
}

// do is one step: it runs access under the lock.
func (s *brokenStore) do(access func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = map[string]token.Record{}
	}
	access()
}

// doErr is do for an access that can fail.
func (s *brokenStore) doErr(access func() error) (err error) {
	s.do(func() { err = access() })
	return err
}

// gates let the calls of an undeclared race wait for each other by name. A nil
// one lets everything pass.
type gates struct {
	mu       sync.Mutex
	arrivals map[string]int
	changed  chan struct{}
}

func newGates() *gates { return &gates{arrivals: map[string]int{}, changed: make(chan struct{})} }

func (g *gates) arrive(name string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.arrivals[name]++
	close(g.changed)
	g.changed = make(chan struct{})
}

// await returns when n calls have arrived at name, or after two seconds.
func (g *gates) await(name string, n int) {
	if g == nil {
		return
	}
	timeout := time.After(2 * time.Second)
	for {
		g.mu.Lock()
		arrived, changed := g.arrivals[name], g.changed
		g.mu.Unlock()
		if arrived >= n {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			return
		}
	}
}

// meet is the gap between the two steps of a method that races against its own
// kind: a declared one runs the seam, and an undeclared one waits until every
// caller of the subtest has done its first step.
func (s *brokenStore) meet(key string) {
	s.between()
	s.gates.arrive("meet " + key)
	s.gates.await("meet "+key, raceCallers)
}

// letIn is the gap of a method that races against another: an undeclared one
// waits until a call of the other method for the subject has finished.
func (s *brokenStore) letIn(method, subject string) {
	s.between()
	s.gates.arrive("first step for " + subject)
	s.gates.await(method+" "+subject, 1)
}

// comeSecond holds the method that an undeclared fault races against until the
// faulty one has done its first step for the subject. Without it the right
// method may finish first for every subject, and the fault never shows.
func (s *brokenStore) comeSecond(method, subject string) {
	if method == s.broken.other {
		s.gates.await("first step for "+subject, 1)
	}
}

// subjectOf returns the subject of the first held record among digests.
func (s *brokenStore) subjectOf(digests []keyring.Digest) (subject string) {
	s.do(func() {
		for _, d := range digests {
			if r, ok := s.records[string(d)]; ok {
				subject = r.Subject
				return
			}
		}
	})
	return subject
}

func (b *broken) suite() func(*testing.T) {
	h := memoryHarness()
	if b.locks != nil {
		h.New = func(*testing.T) token.Store { return newUnitStore(*b.locks, func() {}) }
		h.Capabilities, h.Unit = everything, inUnit
		return Suite(h)
	}
	open := func(between func(), g *gates) token.Store {
		return &brokenStore{broken: b, between: between, gates: g, claimed: map[string]bool{}}
	}
	h.New = func(t *testing.T) token.Store {
		if b.undeclared && strings.HasSuffix(t.Name(), "/"+b.fails) {
			return open(func() {}, newGates())
		}
		return open(func() {}, nil)
	}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) token.Store { return open(between, nil) }
		h.Atomic = slices.DeleteFunc(slices.Clone(allMethods), func(m string) bool { return m == b.seam })
	}
	return Suite(h)
}

// The combinators below return broken stores in which several methods share one
// fault. None of them removes the refusals of the memory store.

// onRecord passes every record through edit on its way in.
func onRecord(edit func(r token.Record, now time.Time) token.Record) broken {
	return broken{
		insert: func(s *brokenStore, r token.Record, now time.Time) error {
			if err := refuse("insert", r.Subject, now); err != nil {
				return err
			}
			return s.doErr(func() error { return s.add(edit(r, now)) })
		},
		replace: func(s *brokenStore, r token.Record, now time.Time) error {
			if err := refuse("replace", r.Subject, now); err != nil {
				return err
			}
			return s.doErr(func() error {
				if s.held(r.Digest) {
					return store.ErrDuplicate
				}
				s.spend(r.Purpose, r.Subject, now)
				return s.add(edit(r, now))
			})
		},
		imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			if err := refuse("import", r.Subject, now); err != nil {
				return err
			}
			return s.doErr(func() error {
				if s.held(digests...) {
					return store.ErrDuplicate
				}
				return s.add(edit(r, now))
			})
		},
	}
}

// onDigests passes every digest through edit, on its way in and in a look-up.
func onDigests(edit func(keyring.Digest) keyring.Digest) broken {
	each := func(digests []keyring.Digest) []keyring.Digest {
		out := make([]keyring.Digest, 0, len(digests))
		for _, d := range digests {
			out = append(out, edit(d))
		}
		return out
	}
	in := func(r token.Record) token.Record { r.Digest = edit(r.Digest); return r }
	return broken{
		insert:  func(s *brokenStore, r token.Record, now time.Time) error { return s.rightInsert(in(r), now) },
		replace: func(s *brokenStore, r token.Record, now time.Time) error { return s.rightReplace(in(r), now) },
		imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			return s.rightImport(in(r), each(digests), now)
		},
		consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			return s.rightConsume(p, each(digests), now)
		},
		find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			return s.rightFind(p, each(digests), now)
		},
	}
}

// onPurpose passes every purpose through edit.
func onPurpose(edit func(token.Purpose) token.Purpose) broken {
	in := func(r token.Record) token.Record { r.Purpose = edit(r.Purpose); return r }
	return broken{
		insert:  func(s *brokenStore, r token.Record, now time.Time) error { return s.rightInsert(in(r), now) },
		replace: func(s *brokenStore, r token.Record, now time.Time) error { return s.rightReplace(in(r), now) },
		consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			return s.rightConsume(edit(p), digests, now)
		},
	}
}

// onNow passes every now through edit, a zero one left alone.
func onNow(edit func(time.Time) time.Time) broken {
	at := func(now time.Time) time.Time {
		if now.IsZero() {
			return now
		}
		return edit(now)
	}
	return broken{
		insert:  func(s *brokenStore, r token.Record, now time.Time) error { return s.rightInsert(r, at(now)) },
		replace: func(s *brokenStore, r token.Record, now time.Time) error { return s.rightReplace(r, at(now)) },
		imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			return s.rightImport(r, digests, at(now))
		},
		consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightConsume(p, digests, at(now))
			r.UsedAt = time.Time{} // so that the look-up is judged, not the mark
			return r, err
		},
		find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			return s.rightFind(p, digests, at(now))
		},
		invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error) {
			return s.rightInvalidate(p, subject, at(now))
		},
	}
}

// accepting leaves out the refusals of the arguments that wrong describes.
func accepting(wrong func(subject string, now time.Time) bool) broken {
	return broken{
		insert: func(s *brokenStore, r token.Record, now time.Time) error {
			if !wrong(r.Subject, now) {
				return s.rightInsert(r, now)
			}
			return s.doErr(func() error { return s.add(r) })
		},
		replace: func(s *brokenStore, r token.Record, now time.Time) error {
			if !wrong(r.Subject, now) {
				return s.rightReplace(r, now)
			}
			return s.doErr(func() error { s.spend(r.Purpose, r.Subject, now); return s.add(r) })
		},
		imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			if !wrong(r.Subject, now) {
				return s.rightImport(r, digests, now)
			}
			return s.doErr(func() error { return s.add(r) })
		},
		consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			if !wrong("s", now) {
				return s.rightConsume(p, digests, now)
			}
			return readWhere(isLive, true)(s, p, digests, now)
		},
		find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			if !wrong("s", now) {
				return s.rightFind(p, digests, now)
			}
			return readWhere(isLive, false)(s, p, digests, now)
		},
		invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (n int, err error) {
			if !wrong(subject, now) {
				return s.rightInvalidate(p, subject, now)
			}
			s.do(func() { n = s.spend(p, subject, now) })
			return n, nil
		},
	}
}

// matcher judges a held record for a look-up.
type matcher func(r *token.Record, p token.Purpose, now time.Time) bool

func isLive(r *token.Record, p token.Purpose, now time.Time) bool {
	return r.Purpose == p && r.UsedAt.IsZero() && r.ExpiresAt.After(now)
}

// readWhere is a Consume, or a Find when it does not mark, that takes every
// record that match accepts.
func readWhere(match matcher, mark bool) readFunc {
	return readPicking(match, mark, theOne)
}

// readPicking is readWhere with a say in what several matches, in the order of
// the digests, answer.
func readPicking(match matcher, mark bool, pick func(matches []token.Record) (token.Record, error)) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		var matches []token.Record
		s.do(func() {
			for _, d := range distinct(digests) {
				r, ok := s.records[string(d)]
				if !ok || !match(&r, p, now) {
					continue
				}
				matches = append(matches, r)
				if mark {
					s.mark(string(d), now)
				}
			}
		})
		return pick(matches)
	}
}

// The ways to answer with one of two records, each of which grants a secret to
// somebody it may not belong to.

func pickFirst(matches []token.Record) (token.Record, error) {
	return theOne(matches[:min(1, len(matches))])
}

func pickLast(matches []token.Record) (token.Record, error) {
	return theOne(matches[max(0, len(matches)-1):])
}

func sameSubject(matches []token.Record) bool {
	return len(matches) > 0 && !slices.ContainsFunc(matches, func(r token.Record) bool { return r.Subject != matches[0].Subject })
}

// pickOfOneSubject refuses two records only when they name two subjects.
func pickOfOneSubject(matches []token.Record) (token.Record, error) {
	if sameSubject(matches) {
		return pickFirst(matches)
	}
	return theOne(matches)
}

// pickAcrossSubjects refuses two records only when they name one subject.
func pickAcrossSubjects(matches []token.Record) (token.Record, error) {
	if sameSubject(matches) {
		return theOne(matches)
	}
	return pickFirst(matches)
}

// notAtZero puts the refusal of a zero now in front of read.
func notAtZero(read readFunc) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		if err := refuseNow("read", now); err != nil {
			return token.Record{}, err
		}
		return read(s, p, digests, now)
	}
}

func consumeWhere(match matcher) readFunc { return notAtZero(readWhere(match, true)) }
func findWhere(match matcher) readFunc    { return notAtZero(readWhere(match, false)) }

// consumeThen runs a right Consume and then edit on what it answered.
func consumeThen(edit func(s *brokenStore, digests []keyring.Digest, now time.Time, r token.Record, err error) (token.Record, error)) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		r, err := s.rightConsume(p, digests, now)
		if now.IsZero() {
			return r, err
		}
		return edit(s, digests, now, r, err)
	}
}

// onLookup passes the digests of a look-up through edit, before read.
func onLookup(read readFunc, edit func(s *brokenStore, digests []keyring.Digest) []keyring.Digest) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		return read(s, p, edit(s, digests), now)
	}
}

// hiddenBy ends the list of a look-up at the first held record that dead
// accepts, before read: a live one behind it is never seen.
func hiddenBy(read readFunc, dead func(r *token.Record, now time.Time) bool) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		end := len(digests)
		s.do(func() {
			for i, d := range digests {
				if r, ok := s.records[string(d)]; ok && dead(&r, now) {
					end = i
					return
				}
			}
		})
		return read(s, p, digests[:end], now)
	}
}

func wasUsed(r *token.Record, _ time.Time) bool      { return !r.UsedAt.IsZero() }
func hasExpired(r *token.Record, now time.Time) bool { return !r.ExpiresAt.After(now) }

// issuedByNow also refuses a live record that a clock ahead of now issued.
func issuedByNow(r *token.Record, p token.Purpose, now time.Time) bool {
	return isLive(r, p, now) && !r.IssuedAt.After(now)
}

// insertUnless is an Insert that writes over what is there unless taken says that
// the digest is held.
func insertUnless(taken func(held, r *token.Record) bool) writeFunc {
	return func(s *brokenStore, r token.Record, now time.Time) error {
		if err := refuse("insert", r.Subject, now); err != nil {
			return err
		}
		return s.doErr(func() error {
			if held, ok := s.records[string(r.Digest)]; ok && taken(&held, &r) {
				return store.ErrDuplicate
			}
			s.records[string(r.Digest)] = clone(r)
			return nil
		})
	}
}

// spendWhere marks every unused record of which match says so, and returns how
// many of them count.
func (s *brokenStore) spendWhere(now time.Time, match, counts func(r *token.Record) bool) (n int) {
	for d := range s.records {
		r := s.records[d]
		if counts(&r) {
			n++
		}
		if r.UsedAt.IsZero() && match(&r) {
			s.mark(d, now)
		}
	}
	return n
}

func never(*token.Record) bool { return false }

func of(p token.Purpose, subject string) func(*token.Record) bool {
	return func(r *token.Record) bool { return r.Purpose == p && r.Subject == subject }
}

// replaceWhere is a Replace that marks the unused records match accepts.
func replaceWhere(match func(held, r *token.Record, now time.Time) bool) writeFunc {
	return func(s *brokenStore, r token.Record, now time.Time) error {
		if err := refuse("replace", r.Subject, now); err != nil {
			return err
		}
		return s.doErr(func() error {
			if s.held(r.Digest) {
				return store.ErrDuplicate
			}
			s.spendWhere(now, func(held *token.Record) bool { return match(held, &r, now) }, never)
			return s.add(r)
		})
	}
}

// invalidateWhere is an Invalidate that marks and counts as told.
func invalidateWhere(match, counts func(r *token.Record, p token.Purpose, subject string, now time.Time) bool) invalidateFunc {
	return func(s *brokenStore, p token.Purpose, subject string, now time.Time) (n int, err error) {
		if err := refuse("invalidate", subject, now); err != nil {
			return 0, err
		}
		s.do(func() {
			n = s.spendWhere(now, func(r *token.Record) bool { return match(r, p, subject, now) }, func(r *token.Record) bool { return counts(r, p, subject, now) })
		})
		return n, nil
	}
}

func ofSubject(r *token.Record, p token.Purpose, subject string, _ time.Time) bool {
	return r.Purpose == p && r.Subject == subject
}

func liveOf(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
	return ofSubject(r, p, subject, now) && isLive(r, p, now)
}

// claim holds key against other calls that claim it, and is false when one does.
func (s *brokenStore) claim(key string) bool {
	if s.claimed[key] {
		return false
	}
	s.claimed[key] = true
	return true
}

// consumeInSteps reads the live matches, runs gap, and then marks what it read.
// With claims, a second Consume finds nothing in between, so only the race
// against another method is left.
func consumeInSteps(claims bool, gap func(s *brokenStore, digests []keyring.Digest, subject string), write func(s *brokenStore, subject string, before map[string]token.Record)) readFunc {
	return notAtZero(func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		var matches []token.Record
		before := map[string]token.Record{}
		s.do(func() {
			matches = s.live(p, digests, now)
			for i := range matches {
				if claims && !s.claim(string(matches[i].Digest)) {
					matches = nil
					return
				}
			}
			for d := range s.records {
				before[d] = s.records[d]
			}
		})
		if len(matches) == 0 {
			return token.Record{}, store.ErrNotFound
		}
		gap(s, digests, matches[0].Subject)
		s.do(func() {
			write(s, matches[0].Subject, before)
			for i := range matches {
				s.mark(string(matches[i].Digest), now)
			}
		})
		return theOne(matches)
	})
}

func writesNothingElse(*brokenStore, string, map[string]token.Record) {}

// writeStale puts the records of the subject back as they were read.
func writeStale(s *brokenStore, subject string, before map[string]token.Record) {
	for d := range s.records {
		if s.records[d].Subject != subject {
			continue
		}
		if r, ok := before[d]; ok {
			s.records[d] = r
		} else {
			delete(s.records, d)
		}
	}
}

func meetOnDigest(s *brokenStore, digests []keyring.Digest, _ string) { s.meet(string(digests[0])) }

func letInFor(method string) func(*brokenStore, []keyring.Digest, string) {
	return func(s *brokenStore, _ []keyring.Digest, subject string) { s.letIn(method, subject) }
}

// consumeTwoKeysInTwoSteps is atomic for one match, and marks two one after the
// other.
var consumeTwoKeysInTwoSteps = notAtZero(func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	var matches []token.Record
	s.do(func() {
		if matches = s.live(p, digests, now); len(matches) > 0 {
			s.mark(string(matches[0].Digest), now)
		}
	})
	if len(matches) == 0 {
		return token.Record{}, store.ErrNotFound
	}
	if len(matches) > 1 {
		s.letIn("Consume", matches[0].Subject)
		s.do(func() { s.mark(string(matches[1].Digest), now) })
	}
	return theOne(matches)
})

func insertInSteps(s *brokenStore, r token.Record, now time.Time) error {
	if err := refuse("insert", r.Subject, now); err != nil {
		return err
	}
	held := false
	s.do(func() { held = s.held(r.Digest) })
	if held {
		return store.ErrDuplicate
	}
	s.meet(string(r.Digest))
	s.do(func() { s.records[string(r.Digest)] = clone(r) })
	return nil
}

// replaceInSteps runs first, then the gap, then last. A held digest is refused
// before anything is written.
func replaceInSteps(first func(s *brokenStore, r *token.Record, now time.Time) (older []string), gap func(s *brokenStore, r *token.Record), last func(s *brokenStore, r *token.Record, older []string, now time.Time) error) writeFunc {
	return func(s *brokenStore, r token.Record, now time.Time) error {
		if err := refuse("replace", r.Subject, now); err != nil {
			return err
		}
		var older []string
		if err := s.doErr(func() error {
			if s.held(r.Digest) {
				return store.ErrDuplicate
			}
			older = first(s, &r, now)
			return nil
		}); err != nil {
			return err
		}
		gap(s, &r)
		return s.doErr(func() error { return last(s, &r, older, now) })
	}
}

var (
	replaceReadsThenWrites = replaceInSteps(
		func(s *brokenStore, r *token.Record, _ time.Time) (older []string) {
			for d := range s.records {
				if held := s.records[d]; held.UsedAt.IsZero() && of(r.Purpose, r.Subject)(&held) {
					older = append(older, d)
				}
			}
			return older
		},
		func(s *brokenStore, r *token.Record) { s.meet(r.Subject) },
		func(s *brokenStore, r *token.Record, older []string, now time.Time) error {
			if s.held(r.Digest) {
				return store.ErrDuplicate
			}
			for _, d := range older {
				s.mark(d, now)
			}
			return s.add(*r)
		},
	)
	replaceSameDigestTwice = replaceInSteps(
		func(*brokenStore, *token.Record, time.Time) []string { return nil },
		func(s *brokenStore, r *token.Record) { s.meet(string(r.Digest)) },
		func(s *brokenStore, r *token.Record, _ []string, now time.Time) error {
			s.spend(r.Purpose, r.Subject, now)
			s.records[string(r.Digest)] = clone(*r)
			return nil
		},
	)
	replaceMarksThenInserts = replaceInSteps(
		func(s *brokenStore, r *token.Record, now time.Time) []string {
			s.spend(r.Purpose, r.Subject, now)
			return nil
		},
		func(s *brokenStore, r *token.Record) { s.letIn("Invalidate", r.Subject) },
		func(s *brokenStore, r *token.Record, _ []string, now time.Time) error {
			if s.held(r.Digest) {
				return store.ErrDuplicate
			}
			s.spend(r.Purpose, r.Subject, now)
			return s.add(*r)
		},
	)
)

// invalidateInSteps counts, runs gap, and then marks. With claims, a second
// Invalidate counts nothing in between.
func invalidateInSteps(claims bool, gap func(s *brokenStore, subject string), write func(s *brokenStore, subject string, before map[string]token.Record)) invalidateFunc {
	return func(s *brokenStore, p token.Purpose, subject string, now time.Time) (n int, err error) {
		if err := refuse("invalidate", subject, now); err != nil {
			return 0, err
		}
		before, free := map[string]token.Record{}, true
		s.do(func() {
			if free = !claims || s.claim("Invalidate "+subject); !free {
				return
			}
			for d := range s.records {
				r := s.records[d]
				before[d] = r
				if liveOf(&r, p, subject, now) {
					n++
				}
			}
		})
		if !free {
			return 0, nil
		}
		gap(s, subject)
		s.do(func() {
			write(s, subject, before)
			s.spend(p, subject, now)
			delete(s.claimed, "Invalidate "+subject)
		})
		return n, nil
	}
}

// importInSteps looks for the digests, runs the gap, and then writes.
func importInSteps(write func(s *brokenStore, r token.Record) error) importFunc {
	return func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
		if err := refuse("import", r.Subject, now); err != nil {
			return err
		}
		held := false
		s.do(func() { held = s.held(digests...) })
		if held {
			return store.ErrDuplicate
		}
		s.meet(r.Subject)
		return s.doErr(func() error { return write(s, r) })
	}
}

func overwrite(s *brokenStore, r token.Record) error {
	s.records[string(r.Digest)] = clone(r)
	return nil
}

// importUnless is an Import that writes unless taken says that a held record
// counts.
func importUnless(taken func(held *token.Record, now time.Time) bool) importFunc {
	return func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
		if err := refuse("import", r.Subject, now); err != nil {
			return err
		}
		return s.doErr(func() error {
			for _, d := range digests {
				if held, ok := s.records[string(d)]; ok && taken(&held, now) {
					return store.ErrDuplicate
				}
			}
			return overwrite(s, r)
		})
	}
}

// importUnlessHeld is an Import that sees only the held records that counts
// accepts for r.
func importUnlessHeld(counts func(old, r *token.Record) bool) importFunc {
	return func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
		if err := refuse("import", r.Subject, now); err != nil {
			return err
		}
		return s.doErr(func() error {
			for _, d := range digests {
				if old, ok := s.records[string(d)]; ok && counts(&old, &r) {
					return store.ErrDuplicate
				}
			}
			return s.add(r)
		})
	}
}

// wallClock returns the clock reading of at as if it were in UTC.
func wallClock(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

func overlaps(a, b string) bool { return strings.HasPrefix(a, b) || strings.HasPrefix(b, a) }

func lowerASCII(d keyring.Digest) keyring.Digest {
	out := bytes.Clone(d)
	for i, b := range out {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + 'a' - 'A'
		}
	}
	return out
}

// thenOnDuplicate runs damage under the lock when write was refused for a held
// digest: a refusal that is no refusal of the write.
func thenOnDuplicate(write writeFunc, damage func(s *brokenStore, r token.Record)) writeFunc {
	return func(s *brokenStore, r token.Record, now time.Time) error {
		err := write(s, r, now)
		if errors.Is(err, store.ErrDuplicate) {
			s.do(func() { damage(s, r) })
		}
		return err
	}
}

// clearMark makes a held record unused again.
func clearMark(s *brokenStore, r token.Record) {
	if held, ok := s.records[string(r.Digest)]; ok {
		held.UsedAt = time.Time{}
		s.records[string(r.Digest)] = held
	}
}

func dropBindingOf(read readFunc) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		r, err := read(s, p, digests, now)
		r.Binding = nil
		return r, err
	}
}

var errConflict = errors.New("conflict")
