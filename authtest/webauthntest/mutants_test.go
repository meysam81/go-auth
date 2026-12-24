package webauthntest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// broken is a store with one rule taken out: a method that is not nil replaces
// the one of the memory store. It is wrong in its logic only: every access
// takes the lock, or the race detector would end the child for another reason
// than the suite.
type broken struct {
	name, fails string
	insert      func(s *brokenStore, c webauthn.Credential) error
	list        func(s *brokenStore, subject, rp string) []webauthn.Credential
	record      func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error)
	mark        func(s *brokenStore, subject string, id []byte, at time.Time) error
	ensure      func(s *brokenStore, subject string, h []byte) ([]byte, error)
	subject     func(s *brokenStore, h []byte) (string, error)
	seam        string // the method that is not atomic; "" declares all atomic
	undeclared  bool   // it claims to be atomic and is not
}

type brokenStore struct {
	MemoryStore
	b       *broken
	between func()
	inOrder readsFirst
}

func (s *brokenStore) Insert(ctx context.Context, c webauthn.Credential) error {
	if s.b.insert == nil {
		return s.MemoryStore.Insert(ctx, c)
	}
	return s.b.insert(s, c)
}

func (s *brokenStore) List(ctx context.Context, subject, rp string) ([]webauthn.Credential, error) {
	if s.b.list == nil {
		return s.MemoryStore.List(ctx, subject, rp)
	}
	return s.b.list(s, subject, rp), nil
}

func (s *brokenStore) RecordAssertion(ctx context.Context, u webauthn.AssertionUpdate) (bool, error) {
	if s.b.record == nil {
		return s.MemoryStore.RecordAssertion(ctx, u)
	}
	return s.b.record(s, u)
}

func (s *brokenStore) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	if s.b.mark == nil {
		return s.MemoryStore.MarkCloneSuspected(ctx, subject, id, at)
	}
	return s.b.mark(s, subject, id, at)
}

func (s *brokenStore) Ensure(ctx context.Context, subject string, h []byte) ([]byte, error) {
	if s.b.ensure == nil {
		return s.MemoryStore.Ensure(ctx, subject, h)
	}
	return s.b.ensure(s, subject, h)
}

func (s *brokenStore) Subject(ctx context.Context, h []byte) (string, error) {
	if s.b.subject == nil {
		return s.MemoryStore.Subject(ctx, h)
	}
	return s.b.subject(s, h)
}

func (b *broken) suite() func(*testing.T) {
	open := func(between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
		s := &brokenStore{b: b, between: between}
		return s, s
	}
	h := Harness{NewSubject: newSubject, Atomic: allAtomic, New: func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
		if b.undeclared {
			return open(untilTwo())
		}
		return open(func() {})
	}}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
			return open(between)
		}
		h.Atomic = slices.DeleteFunc(slices.Clone(allAtomic), func(m string) bool { return m == b.seam })
	}
	return Suite(h)
}

// raceWait is the longest an undeclared mutant holds a caller for another.
const raceWait = 100 * time.Millisecond

func waitFor(c <-chan struct{}) {
	select {
	case <-c:
	case <-time.After(raceWait):
	}
}

// untilTwo returns a function that holds its first caller until a second one
// has come: two callers that read before either writes.
func untilTwo() func() {
	var callers atomic.Int32
	second := make(chan struct{})
	return func() {
		if callers.Add(1) == 2 {
			close(second)
		}
		waitFor(second)
	}
}

// readsFirst orders a mark and an assertion of one credential: the mark reads,
// the assertion is stored, the mark writes.
type readsFirst struct {
	mu sync.Mutex
	by map[string]*markOrder
}

type markOrder struct {
	read, stored         chan struct{}
	readOnce, storedOnce sync.Once
}

func (r *readsFirst) of(id []byte) *markOrder {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.by == nil {
		r.by = make(map[string]*markOrder)
	}
	o := r.by[string(id)]
	if o == nil {
		o = &markOrder{read: make(chan struct{}), stored: make(chan struct{})}
		r.by[string(id)] = o
	}
	return o
}

// The primitives the broken methods are made of. Each is one access.

type match func(c *webauthn.Credential) bool

func owned(subject string, id []byte) match {
	return func(c *webauthn.Credential) bool { return c.Subject == subject && bytes.Equal(c.ID, id) }
}

func (s *brokenStore) where(m match) []webauthn.Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []webauthn.Credential
	for i := range s.creds {
		if m(&s.creds[i]) {
			out = append(out, cloneCredential(s.creds[i]))
		}
	}
	return out
}

// change edits every credential m matches, and returns how many matched and
// how many the edit changed.
func (s *brokenStore) change(m match, edit func(c *webauthn.Credential)) (matched, changed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.creds {
		if !m(&s.creds[i]) {
			continue
		}
		before := cloneCredential(s.creds[i])
		edit(&s.creds[i])
		matched++
		if !reflect.DeepEqual(before, s.creds[i]) {
			changed++
		}
	}
	return matched, changed
}

func (s *brokenStore) add(c webauthn.Credential, conflict match) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.creds {
		if conflict(&s.creds[i]) {
			return store.ErrDuplicate
		}
	}
	s.creds = append(s.creds, cloneCredential(c))
	return nil
}

func sameID(c webauthn.Credential) match {
	return func(held *webauthn.Credential) bool { return bytes.Equal(held.ID, c.ID) }
}

func nothing(*webauthn.Credential) bool { return false }

var errZero = errors.New("zero time")

// insertAs returns an Insert that stores the credential edit left.
func insertAs(edit func(c *webauthn.Credential)) func(*brokenStore, webauthn.Credential) error {
	return func(s *brokenStore, c webauthn.Credential) error {
		c = cloneCredential(c)
		edit(&c)
		return s.add(c, sameID(c))
	}
}

// insertUnique returns an Insert that takes two IDs for one by same.
func insertUnique(same func(held, asked []byte) bool) func(*brokenStore, webauthn.Credential) error {
	return func(s *brokenStore, c webauthn.Credential) error {
		return s.add(c, func(held *webauthn.Credential) bool { return same(held.ID, c.ID) })
	}
}

func insertReadThenWrite(s *brokenStore, c webauthn.Credential) error {
	if len(s.where(sameID(c))) > 0 {
		return store.ErrDuplicate
	}
	s.between()
	return s.add(c, nothing)
}

func setTo(u webauthn.AssertionUpdate) func(c *webauthn.Credential) {
	return func(c *webauthn.Credential) { *c = after(*c, u) }
}

// recordWhere returns a RecordAssertion that updates what m matches.
func recordWhere(m func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool) func(*brokenStore, webauthn.AssertionUpdate) (bool, error) {
	return func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
		if u.At.IsZero() {
			return false, errZero
		}
		n, _ := s.change(func(c *webauthn.Credential) bool { return m(c, u) }, setTo(u))
		return n > 0, nil
	}
}

func current(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
	return owned(u.Subject, u.CredentialID)(c) && c.SignCount == u.PrevSignCount
}

// readFirst returns what an update that reads before it writes finds, and
// whether it goes on.
func readFirst(s *brokenStore, u webauthn.AssertionUpdate) (webauthn.Credential, bool, error) {
	if u.At.IsZero() {
		return webauthn.Credential{}, false, errZero
	}
	held := s.where(func(c *webauthn.Credential) bool { return current(c, u) })
	if len(held) == 0 {
		return webauthn.Credential{}, false, nil
	}
	s.between()
	return held[0], true, nil
}

func recordReadThenWrite(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
	_, found, err := readFirst(s, u)
	if found {
		s.change(owned(u.Subject, u.CredentialID), setTo(u))
	}
	return found, err
}

// recordThen returns a RecordAssertion that edits, in the same access, what it has
// updated; held is the credential before.
func recordThen(edit func(c *webauthn.Credential, held webauthn.Credential, u webauthn.AssertionUpdate)) func(*brokenStore, webauthn.AssertionUpdate) (bool, error) {
	return func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
		if u.At.IsZero() {
			return false, errZero
		}
		n, _ := s.change(func(c *webauthn.Credential) bool { return current(c, u) }, func(c *webauthn.Credential) {
			held := cloneCredential(*c)
			setTo(u)(c)
			edit(c, held, u)
		})
		return n > 0, nil
	}
}

// recordStaleUV applies u to a row that still has the counter, and writes the
// UVInitialized it worked out from held, which was read before.
func recordStaleUV(s *brokenStore, held webauthn.Credential, u webauthn.AssertionUpdate) bool {
	n, _ := s.change(func(c *webauthn.Credential) bool { return current(c, u) }, func(c *webauthn.Credential) {
		setTo(u)(c)
		c.UVInitialized = held.UVInitialized || u.UVInitialized
	})
	return n > 0
}

// markWhere returns a MarkCloneSuspected that marks what m matches.
func markWhere(m func(subject string, id []byte) match) func(*brokenStore, string, []byte, time.Time) error {
	return func(s *brokenStore, subject string, id []byte, at time.Time) error {
		if at.IsZero() {
			return errZero
		}
		if n, _ := s.change(m(subject, id), func(c *webauthn.Credential) { c.CloneSuspectedAt = at }); n == 0 {
			return store.ErrNotFound
		}
		return nil
	}
}

// markStale reads the credential, runs step, and writes it back whole.
func markStale(step func(s *brokenStore, id []byte)) func(*brokenStore, string, []byte, time.Time) error {
	return func(s *brokenStore, subject string, id []byte, at time.Time) error {
		held := s.where(owned(subject, id))
		switch {
		case at.IsZero():
			return errZero
		case len(held) == 0:
			return store.ErrNotFound
		}
		step(s, id)
		held[0].CloneSuspectedAt = at
		s.change(owned(subject, id), func(c *webauthn.Credential) { *c = held[0] })
		return nil
	}
}

func (s *brokenStore) handleOf(subject string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.handles[subject])
}

func (s *brokenStore) holderOf(h []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byHandle[string(h)]
}

// hold gives subject the handle h, whoever holds what.
func (s *brokenStore) hold(subject string, h []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.give(subject, h)
}

// give is hold for a caller that has the lock.
func (s *brokenStore) give(subject string, h []byte) []byte {
	if s.handles == nil {
		s.handles, s.byHandle = make(map[string][]byte), make(map[string]string)
	}
	s.handles[subject] = bytes.Clone(h)
	s.byHandle[string(h)] = subject
	return bytes.Clone(h)
}

func ensureReadThenWrite(s *brokenStore, subject string, h []byte) ([]byte, error) {
	if have := s.handleOf(subject); have != nil {
		return have, nil
	}
	if s.holderOf(h) != "" {
		return nil, store.ErrDuplicate
	}
	s.between()
	return s.hold(subject, h), nil
}

// subjectWhere returns a Subject that finds a handle by same.
func subjectWhere(same func(held, asked []byte) bool) func(*brokenStore, []byte) (string, error) {
	return func(s *brokenStore, h []byte) (string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for held, subject := range s.byHandle {
			if same([]byte(held), h) {
				return subject, nil
			}
		}
		return "", store.ErrNotFound
	}
}

// sameBase64Folded is what a case-insensitive collation answers for two values
// kept base64-encoded.
func sameBase64Folded(held, asked []byte) bool {
	encode := base64.StdEncoding.EncodeToString
	return strings.EqualFold(encode(held), encode(asked))
}

func wallClock(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

// brokenStores holds one store for each rule the suite guards.
func brokenStores() []broken {
	return []broken{
		// What List answers.
		{name: "ListAnswersOnlyOne", fails: "InsertThenList", list: func(s *brokenStore, subject, rp string) []webauthn.Credential {
			got := s.where(func(c *webauthn.Credential) bool { return c.Subject == subject && c.RPID == rp })
			return got[:min(len(got), 1)]
		}},
		{name: "ListIgnoresRPID", fails: "ListFiltersByRPID", list: func(s *brokenStore, subject, _ string) []webauthn.Credential {
			return s.where(func(c *webauthn.Credential) bool { return c.Subject == subject })
		}},
		{name: "ListMatchesRPIDSuffix", fails: "ListFiltersByRPID", list: func(s *brokenStore, subject, rp string) []webauthn.Credential {
			return s.where(func(c *webauthn.Credential) bool { return c.Subject == subject && strings.HasSuffix(c.RPID, rp) })
		}},
		{name: "ListMatchesRPIDPrefix", fails: "ListFiltersByRPID", list: func(s *brokenStore, subject, rp string) []webauthn.Credential {
			return s.where(func(c *webauthn.Credential) bool { return c.Subject == subject && strings.HasPrefix(c.RPID, rp) })
		}},
		{name: "ListIgnoresSubject", fails: "ListOtherSubjectIsEmpty", list: func(s *brokenStore, _, rp string) []webauthn.Credential {
			return s.where(func(c *webauthn.Credential) bool { return c.RPID == rp })
		}},

		// One credential ID, one credential.
		{name: "InsertUpserts", fails: "DuplicateIDSameSubject_ErrDuplicate", insert: func(s *brokenStore, c webauthn.Credential) error {
			if n, _ := s.change(sameID(c), func(held *webauthn.Credential) { *held = cloneCredential(c) }); n > 0 {
				return nil
			}
			return s.add(c, sameID(c))
		}},
		{name: "InsertUniquePerSubject", fails: "DuplicateIDOtherSubject_ErrDuplicate", insert: func(s *brokenStore, c webauthn.Credential) error {
			return s.add(c, owned(c.Subject, c.ID))
		}},
		{name: "InsertUniquePerRPID", fails: "DuplicateIDOtherSubject_ErrDuplicate", insert: func(s *brokenStore, c webauthn.Credential) error {
			return s.add(c, func(held *webauthn.Credential) bool { return held.RPID == c.RPID && bytes.Equal(held.ID, c.ID) })
		}},
		{name: "InsertUniqueFoldsCase", fails: "CredentialIDsCompareAsBytes", insert: insertUnique(bytes.EqualFold)},
		{name: "InsertUniqueFoldsCaseOfBase64", fails: "CredentialIDsCompareAsBytes", insert: insertUnique(sameBase64Folded)},
		{name: "InsertUniqueOnFirstBytes", fails: "CredentialIDsCompareAsBytes", insert: insertUnique(func(held, asked []byte) bool {
			return bytes.Equal(held[:min(len(held), 255)], asked[:min(len(asked), 255)])
		})},
		{name: "InsertReadThenWrite", fails: "InterleavedInsert/OneWinner", insert: insertReadThenWrite, seam: "Insert"},
		{name: "InsertRacesUndeclared", fails: "ConcurrentInsert_OneWinner", insert: insertReadThenWrite, undeclared: true},
		{name: "InsertLoserGetsAnotherError", fails: "ConcurrentInsert_OneWinner", insert: func(s *brokenStore, c webauthn.Credential) error {
			if err := s.add(c, sameID(c)); err != nil {
				return errors.New("constraint violation")
			}
			return nil
		}},
		{name: "InsertRefusalsAllDuplicate", fails: "Insert_OtherRefusal_NotErrDuplicate", insert: func(s *brokenStore, c webauthn.Credential) error {
			if len(c.ID) > 1023 {
				return store.ErrDuplicate
			}
			return s.add(c, sameID(c))
		}},

		// What Insert stores.
		{name: "SignCountSigned", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) {
			c.SignCount = min(c.SignCount, math.MaxInt32)
		})},
		{name: "InstantsDropZone", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) {
			c.CreatedAt, c.LastUsedAt, c.CloneSuspectedAt = wallClock(c.CreatedAt), wallClock(c.LastUsedAt), wallClock(c.CloneSuspectedAt)
		})},
		{name: "CreatedAtDropsZone", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) { c.CreatedAt = wallClock(c.CreatedAt) })},
		{name: "LastUsedAtDropsZone", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) { c.LastUsedAt = wallClock(c.LastUsedAt) })},
		{name: "CloneSuspectedAtDropsZone", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) { c.CloneSuspectedAt = wallClock(c.CloneSuspectedAt) })},
		{name: "AlgorithmUnsigned", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) { c.Algorithm = max(c.Algorithm, 0) })},
		{name: "BackupFlagsSwapped", fails: "CredentialRoundTrips_InvertedFlags", insert: insertAs(func(c *webauthn.Credential) {
			c.BackupEligible, c.BackupState = c.BackupState, c.BackupEligible
		})},
		{name: "BackupStateNeedsEligible", fails: "CredentialRoundTrips_BackedUpNotUVInitialized", insert: insertAs(func(c *webauthn.Credential) {
			c.BackupState = c.BackupState && c.BackupEligible
		})},
		{name: "DiscoverableUnknownIsFalse", fails: "CredentialRoundTrips_DiscoverableUnknown", insert: insertAs(func(c *webauthn.Credential) {
			if c.Discoverable == nil {
				c.Discoverable = new(bool)
			}
		})},
		{name: "InsertRefusesNeverUsed", fails: "CredentialRoundTrips_AsRegistered", insert: func(s *brokenStore, c webauthn.Credential) error {
			if c.LastUsedAt.IsZero() {
				return errors.New("last_used_at is NOT NULL")
			}
			return s.add(c, sameID(c))
		}},
		{name: "CredentialIDTruncated", fails: "CredentialRoundTrips_LargestValues", insert: insertAs(func(c *webauthn.Credential) {
			c.ID = c.ID[:min(len(c.ID), 255)]
		})},

		// RecordAssertion is one update, conditional on the counter.
		{name: "RecordAssertionReadThenWrite", fails: "InterleavedRecordAssertion/OneWinner", record: recordReadThenWrite, seam: "RecordAssertion"},
		{name: "RecordAssertionRacesUndeclared", fails: "ConcurrentRecordAssertion_OneWinner", record: recordReadThenWrite, undeclared: true},
		{name: "RecordAssertionLoserGetsAnError", fails: "ConcurrentRecordAssertion_OneWinner", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			applied, err := recordWhere(current)(s, u)
			if err == nil && !applied {
				return false, errors.New("conflict")
			}
			return applied, err
		}},
		{name: "RecordAssertionLoserStillWrites", fails: "ConcurrentRecordAssertion_OneWinner", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			applied, err := recordWhere(current)(s, u)
			if err == nil && !applied {
				s.change(owned(u.Subject, u.CredentialID), func(c *webauthn.Credential) { c.SignCount = u.SignCount })
			}
			return applied, err
		}},
		{name: "RecordAssertionWritesStaleRecord", fails: "InterleavedRecordAssertion/KeepsCloneMark", seam: "RecordAssertion", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			held, found, err := readFirst(s, u)
			if !found {
				return false, err
			}
			n, _ := s.change(func(c *webauthn.Credential) bool { return current(c, u) }, func(c *webauthn.Credential) { *c = after(held, u) })
			return n > 0, nil
		}},
		{name: "RecordAssertionIgnoresCounter", fails: "RecordAssertion_StaleCounter_NotApplied", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return owned(u.Subject, u.CredentialID)(c)
		})},
		{name: "RecordAssertionIgnoresSubject", fails: "RecordAssertion_WrongSubject_NotApplied", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return bytes.Equal(c.ID, u.CredentialID) && c.SignCount == u.PrevSignCount
		})},
		{name: "RecordAssertionFoldsCaseOfID", fails: "CredentialIDsCompareAsBytes", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return c.Subject == u.Subject && c.SignCount == u.PrevSignCount && bytes.EqualFold(c.ID, u.CredentialID)
		})},
		{name: "RecordAssertionKeepsBackedUp", fails: "RecordAssertion_Applies", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			held := s.where(owned(u.Subject, u.CredentialID))
			u.BackupState = u.BackupState || len(held) > 0 && held[0].BackupState
			return recordWhere(current)(s, u)
		}},
		{name: "RecordAssertionZeroAtIsDuplicate", fails: "ZeroInstantRefused", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			if u.At.IsZero() {
				return false, store.ErrDuplicate
			}
			return recordWhere(current)(s, u)
		}},
		{name: "RecordAssertionIgnoresCredentialID", fails: "RecordAssertion_Applies", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return c.Subject == u.Subject && c.SignCount == u.PrevSignCount
		})},
		{name: "RecordAssertionCountsChangedRows", fails: "RecordAssertion_UnchangedRow_Applies", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			if u.At.IsZero() {
				return false, errZero
			}
			_, changed := s.change(func(c *webauthn.Credential) bool { return current(c, u) }, setTo(u))
			return changed > 0, nil
		}},
		{name: "RecordAssertionClearsMark", fails: "RecordAssertion_KeepsCloneMark", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			applied, err := recordWhere(current)(s, u)
			if applied {
				s.change(owned(u.Subject, u.CredentialID), func(c *webauthn.Credential) { c.CloneSuspectedAt = time.Time{} })
			}
			return applied, err
		}},
		{name: "RecordAssertionAcceptsZeroAt", fails: "ZeroInstantRefused", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			n, _ := s.change(func(c *webauthn.Credential) bool { return current(c, u) }, setTo(u))
			return n > 0, nil
		}},
		{name: "RecordAssertionStoreClock", fails: "InstantsAreThePassedOnes", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			if !u.At.IsZero() {
				u.At = time.Now()
			}
			return recordWhere(current)(s, u)
		}},
		{name: "RecordAssertionDropsZoneBehindUTC", fails: "InstantsAreThePassedOnes", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			if _, offset := u.At.Zone(); offset < 0 {
				u.At = wallClock(u.At)
			}
			return recordWhere(current)(s, u)
		}},

		{name: "RecordAssertionWritesCurrentVersion", fails: "RecordAssertion_WritesTheGivenVersion", record: recordThen(func(c *webauthn.Credential, _ webauthn.Credential, _ webauthn.AssertionUpdate) {
			c.Version = webauthn.CurrentVersion
		})},

		// RecordAssertion raises UVInitialized, and says nothing of Confirmation.
		{name: "RecordAssertionAssignsUVInitialized", fails: "RecordAssertion_RaisesUVInitialized", record: recordThen(func(c *webauthn.Credential, _ webauthn.Credential, u webauthn.AssertionUpdate) {
			c.UVInitialized = u.UVInitialized
		})},
		{name: "RecordAssertionDropsUVInitialized", fails: "RecordAssertion_RaisesUVInitialized", record: recordThen(func(c *webauthn.Credential, held webauthn.Credential, _ webauthn.AssertionUpdate) {
			c.UVInitialized = held.UVInitialized
		})},
		{name: "RecordAssertionUVReadThenWrite", fails: "InterleavedRecordAssertion/KeepsUVInitialized", seam: "RecordAssertion", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			held, found, err := readFirst(s, u)
			if !found {
				return false, err
			}
			return recordStaleUV(s, held, u), nil
		}},
		{name: "RecordAssertionUVRacesUndeclared", fails: "ConcurrentRecordAssertion_KeepsUVInitialized", record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
			held := s.where(func(c *webauthn.Credential) bool { return current(c, u) })
			switch {
			case u.At.IsZero():
				return false, errZero
			case len(held) == 0:
				return false, nil
			case u.PrevSignCount != 0: // one of two assertions is refused anyway
				return recordStaleUV(s, held[0], u), nil
			}
			o := s.inOrder.of(u.CredentialID)
			if u.UVInitialized {
				waitFor(o.read)
				defer o.storedOnce.Do(func() { close(o.stored) })
			} else {
				o.readOnce.Do(func() { close(o.read) })
				waitFor(o.stored)
			}
			return recordStaleUV(s, held[0], u), nil
		}},
		{name: "RecordAssertionWritesConfirmation", fails: "RecordAssertion_KeepsConfirmation", record: recordThen(func(c *webauthn.Credential, _ webauthn.Credential, _ webauthn.AssertionUpdate) {
			c.Confirmation = webauthn.Confirmed
		})},
		{name: "ListAnswersConfirmed", fails: "CredentialRoundTrips_Unconfirmed", list: func(s *brokenStore, subject, rp string) []webauthn.Credential {
			got := s.where(func(c *webauthn.Credential) bool { return c.Subject == subject && c.RPID == rp })
			for i := range got {
				got[i].Confirmation = webauthn.Confirmed
			}
			return got
		}},
		{name: "InsertRefusesUnconfirmed", fails: "CredentialRoundTrips_Unconfirmed", insert: func(s *brokenStore, c webauthn.Credential) error {
			if c.Confirmation == webauthn.Unconfirmed {
				return errors.New("confirmation is a boolean")
			}
			return s.add(c, sameID(c))
		}},
		{name: "InsertDropsConfirmation", fails: "CredentialRoundTripsEveryField", insert: insertAs(func(c *webauthn.Credential) {
			c.Confirmation = webauthn.ConfirmationUnset
		})},

		// MarkCloneSuspected marks one credential, and nothing else of it.
		{name: "MarkWritesStaleRecord", fails: "InterleavedMarkCloneSuspected/KeepsAssertion", seam: "MarkCloneSuspected", mark: markStale(func(s *brokenStore, _ []byte) { s.between() })},
		{
			name: "MarkRacesUndeclared", fails: "ConcurrentMarkCloneSuspected_KeepsAssertion",
			mark: markStale(func(s *brokenStore, id []byte) {
				o := s.inOrder.of(id)
				o.readOnce.Do(func() { close(o.read) })
				waitFor(o.stored)
			}),
			record: func(s *brokenStore, u webauthn.AssertionUpdate) (bool, error) {
				o := s.inOrder.of(u.CredentialID)
				waitFor(o.read)
				defer o.storedOnce.Do(func() { close(o.stored) })
				return recordWhere(current)(s, u)
			},
		},
		{name: "MarkIgnoresCredentialID", fails: "MarkCloneSuspected_Visible", mark: markWhere(func(subject string, _ []byte) match {
			return func(c *webauthn.Credential) bool { return c.Subject == subject }
		})},
		{name: "MarkFoldsCaseOfID", fails: "CredentialIDsCompareAsBytes", mark: markWhere(func(subject string, id []byte) match {
			return func(c *webauthn.Credential) bool { return c.Subject == subject && bytes.EqualFold(c.ID, id) }
		})},
		{name: "MarkMatchesIDPrefix", fails: "CredentialIDsCompareAsBytes", mark: markWhere(func(subject string, id []byte) match {
			return func(c *webauthn.Credential) bool { return c.Subject == subject && bytes.HasPrefix(c.ID, id) }
		})},
		{name: "MarkAgainClears", fails: "MarkCloneSuspectedAgain_StaysMarked", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			held := s.where(owned(subject, id))
			err := markWhere(owned)(s, subject, id, at)
			if err == nil && !held[0].CloneSuspectedAt.IsZero() && !held[0].CloneSuspectedAt.Equal(at) {
				s.change(owned(subject, id), func(c *webauthn.Credential) { c.CloneSuspectedAt = time.Time{} })
			}
			return err
		}},
		{name: "MarkZeroAtIsNotFound", fails: "ZeroInstantRefused", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if at.IsZero() {
				return store.ErrNotFound
			}
			return markWhere(owned)(s, subject, id, at)
		}},
		{name: "MarkIgnoresSubject", fails: "MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", mark: markWhere(func(_ string, id []byte) match {
			return func(c *webauthn.Credential) bool { return bytes.Equal(c.ID, id) }
		})},
		{name: "MarkNilForAnotherSubject", fails: "MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			err := markWhere(owned)(s, subject, id, at)
			if errors.Is(err, store.ErrNotFound) && len(s.where(func(c *webauthn.Credential) bool { return bytes.Equal(c.ID, id) })) > 0 {
				return nil
			}
			return err
		}},
		{name: "MarkNilForNoRow", fails: "MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if err := markWhere(owned)(s, subject, id, at); !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return nil
		}},
		{name: "MarkCountsChangedRows", fails: "MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if at.IsZero() {
				return errZero
			}
			if _, changed := s.change(owned(subject, id), func(c *webauthn.Credential) { c.CloneSuspectedAt = at }); changed == 0 {
				return store.ErrNotFound
			}
			return nil
		}},
		{name: "MarkAcceptsZeroAt", fails: "ZeroInstantRefused", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if n, _ := s.change(owned(subject, id), func(c *webauthn.Credential) { c.CloneSuspectedAt = at }); n == 0 {
				return store.ErrNotFound
			}
			return nil
		}},
		{name: "MarkStoreClock", fails: "InstantsAreThePassedOnes", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if !at.IsZero() {
				at = time.Now()
			}
			return markWhere(owned)(s, subject, id, at)
		}},
		{name: "MarkDropsZoneAheadOfUTC", fails: "InstantsAreThePassedOnes", mark: func(s *brokenStore, subject string, id []byte, at time.Time) error {
			if _, offset := at.Zone(); offset > 0 {
				at = wallClock(at)
			}
			return markWhere(owned)(s, subject, id, at)
		}},

		// One handle for a subject, one subject for a handle.
		{name: "EnsureReplaces", fails: "Ensure_CreatesOnce", ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
			if s.holderOf(h) != "" {
				return nil, store.ErrDuplicate
			}
			return s.hold(subject, h), nil
		}},
		{name: "EnsureReadThenWrite", fails: "InterleavedEnsure/AllAgree", ensure: ensureReadThenWrite, seam: "Ensure"},
		{name: "EnsureRacesUndeclared", fails: "ConcurrentEnsure_AllAgree", ensure: ensureReadThenWrite, undeclared: true},
		{name: "EnsureHandleReadThenWrite", fails: "InterleavedEnsure/OneSubjectPerHandle", seam: "Ensure", ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
			if holder := s.holderOf(h); holder != "" && holder != subject {
				return nil, store.ErrDuplicate
			}
			s.between()
			if have := s.handleOf(subject); have != nil {
				return have, nil
			}
			return s.hold(subject, h), nil
		}},
		{name: "EnsureMovesHandle", fails: "EnsureHandleOfAnotherSubject_Refused", ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
			if have := s.handleOf(subject); have != nil {
				return have, nil
			}
			return s.hold(subject, h), nil
		}},

		{name: "EnsureNilForHeldHandle", fails: "EnsureHandleOfAnotherSubject_Refused", ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if have, ok := s.handles[subject]; ok {
				return bytes.Clone(have), nil
			}
			if s.byHandle[string(h)] != "" {
				return bytes.Clone(h), nil // and stores nothing
			}
			return s.give(subject, h), nil
		}},
		{name: "EnsureHandleRacesUndeclared", fails: "ConcurrentEnsure_OneSubjectPerHandle", undeclared: true, ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
			if have := s.handleOf(subject); have != nil {
				return have, nil
			}
			if s.holderOf(h) != "" {
				return nil, store.ErrDuplicate
			}
			s.between()
			s.mu.Lock()
			defer s.mu.Unlock()
			if have, ok := s.handles[subject]; ok { // the subject alone is unique
				return bytes.Clone(have), nil
			}
			return s.give(subject, h), nil
		}},
		{name: "RecordAssertionIgnoresZeroCounter", fails: "RecordAssertion_StaleCounter_NotApplied", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return owned(u.Subject, u.CredentialID)(c) && (u.PrevSignCount == 0 || c.SignCount == u.PrevSignCount)
		})},
		{name: "RecordAssertionMatchesIDPrefix", fails: "RecordAssertion_StaleCounter_NotApplied", record: recordWhere(func(c *webauthn.Credential, u webauthn.AssertionUpdate) bool {
			return c.Subject == u.Subject && bytes.HasPrefix(c.ID, u.CredentialID) && c.SignCount == u.PrevSignCount
		})},

		// Handles compare as bytes.
		{name: "HandlesMatchByPrefix", fails: "SubjectByHandle", subject: subjectWhere(func(held, asked []byte) bool {
			return bytes.HasPrefix(held, asked) || bytes.HasPrefix(asked, held)
		})},
		{name: "HandlesFoldCase", fails: "SubjectByHandle_CaseVariant_ErrNotFound", subject: subjectWhere(bytes.EqualFold)},
		{name: "HandlesFoldCaseOfBase64", fails: "SubjectByHandle_CaseVariant_ErrNotFound", subject: subjectWhere(sameBase64Folded)},
		{name: "HandleUnknownAnswersEmpty", fails: "UnknownHandle_ErrNotFound", subject: func(s *brokenStore, h []byte) (string, error) {
			return s.holderOf(h), nil
		}},
	}
}

func TestMutants(t *testing.T) {
	t.Parallel()
	stores := brokenStores()
	mutants := make([]mutant.Mutant, 0, len(stores))
	for i := range stores {
		mutants = append(mutants, mutant.Mutant{Name: stores[i].name, Fails: stores[i].fails, Suite: stores[i].suite()})
	}
	mutant.Run(t, mutants...)
}

// The parts of the broken stores are right when put together without a fault,
// so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	for _, b := range []broken{
		{name: "Neither"},
		{
			// The contract leaves both open: a store may refuse a credential the
			// library never writes, and may answer any error for a handle another
			// subject holds.
			name: "Strict",
			insert: func(s *brokenStore, c webauthn.Credential) error {
				if len(c.ID) > 1023 || len(c.PublicKey) == 0 || c.RPID == "" || c.CreatedAt.IsZero() ||
					c.Version > webauthn.CurrentVersion || c.Confirmation == webauthn.ConfirmationUnset {
					return errors.New("a CHECK")
				}
				return s.add(c, sameID(c))
			},
			ensure: func(s *brokenStore, subject string, h []byte) ([]byte, error) {
				s.mu.Lock()
				defer s.mu.Unlock()
				if have, ok := s.handles[subject]; ok {
					return bytes.Clone(have), nil
				}
				if s.byHandle[string(h)] != "" {
					return nil, errors.New("a unique index")
				}
				return s.give(subject, h), nil
			},
		},
		{
			name:    "Parts",
			insert:  insertAs(func(*webauthn.Credential) {}),
			record:  recordWhere(current),
			mark:    markWhere(owned),
			subject: subjectWhere(bytes.Equal),
			list: func(s *brokenStore, subject, rp string) []webauthn.Credential {
				return s.where(func(c *webauthn.Credential) bool { return c.Subject == subject && c.RPID == rp })
			},
		},
	} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			b.suite()(t)
		})
	}
}

// A subtest that no broken store fails is not known to catch anything.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	caught := make(map[string]bool)
	stores := brokenStores()
	for i := range stores {
		caught[stores[i].fails] = true
	}
	for _, m := range misuses() {
		caught[m.Fails] = true
	}
	want := make([]string, 0, 1+len(subtests)+3*len(raced))
	want = append(want, "Harness")
	for _, tc := range subtests {
		want = append(want, tc.name)
	}
	for _, m := range raced {
		want = append(want, "Interleaved"+m.method)
		for _, sc := range m.scenarios {
			want = append(want, "Interleaved"+m.method+"/"+sc.name)
		}
	}
	for _, name := range want {
		if !caught[name] {
			t.Errorf("no broken store fails the subtest %s", name)
		}
	}
}
