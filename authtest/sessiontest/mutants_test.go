package sessiontest

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// broken is one rule taken out of a store: a method that is not nil replaces the
// one of the memory store.
type broken struct {
	name, fails string
	seam        string // the method that is not atomic; "" declares every one atomic
	undeclared  bool   // it claims to be atomic and is not
	quiet       string // the method that answers a zero instant with a plain no

	instant         func(method string, now time.Time) time.Time // edits every instant passed
	create          func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error
	activate        func(s *brokenStore, a session.Activation, now time.Time) (bool, error)
	lookup          func(s *brokenStore, digests []keyring.Digest) (session.Record, session.TokenRow, error)
	rekey           func(s *brokenStore, k session.Rekey, now time.Time) (bool, error)
	revoke          func(s *brokenStore, subject, family string, now time.Time) (bool, error)
	revokeSubject   func(s *brokenStore, subject, except string, now time.Time) (int, error)
	rotate          func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error)
	eraseSuccessors func(s *brokenStore, before time.Time) (int, error)
	touch           func(s *brokenStore, family string, seen time.Time) error
	list            func(s *brokenStore, subject string, now time.Time) ([]session.Record, error)
	purge           func(s *brokenStore, subject string, now time.Time) error
	setAttrs        func(s *brokenStore, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error)
}

// brokenStore is wrong in its logic only: every access takes the lock, or the
// race detector would end the child for another reason than the suite.
type brokenStore struct {
	*MemoryStore
	b       *broken
	between func()
	read    chan struct{} // closed once a method has made its first access
	once    sync.Once
}

func (b *broken) open(between func()) *brokenStore {
	return &brokenStore{MemoryStore: NewMemoryStore(), b: b, between: between, read: make(chan struct{})}
}

func (b *broken) suite() func(*testing.T) {
	h := memoryHarness()
	h.New = func(*testing.T) session.Store {
		if b.undeclared {
			return b.open(untilTwo())
		}
		return b.open(func() {})
	}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) session.Store { return b.open(between) }
		h.Atomic = without(allAtomic, b.seam)
	}
	return Suite(*h)
}

// untilTwo returns a function that holds its first caller until a second one
// has come, at most 100 ms: two callers that read before either writes.
func untilTwo() func() {
	var callers atomic.Int32
	second := make(chan struct{})
	return func() {
		if callers.Add(1) == 2 {
			close(second)
		}
		wait(second)
	}
}

func wait(c <-chan struct{}) {
	select {
	case <-c:
	case <-time.After(100 * time.Millisecond):
	}
}

// hasRead lets the calls through that waitForRead holds, and gives them time.
func (s *brokenStore) hasRead() {
	s.once.Do(func() { close(s.read) })
	time.Sleep(20 * time.Millisecond)
}

func (s *brokenStore) waitForRead() { wait(s.read) }

// saysNo reports whether method answers the instant with a plain no.
func (s *brokenStore) saysNo(method string, now time.Time) bool {
	return s.b.quiet == method && now.IsZero()
}

func (s *brokenStore) at(method string, now time.Time) time.Time {
	if s.b.instant == nil {
		return now
	}
	return s.b.instant(method, now)
}

func (s *brokenStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if s.saysNo("Create", now) {
		return nil
	}
	now = s.at("Create", now)
	if s.b.create != nil && refuse(now) == nil {
		return s.b.create(s, cloneRecord(r), cloneRow(t), now)
	}
	return s.MemoryStore.Create(ctx, r, t, now)
}

func (s *brokenStore) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	if s.saysNo("Activate", now) {
		return false, nil
	}
	now = s.at("Activate", now)
	if s.b.activate != nil && refuse(now) == nil {
		return s.b.activate(s, a, now)
	}
	return s.MemoryStore.Activate(ctx, a, now)
}

func (s *brokenStore) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	if s.b.lookup != nil {
		return s.b.lookup(s, digests)
	}
	return s.MemoryStore.Lookup(ctx, digests)
}

func (s *brokenStore) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if s.saysNo("Rekey", now) {
		return false, nil
	}
	now = s.at("Rekey", now)
	if s.b.rekey != nil && refuse(now) == nil {
		return s.b.rekey(s, k, now)
	}
	return s.MemoryStore.Rekey(ctx, k, now)
}

func (s *brokenStore) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	if s.saysNo("Revoke", now) {
		return false, nil
	}
	now = s.at("Revoke", now)
	if s.b.revoke != nil && refuse(now) == nil {
		return s.b.revoke(s, subject, family, now)
	}
	return s.MemoryStore.Revoke(ctx, subject, family, now)
}

func (s *brokenStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	if s.saysNo("RevokeSubject", now) {
		return 0, nil
	}
	now = s.at("RevokeSubject", now)
	if s.b.revokeSubject != nil && refuse(now) == nil {
		return s.b.revokeSubject(s, subject, except, now)
	}
	return s.MemoryStore.RevokeSubject(ctx, subject, except, now)
}

func (s *brokenStore) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	if s.saysNo("Rotate", now) {
		return session.RotateResult{Outcome: session.RotateRefused}, nil
	}
	now = s.at("Rotate", now)
	if s.b.rotate != nil && refuse(now) == nil {
		return s.b.rotate(s, r, now)
	}
	return s.MemoryStore.Rotate(ctx, r, now)
}

func (s *brokenStore) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	if s.saysNo("EraseSuccessors", before) {
		return 0, nil
	}
	before = s.at("EraseSuccessors", before)
	if s.b.eraseSuccessors != nil && refuse(before) == nil {
		return s.b.eraseSuccessors(s, before)
	}
	return s.MemoryStore.EraseSuccessors(ctx, before)
}

func (s *brokenStore) Touch(ctx context.Context, family string, seen time.Time) error {
	if s.saysNo("Touch", seen) {
		return nil
	}
	seen = s.at("Touch", seen)
	if s.b.touch != nil && refuse(seen) == nil {
		return s.b.touch(s, family, seen)
	}
	return s.MemoryStore.Touch(ctx, family, seen)
}

func (s *brokenStore) List(ctx context.Context, subject string, now time.Time) ([]session.Record, error) {
	if s.saysNo("List", now) {
		return nil, nil
	}
	now = s.at("List", now)
	if s.b.list != nil && refuse(now) == nil {
		return s.b.list(s, subject, now)
	}
	return s.MemoryStore.List(ctx, subject, now)
}

func (s *brokenStore) Purge(ctx context.Context, subject string, now time.Time) error {
	if s.saysNo("Purge", now) {
		return nil
	}
	now = s.at("Purge", now)
	if s.b.purge != nil && refuse(now) == nil {
		return s.b.purge(s, subject, now)
	}
	return s.MemoryStore.Purge(ctx, subject, now)
}

func (s *brokenStore) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	if s.saysNo("SetAttrs", now) {
		return false, nil
	}
	now = s.at("SetAttrs", now)
	if s.b.setAttrs != nil && refuse(now) == nil {
		return s.b.setAttrs(s, family, rev, sealed, version, now)
	}
	return s.MemoryStore.SetAttrs(ctx, family, rev, sealed, version, now)
}

// held returns the family.
func (m *MemoryStore) held(family string) session.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneRecord(m.families[family])
}

// rowOf returns the token row, and rowsOf the ones of the families.
func (m *MemoryStore) rowOf(d keyring.Digest) session.TokenRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneRow(m.tokens[string(d)])
}

func (m *MemoryStore) rowsOf(families ...string) (rows []session.TokenRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range families {
		m.each(id, func(t *session.TokenRow) { rows = append(rows, cloneRow(*t)) })
	}
	return rows
}

// write puts rows into the store whatever is there.
func (m *MemoryStore) write(rows ...session.TokenRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range rows {
		row := rows[i]
		m.tokens[string(row.Digest)] = row
	}
}

// change edits the family whatever its state.
func (m *MemoryStore) change(family string, edit func(*session.Record)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, ok := m.families[family]; ok {
		edit(&f)
		m.families[family] = f
	}
}

// changeRows edits the token rows of the family.
func (m *MemoryStore) changeRows(family string, edit func(*session.TokenRow)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.each(family, edit)
}

func (m *MemoryStore) endNow(family string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoke(family, now)
}

// The right calls, without a context.

func (s *brokenStore) rightCreate(r session.Record, t session.TokenRow, now time.Time) error {
	return s.MemoryStore.Create(context.Background(), r, t, now)
}

func (s *brokenStore) rightActivate(a session.Activation, now time.Time) (bool, error) {
	return s.MemoryStore.Activate(context.Background(), a, now)
}

func (s *brokenStore) rightLookup(digests ...keyring.Digest) (session.Record, session.TokenRow, error) {
	return s.MemoryStore.Lookup(context.Background(), digests)
}

func (s *brokenStore) rightRekey(k session.Rekey, now time.Time) (bool, error) {
	return s.MemoryStore.Rekey(context.Background(), k, now)
}

func (s *brokenStore) rightRevoke(subject, family string, now time.Time) (bool, error) {
	return s.MemoryStore.Revoke(context.Background(), subject, family, now)
}

func (s *brokenStore) rightRotate(r session.Rotation, now time.Time) (session.RotateResult, error) {
	return s.MemoryStore.Rotate(context.Background(), r, now)
}

func (s *brokenStore) rightSetAttrs(family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	return s.MemoryStore.SetAttrs(context.Background(), family, rev, sealed, version, now)
}

// foldsCase and padsSpaces compare as a collation does: the first as a
// case-insensitive column, the second as a CHAR(n) one.
func foldsCase(a, b string) bool { return strings.EqualFold(a, b) }

func padsSpaces(a, b string) bool { return strings.TrimRight(a, " ") == strings.TrimRight(b, " ") }

// oneSpelling returns the id of ids that same takes for id.
func oneSpelling(same func(a, b string) bool, ids []string, id string) (string, bool) {
	for _, other := range ids {
		if same(other, id) {
			return other, true
		}
	}
	return id, false
}

// heldAs returns the subject of a stored family that same takes for subject, or
// subject when there is none.
func (s *brokenStore) heldAs(same func(a, b string) bool, subject string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	held := make([]string, 0, len(s.families))
	for id := range s.families {
		held = append(held, s.families[id].Subject)
	}
	found, _ := oneSpelling(same, held, subject)
	return found
}

func revokeAs(same func(a, b string) bool) func(*brokenStore, string, string, time.Time) (bool, error) {
	return func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
		if of := s.held(family).Subject; same(of, subject) {
			subject = of
		}
		return s.rightRevoke(subject, family, now)
	}
}

func purgeAs(same func(a, b string) bool) func(*brokenStore, string, time.Time) error {
	return func(s *brokenStore, subject string, now time.Time) error {
		return s.MemoryStore.Purge(context.Background(), s.heldAs(same, subject), now)
	}
}

// lookupInTwoReads returns a Lookup that reads the token row and then, after gap,
// the family it names.
func lookupInTwoReads(gap func(*brokenStore)) func(*brokenStore, []keyring.Digest) (session.Record, session.TokenRow, error) {
	return func(s *brokenStore, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
		_, row, err := s.rightLookup(digests...)
		if err != nil {
			return session.Record{}, session.TokenRow{}, err
		}
		gap(s)
		return s.held(row.Family), row, nil
	}
}

func outcomeOf(o session.RotateOutcome) (session.RotateResult, error) {
	return session.RotateResult{Outcome: o}, nil
}

// stored returns a Create that stores what edit makes of the record.
func stored(edit func(*session.Record)) func(*brokenStore, session.Record, session.TokenRow, time.Time) error {
	return func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
		edit(&r)
		return s.rightCreate(r, t, now)
	}
}

// staleActivate, and the functions like it, read the family, run between and
// write as if it were still what they read.
func staleActivate(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
	restore := s.snapshot(a.Family)
	s.between()
	var ok bool
	s.since(restore, func() { ok = s.activate(a, now) })
	return ok, nil
}

func staleRekey(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
	restore := s.snapshot(k.Family)
	s.between()
	var ok bool
	s.since(restore, func() { ok = s.rekey(k, now) })
	return ok, nil
}

func staleRotate(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
	restore := s.snapshot(r.Family)
	s.between()
	var got session.RotateResult
	s.since(restore, func() { got = s.rotate(r, now) })
	return got, nil
}

func staleSetAttrs(s *brokenStore, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	restore := s.snapshot(family)
	s.between()
	var ok bool
	s.since(restore, func() { ok = s.setAttrs(family, rev, sealed, version, now) })
	return ok, nil
}

func staleRevoke(s *brokenStore, subject, family string, now time.Time) (bool, error) {
	restore := s.snapshot(family)
	s.between()
	var ok bool
	s.since(restore, func() { ok = s.families[family].Subject == subject && s.revoke(family, now) })
	return ok, nil
}

func createReadThenWrite(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
	if s.held(r.Family).Family != "" || s.rowOf(t.Digest).Family != "" {
		return store.ErrDuplicate
	}
	s.between()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.purged[r.Subject] {
		return session.ErrPurged
	}
	if s.families == nil {
		s.families, s.tokens = make(map[string]session.Record), make(map[string]session.TokenRow)
	}
	s.families[r.Family], s.tokens[string(t.Digest)] = r, t
	return nil
}

// revokeSubjectAsRead ends the families it read whose state is what it read.
func revokeSubjectAsRead(s *brokenStore, subject, except string, now time.Time, between func()) (int, error) {
	states := make(map[string]session.State)
	for _, id := range s.familiesOf(subject) {
		if id != except {
			states[id] = s.held(id).State
		}
	}
	between()
	ended := 0
	for id, state := range states {
		if s.held(id).State == state && s.endNow(id, now) {
			ended++
		}
	}
	return ended, nil
}

// eraseAsRead clears the successor of every rotated token of the families that
// had one to erase when it read.
func eraseAsRead(s *brokenStore, before time.Time, between func()) (int, error) {
	s.mu.Lock()
	var families []string
	for key := range s.tokens {
		t := s.tokens[key]
		if t.State == session.TokenRotated && t.RotatedAt.Before(before) && len(t.Successor) > 0 {
			families = append(families, t.Family)
		}
	}
	s.mu.Unlock()
	between()
	erased := 0
	for _, id := range families {
		s.changeRows(id, func(t *session.TokenRow) {
			if t.State == session.TokenRotated && len(t.Successor) > 0 {
				t.Successor = nil
				erased++
			}
		})
	}
	return erased, nil
}

// purgeAsRead deletes the tokens and families it read, before it takes a lock.
func purgeAsRead(s *brokenStore, subject string, between func()) error {
	families := s.familiesOf(subject)
	rows := s.rowsOf(families...)
	between()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range rows {
		row := rows[i]
		delete(s.tokens, string(row.Digest))
	}
	for _, id := range families {
		delete(s.families, id)
	}
	if s.purged == nil {
		s.purged = make(map[string]bool)
	}
	s.purged[subject] = true
	return nil
}

// wallClock returns the clock reading of at as if it were in UTC.
func wallClock(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

func eachInstant(r *session.Record, edit func(time.Time) time.Time) {
	for _, at := range []*time.Time{&r.AuthTime, &r.CreatedAt, &r.ActivateBy, &r.LastSeenAt, &r.ExpiresAt, &r.RevokedAt} {
		if !at.IsZero() {
			*at = edit(*at)
		}
	}
}

// acceptsZero returns a store whose method takes a zero instant for a real one.
func acceptsZero(method string) broken {
	return broken{name: method + "AcceptsZeroInstant", fails: "ZeroInstantRefused/" + method, instant: func(m string, now time.Time) time.Time {
		if m == method && now.IsZero() {
			return now.Add(1)
		}
		return now
	}}
}

// answersNoAtZero returns a store whose method refuses a zero instant as it would
// refuse a request, with no error: a caller takes it for an answer about the data.
func answersNoAtZero(method string) broken {
	return broken{name: method + "AnswersNoAtZeroInstant", fails: "ZeroInstantRefused/" + method, quiet: method}
}

// rotateWith returns a Rotate whose request edit changes, given the family and
// the row presented.
func rotateWith(edit func(r *session.Rotation, now *time.Time, f *session.Record, presented *session.TokenRow)) func(*brokenStore, session.Rotation, time.Time) (session.RotateResult, error) {
	return func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
		f, presented := s.held(r.Family), s.rowOf(r.Presented)
		edit(&r, &now, &f, &presented)
		return s.rightRotate(r, now)
	}
}

// rotateInstead returns a Rotate that answers outcome instead of right, and
// ends the family when it answers a reuse.
func rotateInstead(right, wrong session.RotateOutcome, when func(f *session.Record, presented *session.TokenRow) bool) func(*brokenStore, session.Rotation, time.Time) (session.RotateResult, error) {
	return func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
		f, presented := s.held(r.Family), s.rowOf(r.Presented)
		got, err := s.rightRotate(r, now)
		if got.Outcome != right || !when(&f, &presented) {
			return got, err
		}
		if wrong == session.RotateReuseDetected {
			s.endNow(r.Family, now)
		}
		return outcomeOf(wrong)
	}
}

func rotated(row *session.TokenRow) bool { return row.State == session.TokenRotated }

// brokenStores holds one store for each rule the suite guards.
func brokenStores() []broken {
	stores := make([]broken, 0, 128)
	for _, tc := range zeroInstantCalls {
		stores = append(stores, acceptsZero(tc.method), answersNoAtZero(tc.method))
	}
	stores = append(stores, brokenCreates()...)
	stores = append(stores, brokenActivates()...)
	stores = append(stores, brokenRekeys()...)
	stores = append(stores, brokenRevokes()...)
	stores = append(stores, brokenRotates()...)
	return append(stores, brokenCapabilities()...)
}

func brokenCreates() []broken {
	return []broken{
		{name: "CreateLosesToken", fails: "CreateThenGetAndLookup", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			err := s.rightCreate(r, t, now)
			if err == nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				delete(s.tokens, string(t.Digest))
			}
			return err
		}},
		{name: "CreateDropsStandIn", fails: "RoundTripsEveryField", create: stored(func(r *session.Record) { r.FederatedStandIn = false })},
		{name: "CreateForcesCounters", fails: "RoundTripsEveryField", create: stored(func(r *session.Record) { r.AttrsRev = 1 })},
		{name: "InstantsDropZone", fails: "RoundTripsEveryField", create: stored(func(r *session.Record) { eachInstant(r, wallClock) })},
		{name: "InstantsCutToMillisecond", fails: "RoundTripsEveryField", create: stored(func(r *session.Record) {
			eachInstant(r, func(at time.Time) time.Time { return at.Truncate(time.Millisecond) })
		})},
		{name: "ProofKindDropped", fails: "RoundTripsEveryField", create: stored(func(r *session.Record) {
			for i := range r.Proofs {
				r.Proofs[i].Kind = amr.PasswordInput
			}
		})},
		{name: "CreateKeepsFamilyOnDuplicateDigest", fails: "CreateDuplicateLeavesNothing", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			err := s.rightCreate(r, t, now)
			if errors.Is(err, store.ErrDuplicate) && s.held(r.Family).Family == "" {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.families[r.Family] = r
			}
			return err
		}},
		{name: "LookupUnknownAnswersZero", fails: "UnknownIsNotFound", lookup: func(s *brokenStore, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
			r, t, err := s.rightLookup(digests...)
			if errors.Is(err, store.ErrNotFound) {
				err = nil
			}
			return r, t, err
		}},
		{name: "LookupFoldsCase", fails: "LookupComparesBytes", lookup: func(s *brokenStore, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
			s.mu.Lock()
			var found keyring.Digest
			for key := range s.tokens {
				if slices.ContainsFunc(digests, func(d keyring.Digest) bool { return strings.EqualFold(key, string(d)) }) {
					found = keyring.Digest(key)
				}
			}
			s.mu.Unlock()
			return s.rightLookup(found)
		}},
		{name: "TombstoneFoldsSubject", fails: "SubjectsCompareAsBytes", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			s.mu.Lock()
			_, purged := oneSpelling(foldsCase, slices.Collect(maps.Keys(s.purged)), r.Subject)
			s.mu.Unlock()
			if purged {
				return session.ErrPurged
			}
			return s.rightCreate(r, t, now)
		}},
		{name: "LookupReadsFirstDigestOnly", fails: "LookupMatchesAnyDigest", lookup: func(s *brokenStore, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
			return s.rightLookup(digests[:min(1, len(digests))]...)
		}},
		{name: "LookupInTwoReads", fails: "InterleavedLookup/Rekey", seam: "Lookup", lookup: lookupInTwoReads(func(s *brokenStore) { s.between() })},
		{name: "LookupRacesUndeclared", fails: "ConcurrentLookup_OneSnapshot", undeclared: true, lookup: lookupInTwoReads(func(*brokenStore) {
			time.Sleep(time.Millisecond)
		})},
		{name: "CreateIgnoresTombstone", fails: "PurgeLeavesTombstone", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			s.mu.Lock()
			delete(s.purged, r.Subject)
			s.mu.Unlock()
			return s.rightCreate(r, t, now)
		}},
		{name: "ProofIDTruncated", fails: "SizeFloors", create: stored(func(r *session.Record) {
			for i := range r.Proofs {
				r.Proofs[i].ID = r.Proofs[i].ID[:min(len(r.Proofs[i].ID), 1022)]
			}
		})},
		{name: "RevisionCutTo32Bits", fails: "SizeFloors", create: stored(func(r *session.Record) { r.AttrsRev &= 1<<32 - 1 })},
		{name: "FamilyIDTruncated", fails: "SizeFloors", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			r.Family, t.Family = r.Family[:min(len(r.Family), 254)], t.Family[:min(len(t.Family), 254)]
			return s.rightCreate(r, t, now)
		}},
		{name: "CreateReadThenWrite", fails: "InterleavedCreate/SameFamily", seam: "Create", create: createReadThenWrite},
		{name: "CreateRacesUndeclared", fails: "ConcurrentCreate_OneWinner", undeclared: true, create: createReadThenWrite},
		{name: "CreateChecksTombstoneFirst", fails: "InterleavedCreate/Purge", seam: "Create", create: func(s *brokenStore, r session.Record, t session.TokenRow, now time.Time) error {
			s.mu.Lock()
			purged := s.purged[r.Subject]
			s.mu.Unlock()
			if purged {
				return session.ErrPurged
			}
			s.between()
			s.mu.Lock()
			delete(s.purged, r.Subject)
			s.mu.Unlock()
			return s.rightCreate(r, t, now)
		}},
	}
}

func brokenActivates() []broken {
	return []broken{
		{name: "ActivateTwice", fails: "ActivateMint", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			if row := s.rowOf(a.Digest); row.State == session.TokenCurrent && row.Family == a.Family {
				return true, nil
			}
			return s.rightActivate(a, now)
		}},
		{name: "ActivateLate", fails: "ActivateMintDeadline", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			if now.Equal(s.held(a.Family).ActivateBy) {
				now = now.Add(-tick)
			}
			return s.rightActivate(a, now)
		}},
		{name: "ActivateIgnoresRevoke", fails: "ActivateAfterRevoke", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			s.change(a.Family, func(f *session.Record) {
				if f.State == session.StateRevoked {
					f.State = session.StatePending
				}
			})
			return s.rightActivate(a, now)
		}},
		{name: "ActivateMatchesGeneration", fails: "ActivateMatchesDigest", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			if s.held(a.Family).State == session.StateActive {
				rows := s.rowsOf(a.Family)
				for i := range rows {
					row := rows[i]
					if row.State == session.TokenPending {
						a.Digest = row.Digest
					}
				}
			}
			return s.rightActivate(a, now)
		}},
		{name: "ActivateKeepsOldSuccessors", fails: "ActivateRotation", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			before := s.rowsOf(a.Family)
			ok, err := s.rightActivate(a, now)
			for i := range before {
				row := before[i]
				if rotated(&row) {
					s.write(row)
				}
			}
			return ok, err
		}},
		{name: "ActivateClearsNewestSuccessor", fails: "ActivateRotation", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			ok, err := s.rightActivate(a, now)
			if ok {
				s.changeRows(a.Family, func(t *session.TokenRow) { t.Successor = nil })
			}
			return ok, err
		}},
		{name: "ActivateKeepsOldStamp", fails: "ActivateRotation", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			if f := s.held(a.Family); f.State == session.StateActive {
				a.Fingerprint = f.Fingerprint
			}
			return s.rightActivate(a, now)
		}},
		{name: "ActivateExpiredFamily", fails: "ActivateRotation", activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
			if f := s.held(a.Family); f.State == session.StateActive && !now.Before(f.ExpiresAt) {
				now = f.ExpiresAt.Add(-tick)
			}
			return s.rightActivate(a, now)
		}},
		{name: "ActivateReadThenWrite", fails: "InterleavedActivate/RevokeSubject", seam: "Activate", activate: staleActivate},
		{name: "ActivateRacesUndeclared", fails: "ConcurrentActivate_OneWinner", undeclared: true, activate: staleActivate},
	}
}

func brokenRekeys() []broken {
	return []broken{
		{name: "RekeyKeepsRowsInsideWindow", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.DropRotatedSince = now.Add(time.Hour)
			return s.rightRekey(k, now)
		}},
		{name: "RekeyWindowExclusive", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.DropRotatedSince = k.DropRotatedSince.Add(tick)
			return s.rightRekey(k, now)
		}},
		{name: "RekeyKeepsPendingRow", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			before := s.rowsOf(k.Family)
			ok, err := s.rightRekey(k, now)
			for i := range before {
				row := before[i]
				if row.State == session.TokenPending {
					s.write(row)
				}
			}
			return ok, err
		}},
		{name: "RekeyMovesExpiry", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			ok, err := s.rightRekey(k, now)
			if ok {
				s.change(k.Family, func(f *session.Record) { f.ExpiresAt = f.ExpiresAt.Add(now.Sub(f.CreatedAt)) })
			}
			return ok, err
		}},
		// A session that keeps what it proved before the re-key says more than its proofs.
		{name: "RekeyKeepsTheMethods", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.Methods = s.held(k.Family).Methods
			return s.rightRekey(k, now)
		}},
		{name: "RekeyAddsToTheMethods", fails: "Rekey", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.Methods = slices.Concat(k.Methods, s.held(k.Family).Methods)
			return s.rightRekey(k, now)
		}},
		{name: "RekeyIgnoresGeneration", fails: "RekeyRefused", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.Generation = s.held(k.Family).Generation
			return s.rightRekey(k, now)
		}},
		{name: "RekeyIgnoresSubject", fails: "RekeyRefused", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			if f := s.held(k.Family); f.Family != "" {
				k.Subject = f.Subject
			}
			return s.rightRekey(k, now)
		}},
		{name: "RekeyFoldsSubject", fails: "SubjectsCompareAsBytes", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			k.Subject = s.heldAs(foldsCase, k.Subject)
			return s.rightRekey(k, now)
		}},
		{name: "RekeyExpiredFamily", fails: "RekeyRefused", rekey: func(s *brokenStore, k session.Rekey, now time.Time) (bool, error) {
			if f := s.held(k.Family); f.Family != "" && !now.Before(f.ExpiresAt) {
				now = f.ExpiresAt.Add(-tick)
			}
			return s.rightRekey(k, now)
		}},
		{name: "RekeyReadThenWrite", fails: "InterleavedRekey/Rekey", seam: "Rekey", rekey: staleRekey},
		{name: "RekeyRacesUndeclared", fails: "ConcurrentRekey_OneWinner", undeclared: true, rekey: staleRekey},
	}
}

func brokenRevokes() []broken {
	return []broken{
		{name: "RevokeIgnoresSubject", fails: "Revoke", revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			if f := s.held(family); f.Family != "" {
				subject = f.Subject
			}
			return s.rightRevoke(subject, family, now)
		}},
		{name: "RevokeFoldsSubject", fails: "SubjectsCompareAsBytes", revoke: revokeAs(foldsCase)},
		{name: "RevokePadsSubject", fails: "SubjectsCompareAsBytes", revoke: revokeAs(padsSpaces)},
		{name: "RevokeSubjectFoldsSubject", fails: "SubjectsCompareAsBytes", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			return s.endWhere(s.heldAs(foldsCase, subject), except, now, func(session.Record) bool { return true })
		}},
		{name: "RevokeSubjectFoldsExcept", fails: "SubjectsCompareAsBytes", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			return s.endWhere(subject, except, now, func(f session.Record) bool { return !foldsCase(f.Family, except) })
		}},
		{name: "RevokeKeepsAttrs", fails: "Revoke", revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			before := s.held(family)
			ok, err := s.rightRevoke(subject, family, now)
			s.change(family, func(f *session.Record) { f.Attrs = before.Attrs })
			return ok, err
		}},
		{name: "RevokeKeepsSuccessors", fails: "Revoke", revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			before := s.rowsOf(family)
			ok, err := s.rightRevoke(subject, family, now)
			s.write(before...)
			return ok, err
		}},
		{name: "RevokePerTokenRow", fails: "Revoke", revoke: func(s *brokenStore, subject, family string, _ time.Time) (bool, error) {
			if s.held(family).Subject != subject {
				return false, nil
			}
			ended := false
			s.changeRows(family, func(t *session.TokenRow) {
				ended = ended || t.State == session.TokenCurrent
				if t.State == session.TokenCurrent {
					t.State = session.TokenRotated
				}
			})
			return ended, nil
		}},
		{name: "RevokeSkipsPending", fails: "Revoke", revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			if s.held(family).State == session.StatePending {
				return false, nil
			}
			return s.rightRevoke(subject, family, now)
		}},
		{name: "RevokeSubjectSkipsPending", fails: "RevokeSubject", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			return s.endWhere(subject, except, now, func(f session.Record) bool { return f.State == session.StateActive })
		}},
		{name: "RevokeSubjectSkipsRotationInFlight", fails: "RevokeSubject", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			return s.endWhere(subject, except, now, func(f session.Record) bool {
				return f.State == session.StatePending || !slices.ContainsFunc(s.rowsOf(f.Family), func(t session.TokenRow) bool { return t.State == session.TokenPending })
			})
		}},
		{name: "RevokeSubjectIgnoresExcept", fails: "RevokeSubject", revokeSubject: func(s *brokenStore, subject, _ string, now time.Time) (int, error) {
			return s.endWhere(subject, "", now, func(session.Record) bool { return true })
		}},
		{name: "RevokeSubjectClearsTombstone", fails: "PurgeLeavesTombstone", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			s.mu.Lock()
			delete(s.purged, subject)
			s.mu.Unlock()
			return s.endWhere(subject, except, now, func(session.Record) bool { return true })
		}},
		{name: "RevokeWritesStaleRecord", fails: "InterleavedRevoke/Activate", seam: "Revoke", revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			read := s.held(family).State
			s.between()
			if s.held(family).State != read {
				return false, nil
			}
			return s.rightRevoke(subject, family, now)
		}},
		{name: "RevokeRacesUndeclared", fails: "ConcurrentRevoke_OneWinner", undeclared: true, revoke: staleRevoke},
		{name: "RevokeSubjectWritesStaleRecords", fails: "InterleavedRevokeSubject/Activate", seam: "RevokeSubject", revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
			return revokeSubjectAsRead(s, subject, except, now, s.between)
		}},
		{
			name: "RevokeSubjectRacesUndeclared", fails: "ConcurrentRevokeSubject_LeavesNothingLive", undeclared: true,
			activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
				s.waitForRead()
				return s.rightActivate(a, now)
			},
			revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
				return revokeSubjectAsRead(s, subject, except, now, s.hasRead)
			},
		},
		{name: "RevokeLosesToRotation", fails: "RevokeWinsAgainstARotationLoop", undeclared: true, revoke: func(s *brokenStore, subject, family string, now time.Time) (bool, error) {
			read := s.held(family).Generation
			for range 100 {
				if s.held(family).Generation != read {
					return false, nil
				}
				if read < 2 {
					break // at rest: no holder rotates it
				}
				time.Sleep(time.Millisecond)
			}
			return s.rightRevoke(subject, family, now)
		}},
	}
}

func (s *brokenStore) endWhere(subject, except string, now time.Time, match func(session.Record) bool) (int, error) {
	ended := 0
	for _, id := range s.familiesOf(subject) {
		if id != except && match(s.held(id)) && s.endNow(id, now) {
			ended++
		}
	}
	return ended, nil
}

func brokenRotates() []broken {
	const (
		refused  = session.RotateRefused
		reuse    = session.RotateReuseDetected
		replayed = session.RotateReplayed
	)
	always := func(*session.Record, *session.TokenRow) bool { return true }
	return []broken{
		{name: "RotateExpiredFamily", fails: "RotateTable/EndedFamilyIsRefused", rotate: rotateWith(func(_ *session.Rotation, now *time.Time, f *session.Record, _ *session.TokenRow) {
			if f.Family != "" && !now.Before(f.ExpiresAt) {
				*now = f.ExpiresAt.Add(-tick)
			}
		})},
		{name: "RotateUnknownIsReuse", fails: "RotateTable/UnknownToken", rotate: rotateInstead(session.RotateUnknown, reuse, always)},
		{name: "RotatePendingToken", fails: "RotateTable/PendingTokenIsRefused", rotate: rotateInstead(refused, session.RotateRotated, func(f *session.Record, presented *session.TokenRow) bool {
			return f.State == session.StateActive && presented.State == session.TokenPending
		})},
		{name: "RotateSupersedesYoungPending", fails: "RotateTable/YoungPendingIsRetry", rotate: rotateWith(func(r *session.Rotation, _ *time.Time, _ *session.Record, presented *session.TokenRow) {
			if presented.State == session.TokenCurrent {
				r.PendingFor = -time.Hour
			}
		})},
		{name: "RotateYoungPendingIsReuse", fails: "RotateTable/YoungPendingIsRetry", rotate: rotateInstead(session.RotateRetry, reuse, always)},
		{name: "RotatePendingWindowInclusive", fails: "RotateTable/YoungPendingIsRetry", rotate: rotateWith(func(r *session.Rotation, _ *time.Time, _ *session.Record, presented *session.TokenRow) {
			if presented.State == session.TokenCurrent {
				r.PendingFor += tick
			}
		})},
		{name: "RotateMarksOldRotated", fails: "RotateTable/CurrentIsRotated", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			got, err := s.rightRotate(r, now)
			if got.Outcome == session.RotateRotated {
				row := s.rowOf(r.Presented)
				row.State, row.RotatedAt = session.TokenRotated, now
				s.write(row)
			}
			return got, err
		}},
		{name: "RotateKeepsStalePending", fails: "RotateTable/CurrentIsRotated", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			before := s.rowsOf(r.Family)
			got, err := s.rightRotate(r, now)
			for i := range before {
				row := before[i]
				if row.State == session.TokenPending && got.Outcome == session.RotateRotated {
					s.write(row)
				}
			}
			return got, err
		}},
		{name: "RotateGraceZeroReplays", fails: "RotateTable/NoGraceIsReuse", rotate: rotateWith(func(r *session.Rotation, _ *time.Time, _ *session.Record, _ *session.TokenRow) {
			r.Grace = max(r.Grace, time.Second)
		})},
		{name: "RotateReplaysEarlyClock", fails: "RotateTable/EarlyClockIsRefused", rotate: rotateWith(func(_ *session.Rotation, now *time.Time, _ *session.Record, presented *session.TokenRow) {
			if rotated(presented) && now.Before(presented.RotatedAt) {
				*now = presented.RotatedAt
			}
		})},
		{name: "RotateEarlyClockIsReuse", fails: "RotateTable/EarlyClockIsRefused", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			if row := s.rowOf(r.Presented); rotated(&row) && now.Before(row.RotatedAt.Add(-r.PendingFor-r.Skew)) {
				s.endNow(r.Family, now)
				return outcomeOf(reuse)
			}
			return s.rightRotate(r, now)
		}},
		{name: "RotateIgnoresSkew", fails: "RotateTable/InsideWindowIsReplayed", rotate: rotateWith(func(r *session.Rotation, now *time.Time, _ *session.Record, presented *session.TokenRow) {
			if rotated(presented) && now.After(presented.RotatedAt) {
				r.Skew = 0
			}
		})},
		{name: "RotateErasedSuccessorIsReuse", fails: "RotateTable/ErasedSuccessorIsRefused", rotate: rotateInstead(refused, reuse, func(f *session.Record, presented *session.TokenRow) bool {
			return f.State == session.StateActive && rotated(presented) && len(presented.Successor) == 0
		})},
		{name: "RotateReplaysOldSuccessor", fails: "RotateTable/NotHeadMinusOneIsReuse", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			row := s.rowOf(r.Presented)
			if f := s.held(r.Family); f.State == session.StateActive && rotated(&row) && row.Generation+1 < f.Generation && now.Before(row.RotatedAt.Add(r.Grace)) {
				return session.RotateResult{Outcome: replayed, Generation: f.Generation}, nil
			}
			return s.rightRotate(r, now)
		}},
		{name: "RotateWindowInclusive", fails: "RotateTable/PastWindowIsReuse", rotate: rotateWith(func(r *session.Rotation, now *time.Time, _ *session.Record, presented *session.TokenRow) {
			if now.Equal(presented.RotatedAt.Add(r.Grace + r.Skew)) {
				*now = now.Add(-tick)
			}
		})},
		{name: "RotateReplayAnswersPresentedDigest", fails: "ReplayAnswersTheHead", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			got, err := s.rightRotate(r, now)
			if got.Outcome == replayed {
				got.SuccessorDigest = bytes.Clone(r.Presented)
			}
			return got, err
		}},
		{name: "RotateReuseOnlyReported", fails: "ReuseEndsTheFamily", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			restore := s.snapshot(r.Family)
			got, err := s.rightRotate(r, now)
			if got.Outcome == reuse {
				s.since(restore, func() {})
			}
			return got, err
		}},
		{name: "RotateReadModifyWrite", fails: "InterleavedRotate/TwoFirstRotations", seam: "Rotate", rotate: staleRotate},
		{name: "RotateRacesUndeclared", fails: "ConcurrentRotate_OneSuccessor", undeclared: true, rotate: staleRotate},
		{name: "ReplayMakesNewSuccessor", fails: "ConcurrentReplays_SameSuccessor", rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
			got, err := s.rightRotate(r, now)
			if got.Outcome == replayed {
				got.Successor, got.SuccessorDigest = r.Successor, r.Next.Digest
			}
			return got, err
		}},
		{name: "EraseCountsEveryRow", fails: "EraseSuccessorsCountsWhatItDropped", eraseSuccessors: func(s *brokenStore, before time.Time) (int, error) {
			s.mu.Lock()
			held := make(map[string]bool)
			due := func(t session.TokenRow) bool { return rotated(&t) && t.RotatedAt.Before(before) }
			for key := range s.tokens {
				if t := s.tokens[key]; due(t) && len(t.Successor) > 0 {
					held[t.Family] = true
				}
			}
			written := 0
			for key := range s.tokens {
				if t := s.tokens[key]; due(t) && held[t.Family] {
					written++
				}
			}
			s.mu.Unlock()
			_, err := s.MemoryStore.EraseSuccessors(context.Background(), before)
			return written, err
		}},
		{name: "EraseIgnoresInstant", fails: "EraseSuccessors", eraseSuccessors: func(s *brokenStore, before time.Time) (int, error) {
			return s.MemoryStore.EraseSuccessors(context.Background(), before.Add(time.Hour))
		}},
		{name: "EraseTouchesCurrentRow", fails: "EraseSuccessors", eraseSuccessors: func(s *brokenStore, before time.Time) (int, error) {
			n, err := s.MemoryStore.EraseSuccessors(context.Background(), before)
			s.mu.Lock()
			defer s.mu.Unlock()
			for key := range s.tokens {
				row := s.tokens[key]
				if row.State == session.TokenCurrent {
					row.Successor = nil
					s.tokens[key] = row
				}
			}
			return n, err
		}},
		{name: "EraseWithoutRecheck", fails: "InterleavedEraseSuccessors/Activate", seam: "EraseSuccessors", eraseSuccessors: func(s *brokenStore, before time.Time) (int, error) {
			return eraseAsRead(s, before, s.between)
		}},
		{
			name: "EraseRacesUndeclared", fails: "ConcurrentEraseSuccessors_KeepsLaterOnes", undeclared: true,
			activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
				if now.After(exact.Add(tick)) {
					s.waitForRead()
				}
				return s.rightActivate(a, now)
			},
			eraseSuccessors: func(s *brokenStore, before time.Time) (int, error) { return eraseAsRead(s, before, s.hasRead) },
		},
	}
}

func brokenCapabilities() []broken {
	touchReadThenWrite := func(between func(s *brokenStore, seen time.Time)) func(*brokenStore, string, time.Time) error {
		return func(s *brokenStore, family string, seen time.Time) error {
			f := s.held(family)
			between(s, seen)
			if f.State == session.StateActive && f.LastSeenAt.Before(seen) {
				s.change(family, func(f *session.Record) { f.LastSeenAt = seen })
			}
			return nil
		}
	}
	return []broken{
		{name: "TouchMovesBack", fails: "Touch", touch: func(s *brokenStore, family string, seen time.Time) error {
			s.change(family, func(f *session.Record) {
				if f.State == session.StateActive {
					f.LastSeenAt = seen
				}
			})
			return nil
		}},
		{name: "TouchMovesEndedFamily", fails: "Touch", touch: func(s *brokenStore, family string, seen time.Time) error {
			s.change(family, func(f *session.Record) {
				if f.LastSeenAt.Before(seen) {
					f.LastSeenAt = seen
				}
			})
			return nil
		}},
		{name: "TouchReadThenWrite", fails: "InterleavedTouch/Touch", seam: "Touch", touch: touchReadThenWrite(func(s *brokenStore, _ time.Time) { s.between() })},
		{name: "TouchRacesUndeclared", fails: "ConcurrentTouch_LatestWins", undeclared: true, touch: touchReadThenWrite(func(_ *brokenStore, seen time.Time) {
			// Every caller has read by then, and the latest instant is written first.
			behind := exact.Add(raceCallers*time.Second).Sub(seen) / 1000
			time.Sleep(20*time.Millisecond + min(max(behind, 0), 40*time.Millisecond))
		})},

		{name: "ListReturnsAttrs", fails: "List", list: listWhere(func(f *session.Record, now time.Time) bool {
			return f.State == session.StateActive && now.Before(f.ExpiresAt)
		}, true)},
		{name: "ListReturnsPending", fails: "List", list: listWhere(func(f *session.Record, now time.Time) bool {
			return f.State != session.StateRevoked && now.Before(f.ExpiresAt)
		}, false)},
		{name: "ListIgnoresExpiry", fails: "List", list: listWhere(func(f *session.Record, _ time.Time) bool { return f.State == session.StateActive }, false)},

		{name: "ListFoldsSubject", fails: "SubjectsCompareAsBytes", list: func(s *brokenStore, subject string, now time.Time) ([]session.Record, error) {
			return s.MemoryStore.List(context.Background(), s.heldAs(foldsCase, subject), now)
		}},
		{name: "PurgeFoldsSubject", fails: "SubjectsCompareAsBytes", purge: purgeAs(foldsCase)},
		{name: "PurgePadsSubject", fails: "SubjectsCompareAsBytes", purge: purgeAs(padsSpaces)},
		{name: "PurgeKeepsTokens", fails: "PurgeLeavesTombstone", purge: func(s *brokenStore, subject string, now time.Time) error {
			rows := s.rowsOf(s.familiesOf(subject)...)
			err := s.MemoryStore.Purge(context.Background(), subject, now)
			s.write(rows...)
			return err
		}},
		{name: "PurgeSkipsRevoked", fails: "PurgeLeavesTombstone", purge: func(s *brokenStore, subject string, now time.Time) error {
			var restore []func()
			for _, id := range s.familiesOf(subject) {
				if s.held(id).State == session.StateRevoked {
					restore = append(restore, s.snapshot(id))
				}
			}
			err := s.MemoryStore.Purge(context.Background(), subject, now)
			for _, r := range restore {
				s.since(r, func() {})
			}
			return err
		}},
		{name: "PurgeDeletesTokensFirst", fails: "InterleavedPurge/Rotate", seam: "Purge", purge: func(s *brokenStore, subject string, _ time.Time) error {
			return purgeAsRead(s, subject, s.between)
		}},
		{
			name: "PurgeRacesUndeclared", fails: "ConcurrentPurge_LeavesNothing", undeclared: true,
			rotate: func(s *brokenStore, r session.Rotation, now time.Time) (session.RotateResult, error) {
				s.waitForRead()
				return s.rightRotate(r, now)
			},
			purge: func(s *brokenStore, subject string, _ time.Time) error { return purgeAsRead(s, subject, s.hasRead) },
		},

		{name: "SetAttrsIgnoresRevision", fails: "SetAttrs", setAttrs: func(s *brokenStore, family string, _ uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
			return s.rightSetAttrs(family, s.held(family).AttrsRev, sealed, version, now)
		}},
		{name: "SetAttrsOnRevoked", fails: "SetAttrs", setAttrs: func(s *brokenStore, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
			if f := s.held(family); f.State == session.StateRevoked && f.AttrsRev == rev {
				s.change(family, func(f *session.Record) { f.Attrs, f.AttrsVersion, f.AttrsRev = sealed, version, rev+1 })
				return true, nil
			}
			return s.rightSetAttrs(family, rev, sealed, version, now)
		}},
		{name: "SetAttrsReadThenWrite", fails: "InterleavedSetAttrs/SetAttrs", seam: "SetAttrs", setAttrs: staleSetAttrs},
		{name: "SetAttrsRacesUndeclared", fails: "ConcurrentSetAttrs_OneWinner", undeclared: true, setAttrs: staleSetAttrs},

		{name: "StoreClock", fails: "InstantsDecideNotTheWallClock", instant: func(_ string, now time.Time) time.Time {
			if now.IsZero() {
				return now
			}
			return time.Now()
		}},
		{name: "NowDropsZone", fails: "InstantsDecideNotTheWallClock", instant: func(_ string, now time.Time) time.Time {
			if now.IsZero() {
				return now
			}
			return wallClock(now)
		}},
	}
}

func listWhere(match func(f *session.Record, now time.Time) bool, attrs bool) func(*brokenStore, string, time.Time) ([]session.Record, error) {
	return func(s *brokenStore, subject string, now time.Time) ([]session.Record, error) {
		var out []session.Record
		for _, id := range s.familiesOf(subject) {
			f := s.held(id)
			if !match(&f, now) {
				continue
			}
			if !attrs {
				f.Attrs = nil
			}
			out = append(out, f)
		}
		return out, nil
	}
}

// brokenTransactions are the stores whose transactions are wrong.
func brokenTransactions() []mutant.Mutant {
	return []mutant.Mutant{
		{Name: "BoundCreateRuns", Fails: "BoundHandleRefusesMintWrites", Suite: Suite(txHarness(txFault{boundMintWrites: true}))},
		{Name: "BoundRevokeIgnoresRollback", Fails: "BoundHandleFollowsItsTransaction", Suite: Suite(txHarness(txFault{noUndo: true}))},
		{Name: "RevokeSubjectWithoutSubjectLock", Fails: "CreateWaitsForRevokeSubject", Suite: Suite(txHarness(txFault{noSubjectLock: true}))},
	}
}

func TestMutants(t *testing.T) {
	t.Parallel()
	stores := brokenStores()
	mutants := make([]mutant.Mutant, 0, len(stores)+3)
	for i := range stores {
		mutants = append(mutants, mutant.Mutant{Name: stores[i].name, Fails: stores[i].fails, Suite: stores[i].suite()})
	}
	mutant.Run(t, append(mutants, brokenTransactions()...)...)
}

// The parts of the broken stores are right when put together without a fault,
// so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	never := func(*session.Record, *session.TokenRow) bool { return false }
	for _, b := range []broken{
		{name: "Nothing"},
		{
			name:    "Everything",
			instant: func(_ string, now time.Time) time.Time { return now },
			create:  stored(func(*session.Record) {}),
			rotate:  rotateInstead(session.RotateRefused, session.RotateReuseDetected, never),
			revokeSubject: func(s *brokenStore, subject, except string, now time.Time) (int, error) {
				return s.endWhere(subject, except, now, func(session.Record) bool { return true })
			},
			list: listWhere(func(f *session.Record, now time.Time) bool {
				return f.State == session.StateActive && now.Before(f.ExpiresAt)
			}, false),
		},
		{name: "Rotation", rotate: rotateWith(func(*session.Rotation, *time.Time, *session.Record, *session.TokenRow) {})},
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
	catch := func(fails string) {
		root, _, _ := strings.Cut(fails, "/")
		caught[root], caught[fails] = true, true
	}
	for _, b := range brokenStores() {
		catch(b.fails)
	}
	for _, m := range slices.Concat(misuses(), brokenTransactions()) {
		catch(m.Fails)
	}
	want := make([]string, 0, 128)
	want = append(want, "Harness")
	for _, tc := range slices.Concat(subtests, concurrent, transactions) {
		want = append(want, tc.name)
	}
	for _, row := range rotateRows {
		want = append(want, "RotateTable/"+row.name)
	}
	for _, tc := range zeroInstantCalls {
		want = append(want, "ZeroInstantRefused/"+tc.method)
	}
	for _, m := range raced {
		want = append(want, "Interleaved"+m.method)
	}
	for _, name := range want {
		if !caught[name] {
			t.Errorf("no broken store fails the subtest %s", name)
		}
	}
}
