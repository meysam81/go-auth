package recoverytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// shape is the order of the statements of the three methods that write. The zero
// value is the one the contract states: the subject's lock, the sheet row, the
// codes.
type shape struct {
	noSubjectLock bool
	codesFirst    bool // the codes are deleted before the sheet row is written or deleted
}

// statementStore is a database at READ COMMITTED with a table of sheets and one
// of codes, as PostgreSQL runs them. A statement picks the rows that are committed
// when it starts. It then waits for the transaction that holds one of them, looks
// at that row again, and never looks for a row that was added since. A row of
// another open transaction is invisible, and a lock lasts to the end of its
// transaction. A transaction that would close a circle of waiting ones is ended
// with errDeadlock.
type statementStore struct {
	shape
	mu       sync.Mutex
	ended    *sync.Cond // a transaction ended
	sheets   []*tuple
	codes    []*tuple
	subjects map[string]*tuple // the row that exists before the first sheet does

	between func()
	waits   func() // runs when a transaction begins to wait for another; nil for none
	method  string // whose statements between follows
	after   int    // the number of the statement it follows, from 1
}

func newStatementStore(sh shape, method string, after int, between func()) *statementStore {
	s := &statementStore{shape: sh, subjects: map[string]*tuple{}, between: between, method: method, after: after}
	s.ended = sync.NewCond(&s.mu)
	return s
}

// tuple is one row: what is committed, and what the transaction that holds it has
// made of it.
type tuple struct {
	committed, pending values
	holder             *transaction
}

type values struct {
	exists  bool
	subject string
	sheetRow
	code
}

type transaction struct {
	s        *statementStore
	method   string
	made     int // statements so far
	held     []*tuple
	waitsFor *transaction
}

var errDeadlock = errors.New("deadlock detected")

// seen is the row as the transaction sees it.
func (tx *transaction) seen(row *tuple) *values {
	if row.holder == tx {
		return &row.pending
	}
	return &row.committed
}

// hold waits until no other transaction holds the row, and takes it.
func (tx *transaction) hold(row *tuple) error {
	for row.holder != nil && row.holder != tx {
		for other := row.holder; other != nil; other = other.waitsFor {
			if other == tx {
				return errDeadlock
			}
		}
		tx.waitsFor = row.holder
		if tx.s.waits != nil {
			tx.s.waits()
		}
		tx.s.ended.Wait()
		tx.waitsFor = nil
	}
	if row.holder == nil {
		row.holder, row.pending = tx, row.committed
		tx.held = append(tx.held, row)
	}
	return nil
}

// change is one UPDATE or DELETE: it applies edit to every row of the table that
// where takes, and returns how many it changed.
func (tx *transaction) change(table []*tuple, where func(*values) bool, edit func(*values)) (changed int, err error) {
	matches := func(row *tuple) bool { v := tx.seen(row); return v.exists && where(v) }
	picked := slices.DeleteFunc(slices.Clone(table), func(row *tuple) bool { return !matches(row) })
	for _, row := range picked {
		if err := tx.hold(row); err != nil {
			return 0, err
		}
		if matches(row) {
			edit(&row.pending)
			changed++
		}
	}
	return changed, nil
}

// insert adds a row that no other transaction sees yet.
func (tx *transaction) insert(table *[]*tuple, v values) {
	v.exists = true
	row := &tuple{pending: v, holder: tx}
	*table = append(*table, row)
	tx.held = append(tx.held, row)
}

// upsert is INSERT ... ON CONFLICT (subject) DO UPDATE on the sheets. The unique
// index shows it the row of an open transaction, and it waits for that one.
func (tx *transaction) upsert(v values) error {
	for {
		i := slices.IndexFunc(tx.s.sheets, func(row *tuple) bool {
			open := row.holder != nil && row.holder != tx && row.pending.exists && row.pending.subject == v.subject
			seen := tx.seen(row)
			return open || seen.exists && seen.subject == v.subject
		})
		if i < 0 {
			tx.insert(&tx.s.sheets, v)
			return nil
		}
		row := tx.s.sheets[i]
		if err := tx.hold(row); err != nil {
			return err
		}
		if row.pending.exists {
			row.pending.sheetRow = v.sheetRow
			return nil
		}
	}
}

// run runs the statements in one transaction. One that answers an error rolls it
// back.
func (s *statementStore) run(method string, statements ...func(tx *transaction) error) error {
	tx := &transaction{s: s, method: method}
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	for _, statement := range statements {
		tx.made++
		if err = statement(tx); err != nil {
			break
		}
		if s.method == method && s.after == tx.made {
			s.mu.Unlock()
			s.between()
			s.mu.Lock()
		}
	}
	for _, row := range tx.held {
		if err == nil {
			row.committed = row.pending
		}
		row.holder = nil
	}
	s.ended.Broadcast()
	return err
}

// lock takes the subject's lock, or nothing when the shape has none.
func (s *statementStore) lock(subject string) func(*transaction) error {
	return func(tx *transaction) error {
		if s.noSubjectLock {
			return nil
		}
		row := s.subjects[subject]
		if row == nil {
			row = &tuple{committed: values{exists: true, subject: subject}}
			s.subjects[subject] = row
		}
		return tx.hold(row)
	}
}

func of(subject string) func(*values) bool {
	return func(v *values) bool { return v.subject == subject }
}

func gone(v *values) { v.exists = false }

func (s *statementStore) deleteCodes(subject string) func(*transaction) error {
	return func(tx *transaction) error { _, err := tx.change(s.codes, of(subject), gone); return err }
}

func (s *statementStore) Replace(_ context.Context, sheet recovery.Sheet, now time.Time) error {
	if err := refuse("replace", sheet.Subject, now); err != nil {
		return err
	}
	first := func(tx *transaction) error {
		return tx.upsert(values{subject: sheet.Subject, sheetRow: sheetRow{sheet.ID, sheet.CreatedAt}})
	}
	second := s.deleteCodes(sheet.Subject)
	if s.codesFirst {
		first, second = second, first
	}
	return s.run("Replace", s.lock(sheet.Subject), first, second, func(tx *transaction) error {
		if err := misprinted(sheet.Digests); err != nil { // the key is the subject and the digest, which is not empty
			return err
		}
		for _, d := range sheet.Digests {
			tx.insert(&s.codes, values{subject: sheet.Subject, code: code{digest: bytes.Clone(d)}})
		}
		return nil
	})
}

func (s *statementStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := refuse("delete", subject, now); err != nil {
		return err
	}
	first := func(tx *transaction) error { _, err := tx.change(s.sheets, of(subject), gone); return err }
	second := s.deleteCodes(subject)
	if s.codesFirst {
		first, second = second, first
	}
	return s.run("Delete", s.lock(subject), first, second)
}

func (s *statementStore) Spend(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := refuse("spend", subject, now); err != nil {
		return recovery.Status{}, err
	}
	var got recovery.Status
	one := func(changed int, err error) error { // no changed row is store.ErrNotFound
		if err == nil && changed == 0 {
			err = store.ErrNotFound
		}
		return err
	}
	err := s.run("Spend", s.lock(subject),
		func(tx *transaction) error {
			return one(tx.change(s.sheets, of(subject), func(v *values) { got.SheetID, got.CreatedAt = v.id, v.createdAt }))
		},
		func(tx *transaction) error {
			return one(tx.change(s.codes, unused(subject, digests), func(v *values) { v.usedAt = now }))
		},
		func(tx *transaction) error { got.Remaining = tx.count(subject); return nil },
	)
	if err != nil {
		return recovery.Status{}, err
	}
	return got, nil
}

func unused(subject string, digests []keyring.Digest) func(*values) bool {
	return func(v *values) bool {
		return v.subject == subject && v.usedAt.IsZero() && slices.ContainsFunc(digests, v.digest.Equal)
	}
}

func (tx *transaction) count(subject string) int {
	n := 0
	for _, row := range tx.s.codes {
		if v := tx.seen(row); v.exists && v.subject == subject && v.usedAt.IsZero() {
			n++
		}
	}
	return n
}

// read is one SELECT of the sheet and the count of its unused codes, for a code
// that matches or, with nil, for the sheet alone.
func (s *statementStore) read(subject string, match func(*values) bool) (recovery.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reader := &transaction{s: s}
	found := match == nil || slices.ContainsFunc(s.codes, func(row *tuple) bool {
		v := reader.seen(row)
		return v.exists && match(v)
	})
	for _, row := range s.sheets {
		if v := reader.seen(row); found && v.exists && v.subject == subject {
			return recovery.Status{SheetID: v.id, Remaining: reader.count(subject), CreatedAt: v.createdAt}, nil
		}
	}
	return recovery.Status{}, store.ErrNotFound
}

func (s *statementStore) Status(_ context.Context, subject string) (recovery.Status, error) {
	if err := refuseSubject("status", subject); err != nil {
		return recovery.Status{}, err
	}
	return s.read(subject, nil)
}

func (s *statementStore) Find(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := refuse("find", subject, now); err != nil {
		return recovery.Status{}, err
	}
	return s.read(subject, unused(subject, digests))
}

// statements is how many each method has, the lock included.
var statements = map[string]int{"Replace": 4, "Spend": 4, "Delete": 3}

// shaped is the harness over a store of this shape, with the seam behind one
// statement of one method.
func shaped(sh shape, method string, after int) Harness {
	h := harness()
	h.Atomic = allBut(method)
	h.New = func(*testing.T) recovery.Store { return newStatementStore(sh, "", 0, nil) }
	h.Seam = func(_ *testing.T, between func()) recovery.Store {
		return newStatementStore(sh, method, after, between)
	}
	return h
}

// The SQL shape of the contract passes the whole suite, whichever statement of
// the methods that write the other call comes in behind. Each competitor waits two
// seconds for the subject's lock, so the statements are taken side by side.
func TestStatedShape_PassesTheSuite(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"Replace", "Spend", "Delete"} {
		for after := 1; after <= statements[method]; after++ {
			t.Run(fmt.Sprintf("%s_%d", method, after), func(t *testing.T) {
				t.Parallel()
				Suite(shaped(shape{}, method, after))(t)
			})
		}
	}
}

// overlapOnce runs second behind one statement of first and returns what is wrong
// with what they leave, or "". The subject had a sheet before when held is true.
func overlapOnce(t *testing.T, sh shape, first, second string, after int, held bool) string {
	t.Helper()
	before := 0
	if held {
		before = 1
	}
	seam := mutant.NewSeam()
	m := newMeeting(first, before, 1, seam.Between)
	st := newStatementStore(sh, first, after, m.between)
	st.waits = m.arrive
	s := harness().probe(t, metStore{st, m})
	old := s.sheetOf(t, s.newSubject(t), 10)
	if held {
		s.replace(t, "the sheet before", old)
	}
	// Two calls of one method have a sheet each.
	sheets := append(make([]recovery.Sheet, 0, 3), s.sheetOf(t, old.Subject, 8), s.sheetOf(t, old.Subject, 12), old)
	call := func(method string, sheet recovery.Sheet) error {
		switch method {
		case "Replace":
			return s.replaceOnce(sheet)
		case "Delete":
			return s.store.Delete(s.ctx, old.Subject, future)
		}
		if a := s.spendOnce(old.Subject, old.Digests[0]); !errors.Is(a.err, store.ErrNotFound) {
			return a.err
		}
		return nil
	}
	var errs [2]error
	ran, err := seam.Race(func() { errs[0] = call(first, sheets[0]) }, func() { errs[1] = call(second, sheets[1]) })
	if err = errors.Join(err, errs[0], errs[1]); err != nil {
		return err.Error()
	}
	if !ran {
		return fmt.Sprintf("%s has no statement %d", first, after)
	}
	return st.half(sheets)
}

// half says why what is stored is neither one whole sheet nor nothing, or "". A
// spent code still belongs to its sheet.
func (s *statementStore) half(sheets []recovery.Sheet) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var stored []string
	for _, row := range s.sheets {
		if row.committed.exists {
			stored = append(stored, row.committed.id)
		}
	}
	codes, want := 0, 0
	for _, row := range s.codes {
		if row.committed.exists {
			codes++
		}
	}
	name := "no sheet"
	if len(stored) > 0 {
		i := slices.IndexFunc(sheets, func(sheet recovery.Sheet) bool { return sheet.ID == stored[0] })
		want = len(sheets[i].Digests)
		name = "a sheet of " + fmt.Sprint(want)
	}
	if len(stored) > 1 || codes != want {
		return fmt.Sprintf("%s beside %d codes", name, codes)
	}
	return ""
}

// overlaps runs every pair of calls, behind every statement, and returns what went
// wrong by the name of the case. With the subject's lock the second call waits, for
// two seconds each, so the cases are taken side by side.
func overlaps(t *testing.T, sh shape, pairs ...[2]string) map[string]string {
	t.Helper()
	var mu sync.Mutex
	var all sync.WaitGroup
	problems := map[string]string{}
	for _, pair := range pairs {
		for after := 1; after <= statements[pair[0]]; after++ {
			for _, held := range []bool{true, false} {
				if pair[0] == "Spend" && !held || after == 1 && sh.noSubjectLock {
					continue // it ends at its second statement, or it has no first
				}
				all.Go(func() {
					problem := overlapOnce(t, sh, pair[0], pair[1], after, held)
					mu.Lock()
					defer mu.Unlock()
					if problem != "" {
						problems[fmt.Sprintf("%s in %s behind statement %d, over a sheet: %v", pair[1], pair[0], after, held)] = problem
					}
				})
			}
		}
	}
	all.Wait()
	return problems
}

// everyPair is each method that writes inside each.
func everyPair() [][2]string {
	writers := []string{"Replace", "Spend", "Delete"}
	pairs := make([][2]string, 0, len(writers)*len(writers))
	for _, first := range writers {
		for _, second := range writers {
			pairs = append(pairs, [2]string{first, second})
		}
	}
	return pairs
}

func TestStatedShape_RemovalAndReplacementLeaveNoHalfSheet(t *testing.T) {
	t.Parallel()
	for name, problem := range overlaps(t, shape{}, everyPair()...) {
		t.Errorf("%s: %s", name, problem)
	}
}

// Why the subject has a lock of its own: a removal finds no sheet row to wait for,
// lets the first sheet of the subject in, and deletes its codes. PostgreSQL 17.12
// leaves the same sheet without codes in this one case and in no other.
func TestRemovalWithoutTheSubjectLock_LeavesAnEmptySheet(t *testing.T) {
	t.Parallel()
	got := overlaps(t, shape{noSubjectLock: true}, everyPair()...)
	const only = "Replace in Delete behind statement 2, over a sheet: false"
	if len(got) != 1 || got[only] != "a sheet of 12 beside 0 codes" {
		t.Errorf("without the subject's lock: %v, want a sheet without codes for %q alone", got, only)
	}
}

// Without the lock, and with the codes deleted first, two sheets stay valid at
// once. PostgreSQL 17.12 leaves the codes of both, and ends a Spend that overlaps
// such a Replace as a deadlock.
func TestReplaceWithoutTheSubjectLock_CodesFirstFails(t *testing.T) {
	t.Parallel()
	sh := shape{noSubjectLock: true, codesFirst: true}
	mutant.Run(t,
		sh.caught("OverASheet", "InterleavedReplace/TwoReplaces", race{method: "Replace", before: 1, rivals: 1}),
		sh.caught("OverNone", "InterleavedReplace/TwoFirstReplaces", race{method: "Replace", rivals: 1}),
	)
}

// The same removal over no sheet, in the suite an application runs.
func TestRemovalWithoutTheSubjectLock_FailsTheSuite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, shape{noSubjectLock: true}.caught("OverNone", "RemovalWithFirstReplaceInside", race{method: "Delete", rivals: 1}))
}

// caught returns the mutant of the shape, with the race behind the second
// statement of its method.
func (sh shape) caught(name, fails string, r race) mutant.Mutant {
	const after = 2
	return r.caught(name, fails, shaped(sh, r.method, after), func(m *meeting, between func()) recovery.Store {
		s := newStatementStore(sh, r.method, after, between)
		if m != nil {
			s.waits = m.arrive
		}
		return s
	})
}

func TestStatementStore_CodesFirstDeadlocks(t *testing.T) {
	t.Parallel()
	got := overlaps(t, shape{noSubjectLock: true, codesFirst: true}, [2]string{"Replace", "Spend"}, [2]string{"Replace", "Replace"})
	for name, want := range map[string]string{
		"Spend in Replace behind statement 2, over a sheet: true":    errDeadlock.Error(),
		"Replace in Replace behind statement 2, over a sheet: true":  "a sheet of 12 beside 20 codes",
		"Replace in Replace behind statement 2, over a sheet: false": "beside 20 codes",
		"Replace in Replace behind statement 3, over a sheet: false": "a sheet of 12 beside 20 codes",
	} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}
