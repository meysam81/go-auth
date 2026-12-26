package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// pair is two calls of which the second has to wait for the first.
type pair struct {
	seeded        bool                         // the world of racer stands before they begin
	prepare       func(t *testing.T, s stores) // what else does; may be nil
	first, second func(ctx context.Context, h sqlstore.Handle, s stores) error
	inTx          bool // the first one runs in a transaction of the caller's
}

// racer is the arg of the calls: the held one of the first world.
func racer() arg {
	return arg{subject: "owner-1", flow: "held-1", id: []byte{1, 1}, handle: []byte{1, 1}, at: t0}
}

// run holds the first call before its commit until the second one waits for it, and
// returns what both answered and a pool to look at what is left. The rules break the
// stores of both.
func (r pair) run(t *testing.T, d db, rules ...*rule) (admin *pool, first, second error) {
	t.Helper()
	pools := d.migratedAll(t, options{}, options{rules: rules}, options{rules: rules, conns: 2})
	admin, holding, waiting := pools[0], pools[1], pools[2]
	if r.seeded {
		seed(t, newStores(t, admin.handle(t)), 1)
	}
	if r.prepare != nil {
		r.prepare(t, newStores(t, admin.handle(t)))
	}
	h := holding.handle(t)
	end := func() error { return nil }
	if r.inTx {
		var tx *sql.Tx
		tx, h = newBound(t, holding, t.Context())
		end = tx.Commit
	}
	one, two, other := newStores(t, h), newStores(t, waiting.handle(t)), waiting.handle(t)
	stop := holding.w.hold(t)
	holder := started(func() error { return errors.Join(r.first(t.Context(), h, one), end()) })
	stop.wait(t)
	waiter := started(func() error { return r.second(t.Context(), other, two) })
	if len(rules) == 0 {
		blockedBy(t, admin, waiting, waiter, stop)
	} else {
		// A broken store may go past what it has to wait for. What it missed shows once
		// the first call has committed.
		settled(t, admin, waiting, waiter, stop)
	}
	stop.release()
	return admin, holder.wait(t), waiter.wait(t)
}

// succeed is run for two calls that both have to succeed.
func (r pair) succeed(t *testing.T, d db, rules ...*rule) *pool {
	t.Helper()
	admin, first, second := r.run(t, d, rules...)
	if err := errors.Join(first, second); err != nil {
		t.Fatal(err)
	}
	return admin
}

// The calls of the races below, on the family of racer or on a new one of its subject.

func create(ctx context.Context, _ sqlstore.Handle, s stores) error {
	a := racer()
	a.flow, a.id = "new", []byte{9}
	return s.sessions.Create(ctx, a.session(), a.row(a.head(), 1, session.TokenPending), t0)
}

func revokeOne(ctx context.Context, _ sqlstore.Handle, s stores) error {
	_, err := s.sessions.RevokeSubject(ctx, racer().subject, "", t0)
	return err
}

func revokeNone(ctx context.Context, _ sqlstore.Handle, s stores) error {
	n, err := s.sessions.RevokeSubject(ctx, racer().subject, "", t0)
	return applied(n == 0, err)
}

func purge(ctx context.Context, _ sqlstore.Handle, s stores) error {
	return s.sessions.Purge(ctx, racer().subject, t0)
}

func rotateTo(want session.RotateOutcome) func(ctx context.Context, h sqlstore.Handle, s stores) error {
	return func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		got, err := s.sessions.Rotate(ctx, racer().rotation(racer().head()), t0)
		if err == nil && got.Outcome != want {
			err = fmt.Errorf("outcome %d, want %d", got.Outcome, want)
		}
		return err
	}
}

func rekeyTo(want bool) func(ctx context.Context, h sqlstore.Handle, s stores) error {
	return func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		ok, err := s.sessions.Rekey(ctx, racer().rekey(), t0)
		return applied(ok == want, err)
	}
}

// requireRows fails unless each condition selects so many rows.
func (p *pool) requireRows(t *testing.T, what string, want map[string]int) {
	t.Helper()
	for from, n := range want {
		if got := p.count(t, from); got != n {
			t.Errorf("%s: %d rows of %s, want %d", what, got, from, n)
		}
	}
}

const ofRacer = ` WHERE subject = 'owner-1'`

// orphans are tokens that no revoke, purge or sweep would ever find.
const orphans = "goauth_session_tokens WHERE family NOT IN (SELECT family FROM goauth_families)"

// inOrders runs a test for each order of two calls, on both databases.
func inOrders(t *testing.T, orders map[string]func(t *testing.T, d db)) {
	t.Helper()
	each(t, func(t *testing.T, d db) {
		for name, run := range orders {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				run(t, d)
			})
		}
	})
}

// The attack: the owner signs out everywhere while a sign-in with the old password is
// about to commit. The revoke does not see that family, and it lives on (CWE-362,
// CWE-613).
func revokeAfterCreate(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	admin := pair{first: create, second: revokeOne}.succeed(t, d, rules...)
	admin.requireRows(t, "a family that was being created", map[string]int{"goauth_families WHERE state = 3": 1, "goauth_families": 1})
}

func createAfterRevoke(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	admin := pair{first: revokeNone, second: create, inTx: true}.succeed(t, d, rules...)
	admin.requireRows(t, "a family created after the revoke", map[string]int{"goauth_families WHERE state = 1": 1, "goauth_families": 1})
}

func TestRevokeSubject_RacesCreate(t *testing.T) {
	t.Parallel()
	inOrders(t, map[string]func(t *testing.T, d db){
		"create first": func(t *testing.T, d db) { revokeAfterCreate(t, d) },
		"revoke first": func(t *testing.T, d db) { createAfterRevoke(t, d) },
	})
}

// The attack: a session that is being minted outlives the erasure of its account.
func purgeAfterCreate(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	admin := pair{first: create, second: purge}.succeed(t, d, rules...)
	admin.requireRows(t, "after a purge", map[string]int{"goauth_families": 0, "goauth_session_tokens": 0, "goauth_subjects WHERE purged_at IS NOT NULL": 1})
}

func createAfterPurge(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	admin, first, second := pair{first: purge, second: create}.run(t, d, rules...)
	if first != nil || !errors.Is(second, session.ErrPurged) {
		t.Errorf("Purge = %v and the Create that waited for it = %v, want nil and session.ErrPurged", first, second)
	}
	admin.requireRows(t, "after a purge", map[string]int{"goauth_families": 0, "goauth_session_tokens": 0, "goauth_subjects WHERE purged_at IS NOT NULL": 1})
}

func TestPurge_RacesCreate(t *testing.T) {
	t.Parallel()
	inOrders(t, map[string]func(t *testing.T, d db){
		"create first": func(t *testing.T, d db) { purgeAfterCreate(t, d) },
		"purge first":  func(t *testing.T, d db) { createAfterPurge(t, d) },
	})
}

// purgedWhole fails when anything is left of the subject of racer but its tombstone.
func purgedWhole(t *testing.T, admin *pool) {
	t.Helper()
	admin.requireRows(t, "after a purge", map[string]int{"goauth_families" + ofRacer: 0, orphans: 0, "goauth_subjects" + ofRacer + " AND purged_at IS NOT NULL": 1})
}

// The token that a rotation is inserting would be missed by a purge that deletes tokens
// before it holds the family, and would stay for ever.
func purgeAfterRotate(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	purgedWhole(t, pair{seeded: true, first: rotateTo(session.RotateRotated), second: purge}.succeed(t, d, rules...))
}

func purgeAfterRekey(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	purgedWhole(t, pair{seeded: true, first: rekeyTo(true), second: purge}.succeed(t, d, rules...))
}

func TestPurge_RacesRotate(t *testing.T) {
	t.Parallel()
	inOrders(t, map[string]func(t *testing.T, d db){
		"rotation first": func(t *testing.T, d db) { purgeAfterRotate(t, d) },
		"purge first": func(t *testing.T, d db) {
			purgedWhole(t, pair{seeded: true, first: purge, second: rotateTo(session.RotateRefused)}.succeed(t, d))
		},
	})
}

func TestPurge_RacesRekey(t *testing.T) {
	t.Parallel()
	inOrders(t, map[string]func(t *testing.T, d db){
		"re-key first": func(t *testing.T, d db) { purgeAfterRekey(t, d) },
		"purge first": func(t *testing.T, d db) {
			purgedWhole(t, pair{seeded: true, first: purge, second: rekeyTo(false)}.succeed(t, d))
		},
	})
}

func TestPurge_RacesPurge(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		purgedWhole(t, pair{seeded: true, first: purge, second: purge}.succeed(t, d))
	})
}

// A successor that is written while the family is being ended must end with it.
func TestRevoke_RacesRotate(t *testing.T) {
	t.Parallel()
	revoke := func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		return applied(s.sessions.Revoke(ctx, racer().subject, racer().family(), t0))
	}
	inOrders(t, map[string]func(t *testing.T, d db){
		"rotation first": func(t *testing.T, d db) {
			admin := pair{seeded: true, first: rotateTo(session.RotateRotated), second: revoke}.succeed(t, d)
			ofFamily := " WHERE family = '" + racer().family() + "'"
			admin.requireRows(t, "a family revoked behind a rotation", map[string]int{
				"goauth_families" + ofFamily + " AND state = 3": 1, "goauth_session_tokens" + ofFamily + " AND successor IS NOT NULL": 0,
			})
			s := newStores(t, admin.handle(t)).sessions
			if ok, err := s.Activate(t.Context(), session.Activation{Family: racer().family(), Digest: racer().next()}, t0); ok || err != nil {
				t.Errorf("the successor of an ended family was activated: (%v, %v)", ok, err)
			}
		},
		"revoke first": func(t *testing.T, d db) {
			pair{seeded: true, first: revoke, second: rotateTo(session.RotateRefused)}.succeed(t, d)
		},
	})
}

// heldFamily holds one family's row in a unit of another pool until release.
func heldFamily(t *testing.T, p *pool, id string) (h *held, unit *running) {
	t.Helper()
	handle := p.handle(t)
	h = p.w.hold(t)
	unit = started(func() error {
		return handle.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
			res, err := q.ExecContext(ctx, p.d.marks(`UPDATE goauth_families SET generation = generation WHERE family = ?`), id)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			return applied(n == 1, err)
		})
	})
	h.wait(t)
	return h, unit
}

// Every method that changes a family takes its row before it touches a token, so that two
// of them never hold what the other one wants.
func TestSessionStore_FamilyLockComesFirst(t *testing.T) {
	t.Parallel()
	changing := []string{"Activate", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "Purge", "SetAttrs"}
	for _, name := range changing {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pools := onPostgres.migratedAll(t, options{}, options{}, options{conns: 2})
			admin, holding, calling := pools[0], pools[1], pools[2]
			w := seed(t, newStores(t, admin.handle(t)), 1)
			m, s := methodNamed(t, "SessionStore."+name), newStores(t, calling.handle(t))
			h, unit := heldFamily(t, holding, w.held.family())
			calling.w.forget()
			call := started(func() error {
				result, err := m.call(t.Context(), s, m.outcomes[0].arg(w))
				return applied(result == nil || !isZero(result), err)
			})
			blockedBy(t, admin, calling, call, h)
			for _, text := range calling.w.trace() {
				if strings.Contains(text, "goauth_session_tokens") && !strings.HasPrefix(text, "SELECT") {
					t.Errorf("before it had the family it ran %s", text)
				}
			}
			// One that asks for another family goes on beside it.
			other := seed(t, newStores(t, admin.handle(t)), 2)
			if _, err := m.call(t.Context(), s, m.outcomes[0].arg(other)); err != nil {
				t.Errorf("a call for another family: %v", err)
			}
			h.release()
			if err := errors.Join(unit.wait(t), call.wait(t)); err != nil {
				t.Error(err)
			}
		})
	}
}

// openTx is a transaction of the caller's that stays open while others wait for it. held
// says so to blockedBy.
func openTx(t *testing.T, p *pool) (tx *sql.Tx, s stores, h *held) {
	t.Helper()
	tx, handle := newBound(t, p, t.Context())
	h = &held{}
	if p.d.dialect == sqlstore.Postgres {
		var pid int64
		if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		h.pid = uint32(pid) //nolint:gosec // G115: a process id
	}
	return tx, newStores(t, handle), h
}

// sqlState is the code of a failure that PostgreSQL reports, "" for any other.
func sqlState(err error) string {
	var failure interface{ SQLState() string }
	if errors.As(err, &failure) {
		return failure.SQLState()
	}
	return ""
}

const (
	deadlockDetected     = "40P01"
	serializationFailure = "40001"
)

// The order that the package documentation warns of: a family, and then its subject, in
// one transaction. The database ends one side, and that is a fault and no answer.
func TestBoundRevoke_ThenRevokeSubjectFailsClosed(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	admin, holding, purging := pools[0], pools[1], pools[2]
	a := seed(t, newStores(t, admin.handle(t)), 1).held
	was := admin.snapshot(t)
	tx, bound, h := openTx(t, holding)
	if ok, err := bound.sessions.Revoke(t.Context(), a.subject, a.family(), t0); err != nil || !ok {
		t.Fatalf("Revoke = (%v, %v)", ok, err)
	}
	s := newStores(t, purging.handle(t))
	erased := started(func() error { return s.sessions.Purge(t.Context(), a.subject, t0) })
	blockedBy(t, admin, purging, erased, h)
	n, revokeErr := bound.sessions.RevokeSubject(t.Context(), a.subject, "", t0)
	if revokeErr != nil {
		requireFault(t, "RevokeSubject", n, revokeErr)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	} else if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	purgeErr := erased.wait(t)
	switch {
	case (revokeErr == nil) == (purgeErr == nil):
		t.Fatalf("RevokeSubject = %v and Purge = %v, want the database to end one of them", revokeErr, purgeErr)
	case revokeErr != nil:
		if code := sqlState(revokeErr); code != deadlockDetected {
			t.Errorf("RevokeSubject = %v, want a deadlock", revokeErr)
		}
		purgedWhole(t, admin)
	default:
		requireFault(t, "Purge", nil, purgeErr)
		if code := sqlState(purgeErr); code != deadlockDetected {
			t.Errorf("Purge = %v, want a deadlock", purgeErr)
		}
		if admin.snapshot(t) == was || admin.count(t, "goauth_families"+ofRacer+" AND state = 3") != 1 {
			t.Error("the transaction that went on did not end the family")
		}
	}
	if err := s.sessions.Purge(t.Context(), a.subject, t0); err != nil {
		t.Errorf("Purge again = %v", err)
	}
	purgedWhole(t, admin)
}

// sessionInsideOwnTransaction mints for a subject whose sessions the same request is
// revoking in a transaction it still holds open: the call waits for itself until its
// deadline.
func sessionInsideOwnTransaction(t *testing.T, d db) {
	t.Helper()
	p := d.migrated(t, options{conns: 2})
	tx, h := newBound(t, p, t.Context())
	if n, err := newStores(t, h).sessions.RevokeSubject(t.Context(), racer().subject, "", t0); err != nil || n != 0 {
		t.Fatalf("RevokeSubject = (%d, %v)", n, err)
	}
	s := newStores(t, p.handle(t))
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	call := started(func() error { return create(ctx, sqlstore.Handle{}, s) })
	err := call.wait(t)
	requireFault(t, "Create beside the open transaction", nil, err)
	if ctx.Err() == nil {
		t.Errorf("Create returned %v before its deadline", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	p.requireRows(t, "the call that waited for itself", map[string]int{"goauth_families": 0, "goauth_session_tokens": 0})
	if err = create(t.Context(), sqlstore.Handle{}, s); err != nil {
		t.Errorf("Create after the commit: %v", err)
	}
}

// Under a serializable default, units that did not name their level would fail as soon as
// two sign-ins of one account met.
func TestSessionUnits_ServerDefaultSerializable(t *testing.T) {
	t.Parallel()
	p := onPostgres.migrated(t, options{conns: suitePool, params: map[string]string{"default_transaction_isolation": "serializable"}})
	s := newStores(t, p.handle(t))
	args := make([]arg, 32)
	for i := range args {
		args[i] = arg{subject: "s", flow: fmt.Sprintf("f%d", i), id: []byte{1, byte(i)}, handle: []byte{1, byte(i)}, at: t0}
	}
	if err := together(len(args), func(i int) error {
		r := args[i].session()
		r.State = session.StateActive
		return s.sessions.Create(t.Context(), r, args[i].row(args[i].head(), 1, session.TokenCurrent), t0)
	}); err != nil {
		t.Errorf("32 sign-ins of one subject at once: %v", err)
	}
	if err := together(len(args), func(i int) error {
		r := args[i].rotation(args[i].head())
		r.Next.Generation = 2
		got, err := s.sessions.Rotate(t.Context(), r, t0)
		return applied(got.Outcome == session.RotateRotated, err)
	}); err != nil {
		t.Errorf("32 rotations at once: %v", err)
	}
	p.requireRows(t, "32 sign-ins and rotations", map[string]int{"goauth_families": 32, "goauth_session_tokens": 64})
}

// A method of one statement runs at the default of the server. One that waited for another
// write fails there, and that is neither false nor "not found".
func TestSessionStatements_ServerDefaultRepeatableRead(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Touch", "SetAttrs"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pools := onPostgres.migratedAll(t, options{}, options{}, options{params: map[string]string{"default_transaction_isolation": "repeatable read"}})
			admin, holding, calling := pools[0], pools[1], pools[2]
			w := seed(t, newStores(t, admin.handle(t)), 1)
			m, s := methodNamed(t, "SessionStore."+name), newStores(t, calling.handle(t))
			h, unit := heldFamily(t, holding, w.held.family())
			call := started(func() error {
				result, err := m.call(t.Context(), s, w.held)
				requireFault(t, name+" of a family that changed meanwhile", result, err)
				return err
			})
			blockedBy(t, admin, calling, call, h)
			h.release()
			if err := unit.wait(t); err != nil {
				t.Fatal(err)
			}
			if err := call.wait(t); sqlState(err) != serializationFailure {
				t.Errorf("%s = %v, want a serialization failure", name, err)
			}
			if result, err := m.call(t.Context(), s, w.held); err != nil || result != nil && isZero(result) {
				t.Errorf("%s again = (%v, %v), want it to apply", name, result, err)
			}
		})
	}
}

// contention is 32 callers at once with the settings that the package documents, on a file
// on a disk. With one connection they wait in the pool, and none is told that the database
// is busy. With one each they wait in SQLite, which can wait out any timeout: what such a
// call is told must be true, that nothing was written, so it is made again.
//
// It runs alone: its disk syncs would hold up every other test of the process.
func contention(t *testing.T, prepare func(t *testing.T, s stores, i int) arg, steps []string, check func(t *testing.T, p *pool)) {
	t.Helper()
	const callers = 32
	for _, conns := range []int{1, callers} {
		t.Run(fmt.Sprintf("connections %d", conns), func(t *testing.T) { //nolint:paralleltest // see above
			p := onSQLite.migrated(t, options{conns: conns, params: documentedPragmas(t)})
			s := newStores(t, p.handle(t))
			args := make([]arg, callers)
			for i := range args {
				args[i] = prepare(t, s, i)
			}
			var busy atomic.Int64
			if err := together(callers, func(i int) error {
				for _, name := range steps {
					m := methodNamed(t, name)
					for {
						result, err := m.call(t.Context(), s, args[i])
						if err == nil {
							if result != nil && isZero(result) {
								return fmt.Errorf("%s answered the zero value", name)
							}
							break
						}
						if !strings.Contains(err.Error(), "SQLITE_BUSY") || matchesSentinel(err) || !isZero(result) {
							return fmt.Errorf("%s: %w", name, err)
						}
						busy.Add(1)
					}
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
			if n := busy.Load(); conns == 1 && n != 0 {
				t.Errorf("%d calls were told that the database is busy, with nobody else on it", n)
			}
			check(t, p)
		})
	}
}

func TestSessionStore_DocumentedSettingsUnderContention(t *testing.T) { //nolint:paralleltest // see contention
	contention(t, func(t *testing.T, s stores, i int) arg {
		t.Helper()
		return readySession(t, s, arg{subject: fmt.Sprintf("s%d", i/2), id: []byte{1, byte(i)}, at: t0})
	}, []string{"SessionStore.Rotate", "SessionStore.SetAttrs", "SessionStore.Get", "SessionStore.Revoke"}, func(t *testing.T, p *pool) {
		t.Helper()
		p.requireRows(t, "32 callers", map[string]int{
			"goauth_families WHERE state = 3 AND attrs IS NULL AND attrs_rev = 2": 32, "goauth_session_tokens": 3 * 32, "goauth_session_tokens WHERE successor IS NOT NULL": 0,
		})
	})
}

func TestChallengeStore_DocumentedSettingsUnderContention(t *testing.T) { //nolint:paralleltest // see contention
	contention(t, func(t *testing.T, s stores, i int) arg {
		t.Helper()
		return readyChallenge(t, s, arg{id: []byte{1, byte(i)}, at: t0})
	}, []string{"ChallengeStore.Spend", "ChallengeStore.Charge", "ChallengeStore.Refund", "ChallengeStore.Consume"}, func(t *testing.T, p *pool) {
		t.Helper()
		// One was taken before, two are taken, and two are given back.
		p.requireRows(t, "32 callers", map[string]int{"goauth_challenges": 0, "goauth_challenge_counters WHERE used = 1": 32})
	})
}

// A lock of the WAL index that nobody lets go shows as another error than a busy database.
// It is a fault like that one, at the first statement of every new method.
func TestBusy_LockingProtocolIsAFault(t *testing.T) {
	t.Parallel()
	protocol := errors.New("locking protocol (15)")
	p := onSQLite.migrated(t, options{})
	s := newStores(t, p.handle(t))
	w := seed(t, s, 1)
	was := p.snapshot(t)
	p.w.on(func(_ context.Context, e event) error {
		if e.phase == before && e.kind != rollback {
			return protocol
		}
		return nil
	})
	for _, m := range methods {
		if strings.HasPrefix(m.name, "SessionStore.") || strings.HasPrefix(m.name, "ChallengeStore.") || m.name == "DeleteSubject" {
			result, err := m.call(t.Context(), s, m.outcomes[0].arg(w))
			requireFault(t, m.name, result, err)
			if !errors.Is(err, protocol) {
				t.Errorf("%s = %v, want the error of the database in it", m.name, err)
			}
		}
	}
	swept, err := sqlstore.Sweep(t.Context(), s.on(), t0, 1)
	requireFault(t, "Sweep", swept, err)
	p.w.unhook()
	p.requireUnchanged(t, "a database that answers nothing", was)
}
