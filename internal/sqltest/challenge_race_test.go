package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// The calls of the races below, on challenges of the subject of racer.

func createIn(r challenge.Record) func(ctx context.Context, h sqlstore.Handle, s stores) error {
	return func(ctx context.Context, _ sqlstore.Handle, s stores) error { return s.challenges.Create(ctx, r, t0) }
}

func move(from challenge.Record, to challenge.Class) func(ctx context.Context, h sqlstore.Handle, s stores) error {
	return func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		return applied(s.challenges.Advance(ctx, movedTo(to, &from), t0))
	}
}

func discard(ctx context.Context, _ sqlstore.Handle, s stores) error {
	return s.challenges.Discard(ctx, racer().subject, t0)
}

// stored writes challenges before a race begins.
func stored(records ...challenge.Record) func(t *testing.T, s stores) {
	return func(t *testing.T, s stores) { t.Helper(); createAll(t, s, records...) }
}

// oneOpen fails unless one of the digests is that of an open challenge, and the slot holds
// one record.
func oneOpen(t *testing.T, admin *pool, want keyring.Digest, dead ...keyring.Digest) {
	t.Helper()
	s := newStores(t, admin.handle(t))
	if !challenged(t, s, want) {
		t.Error("the challenge that came last is not open")
	}
	for _, d := range dead {
		if challenged(t, s, d) {
			t.Error("a challenge that was replaced is open")
		}
	}
	admin.requireRows(t, "one slot", map[string]int{"goauth_challenges WHERE class = 4": 1})
}

// Two sign-ins of one subject each spend a recovery code, and both move into the one slot
// of a recovery. Without the subject's lock the second ends in a unique violation.
func twoIntoOneSlot(t *testing.T, first, second challenge.Record, rules ...*rule) {
	t.Helper()
	each(t, func(t *testing.T, d db) { twoIntoOneSlotOn(t, d, first, second, rules...) })
}

func twoIntoOneSlotOn(t *testing.T, d db, first, second challenge.Record, rules ...*rule) {
	t.Helper()
	admin := pair{prepare: stored(first, second), first: move(first, challenge.Recovery), second: move(second, challenge.Recovery)}.succeed(t, d, rules...)
	oneOpen(t, admin, movedTo(challenge.Recovery, &second).Next, first.Token, second.Token, movedTo(challenge.Recovery, &first).Next)
}

func TestAdvanceRacedIntoOneSlot(t *testing.T) {
	t.Parallel()
	a, b := slotted(challenge.SignIn, 1), slotted(challenge.FederatedSignIn, 2)
	for name, order := range map[string][2]challenge.Record{"one first": {a, b}, "the other first": {b, a}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			twoIntoOneSlot(t, order[0], order[1])
		})
	}
}

// createThenMove holds the Create of a slot, and moves another challenge into it. held
// says whether the slot holds a record before.
func createThenMove(t *testing.T, d db, held bool, rules ...*rule) {
	t.Helper()
	moving, fresh, older := slotted(challenge.SignIn, 1), slotted(challenge.Recovery, 2), slotted(challenge.Recovery, 3)
	before := []challenge.Record{moving}
	if held {
		before = append(before, older)
	}
	admin := pair{prepare: stored(before...), first: createIn(fresh), second: move(moving, challenge.Recovery)}.succeed(t, d, rules...)
	oneOpen(t, admin, movedTo(challenge.Recovery, &moving).Next, fresh.Token, older.Token, moving.Token)
}

func moveThenCreate(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	moving, fresh := slotted(challenge.SignIn, 1), slotted(challenge.Recovery, 2)
	admin := pair{prepare: stored(moving), first: move(moving, challenge.Recovery), second: createIn(fresh)}.succeed(t, d, rules...)
	oneOpen(t, admin, fresh.Token, moving.Token, movedTo(challenge.Recovery, &moving).Next)
}

func TestAdvance_RacesCreate(t *testing.T) {
	t.Parallel()
	inOrders(t, map[string]func(t *testing.T, d db){
		"create first": func(t *testing.T, d db) { createThenMove(t, d, true) },
		"move first":   func(t *testing.T, d db) { moveThenCreate(t, d) },
	})
}

// Over a held slot the insert waits for the row, so only an empty one shows that the lock
// is needed. Measured on PostgreSQL 17.12.
func TestChallengeStore_CreateRacedByAMoveIntoItsSlot(t *testing.T) {
	t.Parallel()
	createThenMove(t, onPostgres, false)
}

// The attack: a challenge that is being opened outlives the change of password that was
// to end every one of them (CWE-362, CWE-613).
func discardAfterCreate(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	admin := pair{first: createIn(slotted(challenge.SignIn, 1)), second: discard}.succeed(t, d, rules...)
	admin.requireRows(t, "after a discard", map[string]int{"goauth_challenges": 0})
}

func TestChallengeStore_DiscardRacesCreate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { discardAfterCreate(t, d) })
}

// takesTheSubject are calls that take the subject's row, each on the store of a
// transaction.
var takesTheSubject = map[string]func(ctx context.Context, h sqlstore.Handle, s stores) error{
	"Discard": discard,
	"RevokeSubject": func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		_, err := s.sessions.RevokeSubject(ctx, racer().subject, "", t0)
		return err
	},
	"Purge":         purge,
	"DeleteSubject": eraseRacer,
	"Insert": func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		return s.creds.Insert(ctx, racer().credential())
	},
}

// completing is a transaction that ends a challenge, and a Create for the slot of that
// challenge beside it.
type completing struct {
	admin     *pool
	tx        *sql.Tx
	bound     stores
	h         *held
	unbound   stores
	creating  *pool
	old, open challenge.Record
	created   *running
}

func newCompleting(t *testing.T) *completing {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	c := &completing{admin: pools[0], creating: pools[2], old: slotted(challenge.SignIn, 1), open: slotted(challenge.SignIn, 2)}
	createAll(t, newStores(t, c.admin.handle(t)), c.old)
	c.tx, c.bound, c.h = openTx(t, pools[1])
	c.unbound = newStores(t, c.creating.handle(t))
	return c
}

func (c *completing) consume(t *testing.T) {
	t.Helper()
	if ok, err := c.bound.challenges.Consume(t.Context(), c.old.ID, c.old.Token, nil, t0); err != nil || !ok {
		t.Fatalf("Consume = (%v, %v)", ok, err)
	}
}

// create returns once the Create waits for the transaction.
func (c *completing) create(t *testing.T) {
	t.Helper()
	c.created = started(func() error { return c.unbound.challenges.Create(t.Context(), c.open, t0) })
	blockedBy(t, c.admin, c.creating, c.created, c.h)
}

// Consume knows no subject and takes no lock for one, so a transaction that ends a
// challenge and then takes the subject's row takes a record before the subject. Beside a
// Create the database ends one of the two, with nothing kept of it, and it can be made
// again.
func TestChallengeStore_CompletedThenDiscardedUnitFailsClosed(t *testing.T) {
	t.Parallel()
	for name, call := range takesTheSubject {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, ctx := newCompleting(t), t.Context()
			c.consume(t)
			c.create(t)
			callErr := call(ctx, c.bound.on(), c.bound)
			end := c.tx.Commit
			if callErr != nil {
				end = c.tx.Rollback
			}
			if err := end(); err != nil {
				t.Fatal(err)
			}
			createErr := c.created.wait(t)
			if (callErr == nil) == (createErr == nil) {
				t.Fatalf("%s = %v and Create = %v, want the database to end one of them", name, callErr, createErr)
			}
			all := newStores(t, c.admin.handle(t))
			if callErr != nil {
				requireFault(t, name, nil, callErr)
				// Its Consume went with it, and the Create replaced the record.
				if sqlState(callErr) != deadlockDetected || !challenged(t, all, c.open.Token) {
					t.Errorf("%s = %v, want a deadlock, and the new challenge open", name, callErr)
				}
				if err := call(ctx, c.unbound.on(), c.unbound); err != nil {
					t.Errorf("%s again = %v", name, err)
				}
				return
			}
			requireFault(t, "Create", nil, createErr)
			if sqlState(createErr) != deadlockDetected {
				t.Errorf("Create = %v, want a deadlock", createErr)
			}
			c.admin.requireRows(t, "the unit that went on", map[string]int{"goauth_challenges": 0})
			if err := c.unbound.challenges.Create(ctx, c.open, t0); err != nil || !challenged(t, all, c.open.Token) {
				t.Errorf("Create again = %v, want the challenge open", err)
			}
		})
	}
}

// The order that the package documentation gives. Once the transaction has the subject's
// row, Consume and what deletes the other challenges may follow: the Create waits for the
// whole of it.
func TestChallengeStore_SubjectLockedThenCompletedNeverDeadlocks(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{"RevokeSubject", "Discard"}, {"Purge", "DeleteSubject"}, {"Insert", "RevokeSubject"}} {
		t.Run(order[0]+" Consume "+order[1], func(t *testing.T) {
			t.Parallel()
			c, ctx := newCompleting(t), t.Context()
			if err := takesTheSubject[order[0]](ctx, c.bound.on(), c.bound); err != nil {
				t.Fatal(err)
			}
			c.create(t)
			c.consume(t)
			if err := takesTheSubject[order[1]](ctx, c.bound.on(), c.bound); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(c.tx.Commit(), c.created.wait(t)); err != nil {
				t.Fatal(err)
			}
			if all := newStores(t, c.admin.handle(t)); challenged(t, all, c.old.Token) || !challenged(t, all, c.open.Token) {
				t.Error("want the old challenge gone and the new one open")
			}
		})
	}
}

// What deletes the challenge cannot come first: Consume then ends nothing, and what the
// challenge was to allow must not happen.
func TestChallengeStore_NothingIsLeftToConsumeAfterADiscard(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p, old := d.migrated(t, options{conns: 2}), slotted(challenge.SignIn, 1)
		createAll(t, newStores(t, p.handle(t)), old)
		for _, name := range []string{"Discard", "DeleteSubject"} {
			tx, bound, _ := openTx(t, p)
			if err := takesTheSubject[name](t.Context(), bound.on(), bound); err != nil {
				t.Fatal(err)
			}
			if ok, err := bound.challenges.Consume(t.Context(), old.ID, old.Token, nil, t0); ok || err != nil {
				t.Errorf("Consume after %s = (%v, %v), want false", name, ok, err)
			}
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// The statements of a store of recovery codes, as the contract of package recovery states
// them, stand in for its methods.
const (
	putRecoverySheet = `INSERT INTO goauth_recovery_sheets (subject, id, created_at) VALUES (?, 'sheet', 1) ` +
		`ON CONFLICT (subject) DO UPDATE SET id = excluded.id, created_at = excluded.created_at`
	putRecoveryCode    = `INSERT INTO goauth_recovery_codes (subject, digest) VALUES (?, '\x01')`
	lockRecoverySheet  = `UPDATE goauth_recovery_sheets SET id = id WHERE subject = ? RETURNING id, created_at`
	useRecoveryCode    = `UPDATE goauth_recovery_codes SET used_at = 1 WHERE subject = ? AND used_at IS NULL`
	dropRecoveryCodes  = `DELETE FROM goauth_recovery_codes WHERE subject = ?`
	dropRecoverySheets = `DELETE FROM goauth_recovery_sheets WHERE subject = ?`
)

// inUnit runs statements about one subject as one unit.
func inUnit(ctx context.Context, h sqlstore.Handle, subject string, statements ...string) error {
	return h.Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
		for _, text := range statements {
			if _, err := q.ExecContext(ctx, db{dialect: h.Dialect()}.marks(text), subject); err != nil {
				return fmt.Errorf("%.40s: %w", text, err)
			}
		}
		return nil
	})
}

// spendAndAdvance is the first step of a recovery: the code is spent and the sign-in moves
// into the slot of recoveries, in one transaction.
func spendAndAdvance(from challenge.Record) func(ctx context.Context, h sqlstore.Handle, s stores) error {
	return func(ctx context.Context, h sqlstore.Handle, s stores) error {
		return errors.Join(inUnit(ctx, h, from.Subject, lockSubject, lockRecoverySheet, useRecoveryCode), move(from, challenge.Recovery)(ctx, h, s))
	}
}

func withSheet(records ...challenge.Record) func(t *testing.T, s stores) {
	return func(t *testing.T, s stores) {
		t.Helper()
		createAll(t, s, records...)
		if err := inUnit(t.Context(), s.on(), racer().subject, lockSubject, putRecoverySheet, putRecoveryCode); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChallengeStore_RecoverySpendAndAdvance_NoDeadlock(t *testing.T) {
	t.Parallel()
	a, b := slotted(challenge.SignIn, 1), slotted(challenge.FederatedSignIn, 2)
	// The second begins a transaction of its own too, and so both are bound.
	admin := pair{prepare: withSheet(a, b), inTx: true, first: spendAndAdvance(a), second: func(ctx context.Context, h sqlstore.Handle, _ stores) error {
		return inTransaction(ctx, h, spendAndAdvance(b))
	}}.succeed(t, onPostgres)
	oneOpen(t, admin, movedTo(challenge.Recovery, &b).Next, a.Token, b.Token, movedTo(challenge.Recovery, &a).Next)
}

// inTransaction runs a call bound to a transaction of its own on the database of h.
func inTransaction(ctx context.Context, h sqlstore.Handle, call func(ctx context.Context, h sqlstore.Handle, s stores) error) error {
	base, ok := h.Querier().(interface {
		BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
	})
	if !ok {
		return errors.New("the handle is not on a database")
	}
	tx, err := base.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	bound, err := sqlstore.NewTx(tx, h.Dialect())
	if err != nil {
		return errors.Join(err, tx.Rollback())
	}
	challenges, err := sqlstore.NewChallengeStore(bound)
	if err == nil {
		err = call(ctx, bound, stores{challenges: challenges})
	}
	if err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// The same transaction beside every other writer of a sheet. Each takes the subject first
// and then the sheet, so none waits for what the other one holds.
func TestRecoverySpend_WithAdvanceNeverDeadlocks_Advance(t *testing.T) {
	t.Parallel()
	for name, other := range map[string]func(ctx context.Context, h sqlstore.Handle, s stores) error{
		"Replace": func(ctx context.Context, h sqlstore.Handle, _ stores) error {
			return inUnit(ctx, h, racer().subject, lockSubject, putRecoverySheet, dropRecoveryCodes, putRecoveryCode)
		},
		"Delete": func(ctx context.Context, h sqlstore.Handle, _ stores) error {
			return inUnit(ctx, h, racer().subject, lockSubject, lockRecoverySheet, dropRecoveryCodes, dropRecoverySheets)
		},
		"DeleteSubject": func(ctx context.Context, h sqlstore.Handle, _ stores) error {
			return sqlstore.DeleteSubject(ctx, h, racer().subject)
		},
	} {
		for order, flipped := range map[string]bool{"held": false, "waiting": true} {
			t.Run(name+" "+order, func(t *testing.T) {
				t.Parallel()
				a := slotted(challenge.SignIn, 1)
				p := pair{prepare: withSheet(a), inTx: true, first: spendAndAdvance(a), second: other}
				if flipped {
					p.inTx, p.first = false, other
					p.second = func(ctx context.Context, h sqlstore.Handle, _ stores) error {
						err := inTransaction(ctx, h, spendAndAdvance(a))
						if name == "DeleteSubject" && errors.Is(err, errNotApplied) {
							return nil // the challenge is gone with everything else
						}
						return err
					}
				}
				p.succeed(t, onPostgres)
			})
		}
	}
}

// Under a serializable default, units that did not name their level would fail as soon as
// two attempts met. One counter is the cap of 32 challenges.
func spendOneCounter(t *testing.T, rules ...*rule) {
	t.Helper()
	p := onPostgres.migrated(t, options{conns: suitePool, rules: rules, params: map[string]string{"default_transaction_isolation": "serializable"}})
	s := newStores(t, p.handle(t))
	records := make([]challenge.Record, 32)
	for i := range records {
		records[i] = arg{subject: "s", flow: fmt.Sprintf("f%d", i), id: []byte{1, byte(i)}}.challenge()
	}
	createAll(t, s, records...)
	const limit = 10
	outcomes := make([]challenge.Outcome, len(records))
	if err := together(len(records), func(i int) error {
		got, err := s.challenges.Spend(t.Context(), challenge.SpendRequest{
			ID: records[i].ID, Token: records[i].Token, PerChallenge: 5,
			Charges: []challenge.Charge{{Counter: challenge.Counter{Subject: "s", Class: challenge.StepUp}, Limit: limit, Window: time.Hour}},
		}, t0)
		outcomes[i] = got.Outcome
		return err
	}); err != nil {
		t.Errorf("32 attempts at once: %v", err)
	}
	n := map[challenge.Outcome]int{}
	for _, outcome := range outcomes {
		n[outcome]++
	}
	if n[challenge.OutcomeSpent] != limit || n[challenge.OutcomeLocked] != len(records)-limit {
		t.Errorf("the outcomes of 32 attempts are %v, want %d spent and the others locked", n, limit)
	}
	p.requireRows(t, "32 attempts on one counter", map[string]int{"goauth_challenges WHERE attempts = 1": limit})
}

func TestChallengeUnits_ServerDefaultSerializable(t *testing.T) {
	t.Parallel()
	spendOneCounter(t)
}
