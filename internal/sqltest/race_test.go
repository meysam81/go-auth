package sqltest

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// removal deletes everything a subject has here, as the package documentation tells an
// application to: the subject's row first.
func removal(ctx context.Context, h sqlstore.Handle, d db, subject string) error {
	return h.Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
		for _, statement := range []string{
			`INSERT INTO goauth_subjects (subject, rev) VALUES (?, 1) ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1`,
			`DELETE FROM goauth_webauthn_credentials WHERE subject = ?`,
			`DELETE FROM goauth_webauthn_handles WHERE subject = ?`,
		} {
			if _, err := q.ExecContext(ctx, d.marks(statement), subject); err != nil {
				return err
			}
		}
		return nil
	})
}

// methodNamed returns a method of the table, and the call that succeeds.
func methodNamed(t *testing.T, name string) method {
	t.Helper()
	for _, m := range methods {
		if m.name == name {
			return m
		}
	}
	t.Fatalf("no method %s", name)
	return method{}
}

// removalAgainst holds an enrolment before its commit and removes the subject's rows.
// The attack: a passkey that is being enrolled outlives the removal of all of them,
// since a removal does not see a row that is not committed (CWE-362, CWE-613).
func removalAgainst(t *testing.T, d db, enroll method, rules ...*rule) {
	t.Helper()
	pools := d.migratedAll(t, options{}, options{rules: rules}, options{})
	admin, enrolling, removing := pools[0], pools[1], pools[2]
	a := arg{subject: "s", id: []byte{1}, handle: []byte{1}, at: t0}
	s, remover := newStores(t, enrolling.handle(t)), removing.handle(t)
	h := enrolling.w.hold(t)
	enrolled := started(func() error { _, err := enroll.call(t.Context(), s, a); return err })
	h.wait(t)
	removed := started(func() error { return removal(t.Context(), remover, d, "s") })
	blockedBy(t, admin, removing, removed, h)
	h.release()
	if err := errors.Join(enrolled.wait(t), removed.wait(t)); err != nil {
		t.Fatal(err)
	}
	if n := admin.count(t, "goauth_webauthn_credentials") + admin.count(t, "goauth_webauthn_handles"); n != 0 {
		t.Errorf("%d rows of the subject outlived their removal", n)
	}
}

func TestSubjectLock_HoldsBackASetRemoval(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, m := range map[string]string{"Insert": "CredentialStore.Insert", "Ensure": "HandleStore.Ensure"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				removalAgainst(t, d, methodNamed(t, m))
			})
		}
	})
}

// waitsForTheSubject runs a method while another unit holds the subject's row. It must
// wait, and must not wait for a unit that holds another subject's.
func waitsForTheSubject(t *testing.T, m method, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, holding, calling := pools[0], pools[1], pools[2]
	w := seed(t, newStores(t, admin.handle(t)), 1)
	a := m.outcomes[0].arg(w)
	holder, s := holding.handle(t), newStores(t, calling.handle(t))
	h := holding.w.hold(t)
	unit := started(func() error {
		return holder.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
			_, err := q.ExecContext(ctx, onPostgres.marks(lockSubject), a.subject)
			return err
		})
	})
	h.wait(t)
	other := a
	other.subject, other.flow, other.id, other.handle = "somebody", "other", []byte{9}, []byte{9}
	free := started(func() error { _, err := m.call(t.Context(), s, other); return err })
	if err := free.wait(t); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a call for another subject: %v", err)
	}
	call := started(func() error { _, err := m.call(t.Context(), s, a); return err })
	blockedBy(t, admin, calling, call, h)
	h.release()
	if err := errors.Join(unit.wait(t), call.wait(t)); err != nil {
		t.Error(err)
	}
}

func TestSubjectLock_TakenByEveryEnrolmentAndRemoval(t *testing.T) {
	t.Parallel()
	for _, m := range methods {
		if m.unit && strings.HasPrefix(cmp.Or(m.lock, lockSubject), "INSERT INTO goauth_subjects") {
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				waitsForTheSubject(t, m)
			})
		}
	}
}

// oneWinner holds the first of two calls that want one key for two subjects. The
// second waits, and has the key only when the first rolls back.
func oneWinner(t *testing.T, name string) {
	t.Helper()
	each(t, func(t *testing.T, d db) {
		m := methodNamed(t, name)
		for _, commits := range []bool{true, false} {
			t.Run(map[bool]string{true: "committed", false: "rolled back"}[commits], func(t *testing.T) {
				t.Parallel()
				pools := d.migratedAll(t, options{}, options{}, options{})
				admin, first, second := pools[0], pools[1], pools[2]
				one, two := newStores(t, first.handle(t)), newStores(t, second.handle(t))
				h := first.w.hold(t)
				if !commits {
					first.w.on(func(_ context.Context, e event) error {
						if e.kind == commit && e.phase == before {
							return errInjected
						}
						return nil
					})
				}
				holder := started(func() error {
					_, err := m.call(t.Context(), one, arg{subject: "first", id: []byte{1}, handle: []byte{1}, at: t0})
					return err
				})
				h.wait(t)
				waiter := started(func() error {
					_, err := m.call(t.Context(), two, arg{subject: "second", id: []byte{1}, handle: []byte{1}, at: t0})
					return err
				})
				blockedBy(t, admin, second, waiter, h)
				h.release()
				holderErr, waiterErr := holder.wait(t), waiter.wait(t)
				if commits && (holderErr != nil || !errors.Is(waiterErr, store.ErrDuplicate)) {
					t.Errorf("the first commits: (%v, %v), want nil and store.ErrDuplicate", holderErr, waiterErr)
				}
				if !commits && (!errors.Is(holderErr, errInjected) || waiterErr != nil) {
					t.Errorf("the first rolls back: (%v, %v), want its failure and nil", holderErr, waiterErr)
				}
				if n := admin.count(t, "goauth_subjects"); n != 1 {
					t.Errorf("%d subjects have a row, want the winner's alone", n)
				}
			})
		}
	})
}

func TestInsert_OneIDForTwoSubjects(t *testing.T) {
	t.Parallel()
	oneWinner(t, "CredentialStore.Insert")
}

func TestEnsure_OneHandleForTwoSubjects(t *testing.T) {
	t.Parallel()
	oneWinner(t, "HandleStore.Ensure")
}

// An assertion is never applied to a credential that is gone, whichever comes first.
func TestRecordAssertion_RacesDelete(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for _, first := range []string{"delete", "assertion"} {
			t.Run(first+" first", func(t *testing.T) {
				t.Parallel()
				pools := d.migratedAll(t, options{}, options{}, options{})
				admin, holding, calling := pools[0], pools[1], pools[2]
				w := seed(t, newStores(t, admin.handle(t)), 1)
				s := newStores(t, calling.handle(t))
				// Both run inside a transaction, so that a single statement is held too.
				tx, bound := newBound(t, holding, t.Context())
				inTx := newStores(t, bound)
				h := holding.w.hold(t)
				var applied bool
				record := func(s stores) error {
					var err error
					applied, err = s.creds.RecordAssertion(t.Context(), w.held.update())
					return err
				}
				remove := func(s stores) error { return s.creds.Delete(t.Context(), w.held.subject, w.held.id) }
				one, two := remove, record
				if first == "assertion" {
					one, two = record, remove
				}
				holder := started(func() error { return errors.Join(one(inTx), tx.Commit()) })
				h.wait(t)
				waiter := started(func() error { return two(s) })
				blockedBy(t, admin, calling, waiter, h)
				h.release()
				if err := errors.Join(holder.wait(t), waiter.wait(t)); err != nil {
					t.Error(err)
				}
				if applied != (first == "assertion") {
					t.Errorf("the assertion was applied: %v", applied)
				}
				if n := admin.count(t, "goauth_webauthn_credentials WHERE subject = ?", w.held.subject); n != 0 {
					t.Error("the credential is still there")
				}
			})
		}
	})
}

// A write outside the transaction that the same request holds open waits for itself.
// The database sees no deadlock; the deadline ends it, and nothing is left.
func TestUnboundWriteInsideOwnTransaction_EndsAtDeadline(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		t.Run("session", func(t *testing.T) { sessionInsideOwnTransaction(t, d) }) //nolint:paralleltest // its parent is parallel
		t.Run("passkey", func(t *testing.T) {                                      //nolint:paralleltest // its parent is parallel
			p := d.migrated(t, options{conns: 2})
			tx, h := newBound(t, p, t.Context())
			a := arg{subject: "s", id: []byte{1}, handle: []byte{1}, at: t0}
			if err := newStores(t, h).creds.Insert(t.Context(), a.credential()); err != nil {
				t.Fatal(err)
			}
			s := newStores(t, p.handle(t))
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			call := started(func() error {
				got, err := s.handles.Ensure(ctx, a.subject, a.handle)
				requireFault(t, "Ensure beside the open transaction", got, err)
				return err
			})
			if err := call.wait(t); ctx.Err() == nil {
				t.Errorf("Ensure returned %v before its deadline", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if creds, handles := p.count(t, "goauth_webauthn_credentials"), p.count(t, "goauth_webauthn_handles"); creds != 1 || handles != 0 {
				t.Errorf("%d credentials and %d handles, want the transaction's one and none", creds, handles)
			}
			if _, err := s.handles.Ensure(t.Context(), a.subject, a.handle); err != nil {
				t.Errorf("Ensure after the commit: %v", err)
			}
		})
	})
}

// Under a serializable default, units that did not name their isolation level would
// fail with a serialization error as soon as two of them met.
func TestUnit_ServerDefaultSerializable(t *testing.T) {
	t.Parallel()
	p := onPostgres.migrated(t, options{conns: suitePool, params: map[string]string{"default_transaction_isolation": "serializable"}})
	s := newStores(t, p.handle(t))
	for _, name := range []string{"HandleStore.Ensure", "CredentialStore.Insert"} {
		m := methodNamed(t, name)
		if errs := together(32, func(i int) error {
			_, err := m.call(t.Context(), s, arg{subject: "s", id: []byte{1, byte(i)}, handle: []byte{1, byte(i)}, at: t0})
			return err
		}); errs != nil {
			t.Errorf("32 calls of %s at once: %v", name, errs)
		}
	}
	if handles, creds := p.count(t, "goauth_webauthn_handles"), p.count(t, "goauth_webauthn_credentials"); handles != 1 || creds != 32 {
		t.Errorf("%d handles and %d credentials, want 1 and 32", handles, creds)
	}
}

// A method of one statement has no unit that names a level. Under a stricter default, one
// that waited for another's write fails, and that is a fault: neither the flow nor the
// answer "not found".
func TestStatement_ServerDefaultRepeatableRead(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"repeatable read", "serializable"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			pools := onPostgres.migratedAll(t, options{}, options{}, options{params: map[string]string{"default_transaction_isolation": level}})
			admin, holding, taking := pools[0], pools[1], pools[2]
			w := seed(t, newStores(t, admin.handle(t)), 1)
			holder, s := holding.handle(t), newStores(t, taking.handle(t))
			h := holding.w.hold(t)
			unit := started(func() error {
				return holder.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
					_, err := q.ExecContext(ctx, `UPDATE goauth_flows SET kind = kind WHERE id = $1`, w.held.flow)
					return err
				})
			})
			h.wait(t)
			call := started(func() error {
				got, err := s.flows.Take(t.Context(), w.held.flow, "k", t0)
				requireFault(t, "Take of a row that changed meanwhile", got, err)
				return err
			})
			blockedBy(t, admin, taking, call, h)
			h.release()
			if err := unit.wait(t); err != nil {
				t.Fatal(err)
			}
			if refused, ok := errors.AsType[*pgconn.PgError](call.wait(t)); !ok || refused.Code != "40001" { // serialization_failure
				t.Errorf("Take = %v, want a serialization failure", refused)
			}
			if _, err := s.flows.Take(t.Context(), w.held.flow, "k", t0); err != nil {
				t.Errorf("Take again = %v, want the flow, which the failed call left", err)
			}
		})
	}
}

// together makes n calls at the same moment and joins their errors.
func together(n int, call func(i int) error) error {
	start := make(chan struct{})
	calls := make([]*running, n)
	for i := range calls {
		calls[i] = started(func() error { <-start; return call(i) })
	}
	close(start)
	errs := make([]error, n)
	for i, c := range calls {
		errs[i] = <-c.done
	}
	return errors.Join(errs...)
}
