package sqltest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

func eraseRacer(ctx context.Context, h sqlstore.Handle, _ stores) error {
	return sqlstore.DeleteSubject(ctx, h, racer().subject)
}

// nothingOfRacer fails when a credential of the subject outlived the removal.
func nothingOfRacer(t *testing.T, admin *pool) {
	t.Helper()
	for table, n := range admin.credentialsOf(t, racer().subject) {
		if n != 0 {
			t.Errorf("%d rows of %s outlived the removal of the subject", n, table)
		}
	}
}

// enrolments are the calls that add a credential under a subject, and what they need. For
// authenticators and recovery codes the statements of their contract stand in for a store.
var enrolments = map[string]pair{
	"insert": {first: func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		return s.creds.Insert(ctx, racer().credential())
	}},
	"ensure": {first: func(ctx context.Context, _ sqlstore.Handle, s stores) error {
		_, err := s.handles.Ensure(ctx, racer().subject, racer().handle)
		return err
	}},
	"challenge": {first: createIn(slotted(challenge.SignIn, 1))},
	"totp enable": {
		prepare: func(t *testing.T, s stores) {
			t.Helper()
			if err := inUnit(t.Context(), s.on(), racer().subject, lockSubject, `INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at) SELECT ?, 1, 'a', payload, 1, 0, 0, 1 FROM goauth_flows`); err != nil {
				t.Fatal(err)
			}
		},
		first: func(ctx context.Context, h sqlstore.Handle, _ stores) error {
			return inUnit(ctx, h, racer().subject, lockSubject,
				`INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at) SELECT subject, 2, id, secret, 2, 7, 0, created_at FROM goauth_totp WHERE subject = ? AND slot = 1`,
				`DELETE FROM goauth_totp WHERE subject = ? AND slot = 1`)
		},
	},
	"recovery replace": {first: func(ctx context.Context, h sqlstore.Handle, _ stores) error {
		return inUnit(ctx, h, racer().subject, lockSubject, putRecoverySheet, dropRecoveryCodes,
			`INSERT INTO goauth_recovery_codes (subject, digest) SELECT ?, payload FROM goauth_flows`)
	}},
}

// oneFlow gives the statements above bytes to store, in either database's spelling.
func oneFlow(then func(t *testing.T, s stores)) func(t *testing.T, s stores) {
	return func(t *testing.T, s stores) {
		t.Helper()
		if err := s.flows.Put(t.Context(), "bytes", store.Flow{Kind: "k", Payload: []byte{1}, ExpiresAt: t0.Add(time.Hour)}, t0); err != nil {
			t.Fatal(err)
		}
		if then != nil {
			then(t, s)
		}
	}
}

// eraseAfter holds an enrolment before its commit and deletes the subject.
func eraseAfter(t *testing.T, d db, enrolment string, rules ...*rule) {
	t.Helper()
	p := enrolments[enrolment]
	p.prepare, p.second = oneFlow(p.prepare), eraseRacer
	nothingOfRacer(t, p.succeed(t, d, rules...))
}

// The attack: a factor that is being enrolled outlives the deletion of its account
// (CWE-362, CWE-613).
func TestCredentialRemoval_RacesEnrolment_DeleteSubject(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name := range enrolments {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				eraseAfter(t, d, name)
			})
		}
		t.Run("discard", func(t *testing.T) {
			t.Parallel()
			discardAfterCreate(t, d)
		})
	})
}

func TestDeleteSubject_RacesDeleteSubject(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		nothingOfRacer(t, pair{seeded: true, first: eraseRacer, second: eraseRacer}.succeed(t, d))
	})
}

// The attack: the owner deletes the account while somebody signs in to it.
func TestErasure_RacesASignIn(t *testing.T) {
	t.Parallel()
	erase := func(ctx context.Context, h sqlstore.Handle, s stores) error {
		return eraseAll(ctx, h, s.sessions, racer().subject)
	}
	inOrders(t, map[string]func(t *testing.T, d db){
		"erasure first": func(t *testing.T, d db) {
			m, a := sessionManager(t), newSessionAccount()
			admin, first, second := pair{seeded: true, inTx: true, first: erase, second: func(ctx context.Context, _ sqlstore.Handle, s stores) error {
				issued, err := signIn(ctx, m, s.sessions, a, racer().subject, t0)
				if err == nil || issued.Session.Family != "" {
					return errors.New("a sign-in to an account that is being deleted succeeded")
				}
				if !errors.Is(err, session.ErrRefused) && !errors.Is(err, session.ErrPurged) {
					return err
				}
				return nil
			}}.run(t, d)
			if err := errors.Join(first, second); err != nil {
				t.Error(err)
			}
			admin.erasedWhole(t, racer().subject, racer().family())
		},
		"sign-in first": func(t *testing.T, d db) {
			admin := pair{seeded: true, first: create, second: func(ctx context.Context, h sqlstore.Handle, _ stores) error {
				return inTransaction(ctx, h, func(ctx context.Context, h sqlstore.Handle, _ stores) error {
					s, err := sqlstore.NewSessionStore(h)
					if err != nil {
						return err
					}
					return eraseAll(ctx, h, s, racer().subject)
				})
			}}.succeed(t, d)
			admin.erasedWhole(t, racer().subject, "fam-new")
		},
	})
}

// What the contract of the package names as left over: a charge of two counters takes no
// lock for the subject. The database may end one of the two, and a counter that is left
// only restricts.
func TestDeleteSubject_BesideATwoCounterCharge(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	admin, charging, erasing := pools[0], pools[1], pools[2]
	charges := make([]challenge.Charge, 2)
	for i, session := range []string{"b", "a"} {
		charges[i] = challenge.Charge{Counter: challenge.Counter{Subject: "s", Class: challenge.StepUp, Session: session}, Limit: 9, Window: time.Hour}
	}
	s, h := newStores(t, charging.handle(t)), erasing.handle(t)
	if _, err := newStores(t, admin.handle(t)).challenges.Charge(t.Context(), charges, t0); err != nil {
		t.Fatal(err)
	}
	// The erasure runs once the charge holds the first counter, and is waited for until it
	// wants what the charge has.
	var erased *running
	seen := 0
	holder := &held{}
	charging.w.on(func(_ context.Context, e event) error {
		if e.phase == before && squeeze(e.text) == onPostgres.marks(takeOne.asked()) {
			seen++
			if seen == 2 {
				holder.pid = e.pid
				//nolint:contextcheck // the context of the other call is that of the test
				erased = started(func() error { return sqlstore.DeleteSubject(t.Context(), h, "s") })
				blockedBy(t, admin, erasing, erased, holder) //nolint:contextcheck // see above
			}
		}
		return nil
	})
	got, chargeErr := s.challenges.Charge(t.Context(), charges, t0)
	if erased == nil {
		t.Fatalf("%s: a charge of two counters took %d", noOverlap, seen)
	}
	eraseErr := erased.wait(t)
	if chargeErr != nil && eraseErr != nil {
		t.Fatalf("Charge = %v and DeleteSubject = %v, want at most one to end in an error", chargeErr, eraseErr)
	}
	for name, err := range map[string]error{"Charge": chargeErr, "DeleteSubject": eraseErr} {
		if err != nil {
			requireFault(t, name, nil, err)
			if sqlState(err) != deadlockDetected {
				t.Errorf("%s = %v, want nil or a deadlock", name, err)
			}
		}
	}
	if chargeErr == nil && got.Outcome != challenge.OutcomeSpent {
		t.Errorf("Charge = %+v, want spent", got)
	}
	if n := admin.count(t, "goauth_challenge_counters WHERE used < 1"); n != 0 {
		t.Errorf("%d counters are left that allow more than a new one does", n)
	}
	if err := sqlstore.DeleteSubject(t.Context(), h, "s"); err != nil {
		t.Errorf("DeleteSubject again = %v", err)
	}
	admin.requireRows(t, "after a deletion that nothing raced", map[string]int{"goauth_challenge_counters": 0})
}
