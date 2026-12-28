package sqltest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	challengeColumns = `id, token, subject, class, action, session, stage, methods, proofs, since, facts, attempts, created_at, expires_at, hard_expires_at`

	putChallenge stated = `INSERT INTO goauth_challenges (` + challengeColumns + `) VALUES (:id, :token, :subject, :class, :action, :session, :stage, ` +
		`:methods, :proofs, :since, :facts, :attempts, :created_at, :expires_at, :hard_expires_at) ON CONFLICT (subject, class, session) DO UPDATE SET ` +
		`id = excluded.id, token = excluded.token, action = excluded.action, stage = excluded.stage, methods = excluded.methods, proofs = excluded.proofs, ` +
		`since = excluded.since, facts = excluded.facts, attempts = excluded.attempts, created_at = excluded.created_at, expires_at = excluded.expires_at, ` +
		`hard_expires_at = excluded.hard_expires_at`
	challengeByDigest stated = `SELECT ` + challengeColumns + ` FROM goauth_challenges WHERE token IN (:first, :second) AND expires_at > :now`
	spendAttempt      stated = `UPDATE goauth_challenges SET attempts = attempts + 1 WHERE id = :id AND token = :token AND expires_at > :now AND attempts < :limit ` +
		`RETURNING ` + challengeColumns
	takeOne stated = `INSERT INTO goauth_challenge_counters (subject, class, session, used, window_ends) VALUES (:subject, :class, :session, 1, :ends) ` +
		`ON CONFLICT (subject, class, session) DO UPDATE SET ` +
		`used = CASE WHEN goauth_challenge_counters.window_ends <= :now THEN 1 ELSE goauth_challenge_counters.used + 1 END, ` +
		`window_ends = CASE WHEN goauth_challenge_counters.window_ends <= :at THEN excluded.window_ends ELSE goauth_challenge_counters.window_ends END ` +
		`WHERE goauth_challenge_counters.window_ends <= :closed OR goauth_challenge_counters.used < :limit RETURNING window_ends`
	attemptsOf  stated = `SELECT attempts FROM goauth_challenges WHERE id = :id AND token = :token AND expires_at > :now`
	fullCounter stated = `SELECT window_ends FROM goauth_challenge_counters WHERE subject = :subject AND class = :class AND session = :session ` +
		`AND window_ends > :now AND used >= :limit`
	clearSlot stated = `DELETE FROM goauth_challenges WHERE subject = :subject AND class = :class AND session = :session AND id <> :id`
	step      stated = `UPDATE goauth_challenges SET token = :next, class = :class, stage = :stage, methods = :methods, proofs = :proofs, facts = :facts, ` +
		`expires_at = :expires_at, attempts = CASE WHEN :reset = 1 THEN 0 ELSE attempts END WHERE id = :id AND token = :token AND expires_at > :now AND hard_expires_at >= :limit ` +
		`AND subject = :subject AND session = :session`
	giveOne stated = `UPDATE goauth_challenge_counters SET used = used - 1 WHERE subject = :subject AND class = :class AND session = :session ` +
		`AND window_ends = :ends AND used > 0`
	endChallenge stated = `DELETE FROM goauth_challenges WHERE id = :id AND token = :token AND expires_at > :now`
	discardAll   stated = `DELETE FROM goauth_challenges WHERE subject = :subject`
)

// What the challenge store is given, all of it made from an arg.

const (
	challengeLimit  = 5
	challengeWindow = time.Hour
)

func (a arg) challengeID() string         { return "chl-" + a.flow }
func (a arg) handoff() keyring.Digest     { return append(keyring.Digest{0xc1}, a.id...) }
func (a arg) nextHandoff() keyring.Digest { return append(keyring.Digest{0xc2}, a.handle...) }
func (a arg) counter() challenge.Counter {
	return challenge.Counter{Subject: a.subject, Class: challenge.StepUp}
}
func (a arg) receipts() []challenge.Receipt {
	return []challenge.Receipt{{Counter: a.counter(), WindowEnds: t0.Add(challengeWindow)}}
}

func (a arg) charges() []challenge.Charge {
	return []challenge.Charge{{Counter: a.counter(), Limit: challengeLimit, Window: challengeWindow}}
}

func (a arg) challenge() challenge.Record {
	return challenge.Record{
		ID: a.challengeID(), Token: a.handoff(), Subject: a.subject, Class: challenge.StepUp, Action: "act", Session: "ses-" + a.flow,
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{1}}}, Since: "stamp", Facts: []byte{1},
		CreatedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), HardExpiresAt: t0.Add(2 * time.Hour),
	}
}

func (a arg) advance() challenge.Advance {
	id := a.challengeID()
	if a.prev == isUnknown {
		id += "-other"
	}
	return challenge.Advance{
		ID: id, Subject: a.subject, Session: "ses-" + a.flow, Class: challenge.StepUp, Token: a.handoff(), Next: a.nextHandoff(),
		Stage: "next", ExpiresAt: t0.Add(2 * time.Hour), Refund: a.receipts(),
	}
}

func (a arg) attempt() challenge.SpendRequest {
	return challenge.SpendRequest{ID: a.challengeID(), Token: a.handoff(), PerChallenge: challengeLimit, Charges: a.charges()}
}

// seedChallenge gives a subject an open challenge and a counter from which one attempt is
// taken. Those of taken have no attempt left.
func seedChallenge(t *testing.T, s stores, a arg) {
	t.Helper()
	r, taken := a.challenge(), 1
	if a.isTaken() {
		r.Attempts, taken = challengeLimit, challengeLimit
	}
	if err := s.challenges.Create(t.Context(), r, t0); err != nil {
		t.Fatal(err)
	}
	for range taken {
		if got, err := s.challenges.Charge(t.Context(), a.charges(), t0); err != nil || got.Outcome != challenge.OutcomeSpent {
			t.Fatalf("Charge = (%+v, %v)", got, err)
		}
	}
}

func readyChallenge(t *testing.T, s stores, a arg) arg {
	t.Helper()
	a = readyArg(a)
	a.subject = "own-" + a.flow // 32 attempts on one counter would be too many
	seedChallenge(t, s, a)
	return a
}

// isUnknown makes a step name a challenge that is not there, in the slot of one that is.
const isUnknown uint32 = 1

var atomicChallenge = []string{"Charge", "Refund"}

// challengeSuite runs the challenge suite. atomic names the methods that touch the data
// once: Charge and Refund do for the one counter that every scenario gives them, and
// several counters are TestChallengeStore_TwoCountersInOneUnit.
func challengeSuite(d db, atomic []string, f *sessionFault) func(t *testing.T) {
	return func(outer *testing.T) {
		outer.Helper()
		rules := f.broken(outer, d)
		open := func(t *testing.T, between func()) challenge.Store {
			t.Helper()
			if t == outer {
				return newStores(t, idleHandle(t, d)).challenges
			}
			p := f.open(t, d, rules, between)
			s := newStores(t, p.handle(t)).challenges
			if f.challenges == nil {
				return s
			}
			out := f.challenges(s, p)
			if b, ok := out.(*brokenChallenges); ok {
				b.m = f.meeting(outer)
			}
			return out
		}
		challengetest.Suite(challengetest.Harness{
			New:        func(t *testing.T) challenge.Store { return open(t, nil) },
			NewSubject: func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
			Seam:       open,
			Atomic:     atomic,
		})(outer)
	}
}

func TestChallengeStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { challengeSuite(d, atomicChallenge, &sessionFault{})(t) })
}

// readReleasedChallenge reads the challenge and the counter that fillReleased wrote.
func readReleasedChallenge(t *testing.T, h sqlstore.Handle) {
	t.Helper()
	ctx, s, tick := t.Context(), newStores(t, h).challenges, time.Microsecond
	stored := []keyring.Digest{{3}}
	got, err := s.Find(ctx, stored, releasedAt)
	requireSame(t, "the challenge", got, challenge.Record{
		ID: "challenge", Token: stored[0], Subject: "owner", Class: challenge.StepUp, Action: "act", Session: "family", Stage: "stage",
		Methods: []amr.Method{amr.PWD}, Since: "stamp", Facts: []byte{7}, Attempts: 2,
		CreatedAt: releasedAt, ExpiresAt: releasedAt.Add(tick), HardExpiresAt: releasedAt.Add(2 * tick),
	}, err)
	charge := func(limit int) challenge.SpendResult {
		t.Helper()
		c := challenge.Charge{Counter: challenge.Counter{Subject: "owner", Class: challenge.StepUp}, Limit: limit, Window: time.Hour}
		res, chargeErr := s.Charge(ctx, []challenge.Charge{c}, releasedAt)
		if chargeErr != nil {
			t.Fatal(chargeErr)
		}
		return res
	}
	if res := charge(4); res.Outcome != challenge.OutcomeLocked || !res.RetryAt.Equal(releasedAt.Add(tick)) {
		t.Errorf("a counter with 4 attempts at a limit of 4 = %+v, want locked until its window ends", res)
	}
	if res := charge(5); res.Outcome != challenge.OutcomeSpent {
		t.Errorf("a counter with 4 attempts at a limit of 5 = %+v, want spent", res)
	}
}

// slotted is a challenge of one subject that is open in a slot of its own class, with a
// digest of its own.
func slotted(class challenge.Class, n byte) challenge.Record {
	r := arg{subject: racer().subject, flow: fmt.Sprintf("slot-%d", n), id: []byte{8, n}, at: t0}.challenge()
	r.Class, r.Action, r.Session = class, "", ""
	return r
}

// movedTo is the step that takes a challenge into the slot of another class.
func movedTo(class challenge.Class, r *challenge.Record) challenge.Advance {
	return challenge.Advance{
		ID: r.ID, Subject: r.Subject, Session: r.Session, Class: class, Token: r.Token, Next: append(keyring.Digest{0xc3}, r.Token...),
		Methods: r.Methods, Proofs: r.Proofs, ExpiresAt: r.ExpiresAt,
	}
}

func createAll(t *testing.T, s stores, records ...challenge.Record) {
	t.Helper()
	for i := range records {
		if err := s.challenges.Create(t.Context(), records[i], t0); err != nil {
			t.Fatal(err)
		}
	}
}

// challenged reports whether the digest is that of an open challenge.
func challenged(t *testing.T, s stores, d keyring.Digest) bool {
	t.Helper()
	_, err := s.challenges.Find(t.Context(), []keyring.Digest{d}, t0)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func TestChallengeStore_BoundRefusesTheFourWrites(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		// One attempt is left on this one. The attack: a guess that the rollback of a
		// failed request takes back, so that guessing never ends (CWE-307).
		last := slotted(challenge.SignIn, 1)
		last.Attempts = challengeLimit - 1
		createAll(t, s, last)
		was := p.snapshot(t)
		tx, h := newBound(t, p, ctx)
		bound := newStores(t, h)
		p.w.forget()
		for _, name := range []string{"Create", "Spend", "Charge", "Refund"} {
			m := methodNamed(t, "ChallengeStore."+name)
			for _, o := range m.outcomes {
				result, err := m.call(ctx, bound, o.arg(w))
				requireFault(t, name+" in a transaction, "+o.name, result, err)
			}
		}
		guess := challenge.SpendRequest{ID: last.ID, Token: last.Token, PerChallenge: challengeLimit}
		result, err := bound.challenges.Spend(ctx, guess, t0)
		requireFault(t, "the last attempt in a transaction", result, err)
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("a refused write ran %q", ran)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		p.requireUnchanged(t, "the refused writes", was)
		for _, want := range []challenge.Outcome{challenge.OutcomeSpent, challenge.OutcomeExhausted} {
			if got, spendErr := s.challenges.Spend(ctx, guess, t0); spendErr != nil || got.Outcome != want {
				t.Errorf("the last attempt outside of it = (%+v, %v), want outcome %d", got, spendErr, want)
			}
		}
	})
}

// falseAdvance fails unless a step that does not apply leaves the record of the slot it
// would have moved to (CWE-362).
func falseAdvance(t *testing.T, d db, inTx, loose bool) {
	t.Helper()
	p := d.migrated(t, options{conns: 2})
	p.w.loose = func(context.Context) bool { return loose }
	s, ctx := newStores(t, p.handle(t)), t.Context()
	moving, other, expired := slotted(challenge.SignIn, 1), slotted(challenge.Recovery, 2), slotted(challenge.FederatedSignIn, 3)
	expired.ExpiresAt = t0
	victims, inSession := slotted(challenge.Recovery, 4), slotted(challenge.Recovery, 5)
	victims.Subject, inSession.Session = "owner-2", "another session"
	createAll(t, s, moving, other, expired, victims, inSession)
	stale, late, past := movedTo(challenge.Recovery, &moving), movedTo(challenge.Recovery, &moving), movedTo(challenge.Recovery, &expired)
	nobodys := keyring.Digest{0xff}
	stale.Token = nobodys
	late.ExpiresAt = moving.HardExpiresAt.Add(time.Microsecond)
	past.ExpiresAt = expired.HardExpiresAt
	// The slot these name is somebody else's, or nobody's (CWE-639).
	named := func(subject, session string) *challenge.Advance {
		a := movedTo(challenge.Recovery, &moving)
		a.Subject, a.Session = subject, session
		return &a
	}
	was := p.snapshot(t)
	for name, a := range map[string]*challenge.Advance{
		"a stale digest": &stale, "an expired record": &past, "an expiry past the hard limit": &late,
		"another subject": named(victims.Subject, ""), "a subject nobody has seen": named("owner-3", ""),
		"another session": named(moving.Subject, inSession.Session), "a session nobody has seen": named(moving.Subject, "a new one"),
	} {
		caller, end := s, func() error { return nil }
		if inTx {
			tx, h := newBound(t, p, ctx)
			caller, end = newStores(t, h), tx.Commit
		}
		if ok, err := caller.challenges.Advance(ctx, *a, t0); ok || err != nil {
			t.Errorf("%s: Advance = (%v, %v), want false", name, ok, err)
		}
		if err := end(); err != nil {
			t.Fatal(err)
		}
		p.requireUnchanged(t, name, was)
	}
	for i, handed := range []keyring.Digest{moving.Token, other.Token, victims.Token, inSession.Token} {
		if !challenged(t, s, handed) {
			t.Errorf("challenge %d is gone: the one to move, the one in its next slot, those of the subject and the session it named", i)
		}
	}
	if !inTx && !loose {
		if ok, err := s.challenges.Advance(ctx, *named(moving.Subject, moving.Session), t0); !ok || err != nil {
			t.Errorf("the right subject and session: Advance = (%v, %v), want true", ok, err)
		}
	}
}

func TestAdvance_FalseKeepsTheOtherRecord(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, inTx := range map[string]bool{"unbound": false, "bound": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				falseAdvance(t, d, inTx, false)
			})
		}
	})
}

// A false is an answer inside a transaction too: it takes back the savepoint's rows and
// nothing of the caller's.
func TestChallengeStore_FalseAdvanceLeavesTheUnitAsItWas(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		mustExec(t, p, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
		s, ctx := newStores(t, p.handle(t)), t.Context()
		moving, other := slotted(challenge.SignIn, 1), slotted(challenge.Recovery, 2)
		victims, inSession := slotted(challenge.Recovery, 3), slotted(challenge.Recovery, 4)
		victims.Subject, inSession.Session = "owner-2", "another session"
		createAll(t, s, moving, other, victims, inSession)
		tx, h := newBound(t, p, ctx)
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (1)`)
		bound := newStores(t, h)
		nobodys := keyring.Digest{0xff}
		for name, change := range map[string]func(a *challenge.Advance){
			"a stale digest":  func(a *challenge.Advance) { a.Token = nobodys },
			"another subject": func(a *challenge.Advance) { a.Subject = victims.Subject },
			"another session": func(a *challenge.Advance) { a.Session = inSession.Session },
		} {
			a := movedTo(challenge.Recovery, &moving)
			change(&a)
			if ok, err := bound.challenges.Advance(ctx, a, t0); ok || err != nil {
				t.Fatalf("%s: Advance = (%v, %v), want false", name, ok, err)
			}
			if !challenged(t, bound, other.Token) || !challenged(t, bound, victims.Token) || !challenged(t, bound, inSession.Token) {
				t.Errorf("%s: inside the transaction another challenge is gone", name)
			}
		}
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (2)`)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if n := p.count(t, "notes"); n != 2 || !challenged(t, s, other.Token) || !challenged(t, s, moving.Token) {
			t.Errorf("%d of the caller's two rows are kept, and the two challenges are open: %v, %v", n, challenged(t, s, other.Token), challenged(t, s, moving.Token))
		}
		if !challenged(t, s, victims.Token) || !challenged(t, s, inSession.Token) {
			t.Error("a challenge of the subject or the session that was named is gone")
		}
	})
}

// The end of a sign-in commits with what it allows, or not at all.
func TestChallengeStore_ConsumeRollsBackWithTheAction(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		a := seed(t, s, 1).held
		was := p.snapshot(t)
		for _, commits := range []bool{false, true} {
			tx, h := newBound(t, p, ctx)
			if ok, err := newStores(t, h).challenges.Consume(ctx, a.challengeID(), a.handoff(), a.receipts(), t0); err != nil || !ok {
				t.Fatalf("Consume = (%v, %v)", ok, err)
			}
			end := tx.Rollback
			if commits {
				end = tx.Commit
			}
			if err := end(); err != nil {
				t.Fatal(err)
			}
			if !commits {
				p.requireUnchanged(t, "an action that was rolled back", was)
			}
		}
		if challenged(t, s, a.handoff()) {
			t.Error("the challenge is open after the commit")
		}
		if n := p.count(t, "goauth_challenge_counters WHERE subject = ? AND used = 0", a.subject); n != 1 {
			t.Error("the attempt was not given back with the commit")
		}
	})
}

// A counter that was full can be free again by the time it is read: the answer is then
// refused, without an end that nobody can name, and nothing is taken.
func TestChallengeStore_FreedCounterIsRefused(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for _, name := range []string{"Spend", "Charge"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pools := d.migratedAll(t, options{}, options{})
				s, other, ctx := newStores(t, pools[0].handle(t)), newStores(t, pools[1].handle(t)), t.Context()
				w := seed(t, s, 1)
				a := strangers(w) // the open challenge of held, on the full counter of taken
				var once sync.Once
				pools[0].w.on(func(_ context.Context, e event) error {
					var err error
					if e.phase == after && e.kind == rollback {
						once.Do(func() { err = other.challenges.Refund(ctx, w.taken.receipts(), t0) })
					}
					return err
				})
				result, err := methodNamed(t, "ChallengeStore."+name).call(ctx, s, a)
				requireSame(t, "a counter that was freed", result, challenge.SpendResult{Outcome: challenge.OutcomeRefused}, err)
				pools[1].requireRows(t, "a counter that was freed", map[string]int{
					fmt.Sprintf("goauth_challenge_counters WHERE subject = '%s' AND used = %d", w.taken.subject, challengeLimit-1): 1,
					fmt.Sprintf("goauth_challenges WHERE id = '%s' AND attempts = 0", w.held.challengeID()):                        1,
				})
			})
		}
	})
}

// Every scenario of the suite gives Charge and Refund one counter. Of two, the second is
// taken in a statement of its own, and a competitor comes before it.
func TestChallengeStore_TwoCountersInOneUnit(t *testing.T) {
	t.Parallel()
	const limit = 2
	of := func(session string) challenge.Counter {
		return challenge.Counter{Subject: "s", Class: challenge.StepUp, Session: session}
	}
	charge := func(sessions ...string) []challenge.Charge {
		list := make([]challenge.Charge, len(sessions))
		for i, session := range sessions {
			list[i] = challenge.Charge{Counter: of(session), Limit: limit, Window: time.Hour}
		}
		return list
	}
	r := arg{subject: "s", flow: "f", id: []byte{1}}.challenge()
	take := func(s stores, sessions ...string) (challenge.SpendResult, error) {
		return s.challenges.Charge(context.Background(), charge(sessions...), t0)
	}
	spend := func(s stores, sessions ...string) (challenge.SpendResult, error) {
		return s.challenges.Spend(context.Background(), challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: 5, Charges: charge(sessions...)}, t0)
	}
	each(t, func(t *testing.T, d db) {
		// beside runs call, and rival before the second statement about a counter. On
		// SQLite the rival waits for the unit, and on PostgreSQL it is over before.
		beside := func(t *testing.T, statement stated, call func(s stores) error, rival func(s stores) error) *pool {
			t.Helper()
			pools := d.migratedAll(t, options{}, options{})
			s, other := newStores(t, pools[0].handle(t)), newStores(t, pools[1].handle(t))
			createAll(t, s, r)
			for _, session := range []string{"first", "second"} {
				if got, err := take(s, session); err != nil || got.Outcome != challenge.OutcomeSpent {
					t.Fatalf("Charge = (%+v, %v)", got, err)
				}
			}
			seen, competitor := 0, (*running)(nil)
			pools[0].w.on(func(_ context.Context, e event) error {
				if e.phase != before || squeeze(e.text) != d.marks(statement.asked()) {
					return nil
				}
				seen++
				if seen == 2 {
					competitor = started(func() error { return rival(other) })
					if d.dialect == sqlstore.Postgres {
						return competitor.wait(t)
					}
				}
				return nil
			})
			if err := call(s); err != nil {
				t.Fatal(err)
			}
			if competitor == nil {
				t.Fatal(noOverlap)
			}
			if d.dialect == sqlstore.SQLite {
				if err := competitor.wait(t); err != nil {
					t.Fatal(err)
				}
			}
			return pools[1]
		}
		used := func(session string, n int) string {
			return fmt.Sprintf("goauth_challenge_counters WHERE session = '%s' AND used = %d", session, n)
		}
		for name, call := range map[string]func(s stores, sessions ...string) (challenge.SpendResult, error){"Charge": take, "Spend": spend} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var mine, theirs challenge.SpendResult
				admin := beside(t, takeOne,
					func(s stores) (err error) { mine, err = call(s, "first", "second"); return err },
					func(s stores) (err error) { theirs, err = take(s, "second"); return err })
				won := mine.Outcome == challenge.OutcomeSpent
				if won == (theirs.Outcome == challenge.OutcomeSpent) {
					t.Fatalf("outcomes %d and %d for the last place of the second counter, want one spent", mine.Outcome, theirs.Outcome)
				}
				first := 1
				if won {
					first = 2
					want := []challenge.Receipt{{Counter: of("first"), WindowEnds: t0.Add(time.Hour)}, {Counter: of("second"), WindowEnds: t0.Add(time.Hour)}}
					requireSame(t, "the receipts", mine.Receipts, want, nil)
				}
				admin.requireRows(t, name+" of two counters", map[string]int{used("first", first): 1, used("second", limit): 1})
			})
		}
		t.Run("Refund", func(t *testing.T) {
			t.Parallel()
			receipts := []challenge.Receipt{{Counter: of("first"), WindowEnds: t0.Add(time.Hour)}, {Counter: of("second"), WindowEnds: t0.Add(time.Hour)}}
			admin := beside(t, giveOne,
				func(s stores) error { return s.challenges.Refund(context.Background(), receipts, t0) },
				func(s stores) error { return s.challenges.Refund(context.Background(), receipts[1:], t0) })
			// One attempt was taken from the second, and both give it back.
			admin.requireRows(t, "Refund of two receipts", map[string]int{used("first", 0): 1, used("second", 0): 1})
		})
	})
}

func TestChallengeStore_KeepsEveryProofKind(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s, ctx := newStores(t, d.migrated(t, options{}).handle(t)), t.Context()
		a := arg{subject: "s", flow: "f", id: []byte{1}, handle: []byte{2}}
		r := a.challenge()
		r.Proofs = everyProofKind()
		createAll(t, s, r)
		got, err := s.challenges.Find(ctx, []keyring.Digest{a.handoff()}, t0)
		requireSame(t, "after Create", got.Proofs, r.Proofs, err)
		spent, err := s.challenges.Spend(ctx, a.attempt(), t0)
		requireSame(t, "in an attempt", spent.Record.Proofs, r.Proofs, err)
		step := a.advance()
		step.Proofs = everyProofKind()
		slices.Reverse(step.Proofs)
		if ok, advanceErr := s.challenges.Advance(ctx, step, t0); advanceErr != nil || !ok {
			t.Fatalf("Advance = (%v, %v)", ok, advanceErr)
		}
		got, err = s.challenges.Find(ctx, []keyring.Digest{a.nextHandoff()}, t0)
		requireSame(t, "after Advance", got.Proofs, step.Proofs, err)
	})
}

func TestChallengeStore_EncodedColumns(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, at := newStores(t, p.handle(t)), t0.UnixMicro()
		digests := []keyring.Digest{{0, 1}, {3}, {4}}
		full := challenge.Record{
			ID: "full", Token: digests[0], Subject: "s", Class: challenge.Recovery, Action: "act", Session: "ses", Stage: "stage",
			Methods: []amr.Method{amr.PWD, "recovery"}, Proofs: []amr.Proof{{Kind: amr.RecoveryInput, ID: []byte{0xfb, 0xff}}}, Since: "stamp", Facts: []byte{0, 2},
			Attempts: 9, CreatedAt: t0, ExpiresAt: t0.Add(time.Microsecond), HardExpiresAt: t0.Add(2 * time.Microsecond),
		}
		least := challenge.Record{ID: "least", Token: digests[1], Subject: "s", Class: challenge.SignIn, CreatedAt: t0, ExpiresAt: t0, HardExpiresAt: t0}
		empty := least
		empty.ID, empty.Token, empty.Class = "empty", digests[2], challenge.FederatedSignIn
		empty.Methods, empty.Proofs, empty.Facts = []amr.Method{}, []amr.Proof{}, []byte{}
		createAll(t, s, full, least, empty)
		for id, want := range map[string][]any{
			"full":  {"full", []byte{0, 1}, "s", 4, "act", "ses", "stage", `["pwd","recovery"]`, `[{"k":4,"id":"-_8"}]`, "stamp", []byte{0, 2}, 9, at, at + 1, at + 2},
			"least": {"least", []byte{3}, "s", 1, "", "", "", `[]`, `[]`, "", nil, 0, at, at, at},
			"empty": {"empty", []byte{4}, "s", 2, "", "", "", `[]`, `[]`, "", nil, 0, at, at, at},
		} {
			if got := p.columnsOf(t, "goauth_challenges", challengeColumns, "id = ?", id); got != fmt.Sprint(want) {
				t.Errorf("the challenge is stored as\n%s\nwant\n%v", got, want)
			}
		}
		if _, err := s.challenges.Charge(t.Context(), []challenge.Charge{{Counter: challenge.Counter{Subject: "s", Class: challenge.StepUp}, Limit: 1, Window: time.Hour}}, t0); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprint([]any{"s", 3, "", 1, t0.Add(time.Hour).UnixMicro()})
		if got := p.columnsOf(t, "goauth_challenge_counters", "subject, class, session, used, window_ends", "session IS NOT NULL"); got != want {
			t.Errorf("the counter is stored as %s, want %s", got, want)
		}
	})
}

// As TestSessionStore_FaultsOfTheStoredRow. Spend reads the row too, and takes no attempt
// from one it cannot read.
func TestChallengeStore_FaultsOfTheStoredRow(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		p.loosen(t, "goauth_challenges")
		mustExec(t, p, `CREATE UNIQUE INDEX goauth_challenges_open ON goauth_challenges (subject, class, session)`)
		p.loosen(t, "goauth_challenge_counters")
		s, ctx := newStores(t, p.handle(t)), t.Context()
		good := seed(t, s, 1).held
		n := byte(1)
		for _, tc := range []struct {
			table, column string
			values        []any
			fails         []string
		}{
			{"goauth_challenges", "class", []any{0, 5, -1}, []string{"Find", "Spend"}},
			{"goauth_challenges", "methods", []any{"", "null", "[null]"}, []string{"Find", "Spend"}},
			{"goauth_challenges", "proofs", []any{"", "null", `[{"k":-1,"id":""}]`, `[{"k":1,"id":"AQ","x":1}]`}, []string{"Find", "Spend"}},
			{"goauth_challenges", "attempts", []any{-1}, []string{"Find"}},
			{"goauth_challenges", "attempts", []any{-9}, []string{"Spend"}}, // after one more it is still below 0
			{"goauth_challenges", "created_at", []any{"number:7"}, []string{"Find", "Spend"}},
			{"goauth_challenges", "hard_expires_at", []any{"number:7"}, []string{"Find", "Spend"}},
		} {
			for _, value := range tc.values {
				n++
				bad := seed(t, s, n).held
				if !p.spoil(t, tc.table, tc.column, value, "id = ?", bad.challengeID()) {
					continue
				}
				was := p.snapshot(t)
				for _, name := range tc.fails {
					result, err := methodNamed(t, "ChallengeStore."+name).call(ctx, s, bad)
					requireFault(t, fmt.Sprintf("%s with %s = %v", name, tc.column, value), result, err)
				}
				p.requireUnchanged(t, "a fault", was)
				if !challenged(t, s, good.handoff()) {
					t.Error("the good row beside it is not found")
				}
			}
		}
		// A count beyond every limit stays what it is: full, and never a number that a
		// comparison takes for a small one.
		full := seed(t, s, n+1).held
		p.spoil(t, "goauth_challenges", "attempts", int64(math.MaxInt64-1), "id = ?", full.challengeID())
		p.spoil(t, "goauth_challenge_counters", "used", int64(math.MaxInt64-1), "subject = ?", full.subject)
		if got, err := s.challenges.Spend(ctx, full.attempt(), t0); err != nil || got.Outcome != challenge.OutcomeExhausted {
			t.Errorf("Spend with a huge count = (%+v, %v), want exhausted", got, err)
		}
		if got, err := s.challenges.Charge(ctx, full.charges(), t0); err != nil || got.Outcome != challenge.OutcomeLocked {
			t.Errorf("Charge of a huge count = (%+v, %v), want locked", got, err)
		}
	})
}

// A digest that another challenge holds, and what an application's own index refuses, are
// faults: Create names no duplicate, so nobody may take one for an answer.
func TestChallengeConflicts_OnlyTheNamedKeyIsDuplicate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		mustExec(t, p, `CREATE UNIQUE INDEX app_stages ON goauth_challenges (stage, subject)`)
		was := p.snapshot(t)
		heldDigest, heldID, sameStage := w.fresh.challenge(), w.fresh.challenge(), w.fresh.challenge()
		heldDigest.Token, heldID.ID = w.held.handoff(), w.held.challengeID()
		sameStage.Subject = w.held.subject
		for name, r := range map[string]challenge.Record{"a held digest": heldDigest, "a held id": heldID, "the application's index": sameStage} {
			requireFault(t, "Create against "+name, nil, s.challenges.Create(ctx, r, t0))
		}
		a := w.held.advance()
		a.Next = w.taken.handoff()
		ok, err := s.challenges.Advance(ctx, a, t0)
		requireFault(t, "Advance to a held digest", ok, err)
		p.requireUnchanged(t, "a refused write", was)
	})
}

func challengeManager(t *testing.T) *challenge.Manager {
	t.Helper()
	budget := challenge.Budget{PerChallenge: 3, PerSubject: 5, Window: 15 * time.Minute}
	stepUp := budget
	stepUp.PerSession = 4
	m, err := challenge.New(challenge.Config{
		Ring: sessionRing(t), Audit: audit.Discard(), Policy: amr.Standard().With("recovery", amr.Factor{Class: amr.Possession, Input: amr.RecoveryInput}),
		TTL: 10 * time.Minute, StageTTL: 10 * time.Minute, HardTTL: time.Hour, SignIn: budget, FederatedSignIn: budget, StepUp: stepUp, Recovery: budget,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A sign-in with a second factor, a step-up and a recovery, on this store alone.
func TestChallenges_OnRealDatabases(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s, m, ctx, state := newStores(t, d.migrated(t, options{conns: 2}).handle(t)).challenges, challengeManager(t), t.Context(), newSessionAccount().state
		known := challenge.Proven{Methods: []amr.Method{amr.PWD}, Proof: amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}
		code := challenge.Proven{Methods: []amr.Method{amr.OTP}, Proof: amr.Proof{Kind: amr.TOTPInput, ID: []byte("authenticator")}}
		sheet := challenge.Proven{Methods: []amr.Method{"recovery"}, Proof: amr.Proof{Kind: amr.RecoveryInput, ID: []byte("sheet")}}
		start := func(req challenge.StartRequest) challenge.Handoff {
			t.Helper()
			req.Subject = "s"
			h, err := m.Start(ctx, s, req, t0)
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			return h
		}
		signIn := challenge.StartRequest{Class: challenge.SignIn, Proven: []challenge.Proven{known}, Since: "stamp"}

		h := start(signIn)
		attempt, err := m.Open(ctx, s, h.Token, challenge.ExpectSignIn(), t0)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		done, err := m.Complete(ctx, s, state, attempt, &code, t0)
		if err != nil || done.Subject != "s" || !slices.Equal(done.Methods, []amr.Method{amr.PWD, amr.OTP}) {
			t.Fatalf("Complete = (%+v, %v)", done, err)
		}
		if _, err = m.Open(ctx, s, h.Token, challenge.ExpectSignIn(), t0); !errors.Is(err, challenge.ErrInvalidChallenge) {
			t.Errorf("a token that was used = %v, want challenge.ErrInvalidChallenge", err)
		}

		h = start(challenge.StartRequest{Class: challenge.StepUp, Action: "erase", Session: "family"})
		attempt, err = m.Open(ctx, s, h.Token, challenge.ExpectStepUp("erase", "family"), t0)
		if err != nil {
			t.Fatalf("Open of a step-up: %v", err)
		}
		if h, err = m.Advance(ctx, s, attempt, challenge.Step{Proven: &known}, t0); err != nil {
			t.Fatalf("Advance: %v", err)
		}
		if attempt, err = m.Open(ctx, s, h.Token, challenge.ExpectStepUp("erase", "family"), t0); err != nil {
			t.Fatalf("Open of the second step: %v", err)
		}
		if done, err = m.Complete(ctx, s, state, attempt, &code, t0); err != nil || done.Action != "erase" {
			t.Fatalf("Complete of a step-up = (%+v, %v)", done, err)
		}

		h = start(signIn)
		if attempt, err = m.OpenRecovery(ctx, s, h.Token, challenge.ExpectSignIn(), t0); err != nil {
			t.Fatalf("OpenRecovery: %v", err)
		}
		if h, err = m.Advance(ctx, s, attempt, challenge.Step{Proven: &sheet, Stage: "mailed", Facts: []byte("facts")}, t0); err != nil {
			t.Fatalf("Advance of a recovery: %v", err)
		}
		again := start(signIn) // another sign-in, which must not end the recovery
		if attempt, err = m.OpenRecovery(ctx, s, h.Token, challenge.ExpectSignIn().At("mailed"), t0); err != nil {
			t.Fatalf("OpenRecovery of the second step: %v", err)
		}
		if r := attempt.Record(); r.Class != challenge.Recovery || string(r.Facts) != "facts" {
			t.Errorf("the recovery is %+v", r)
		}
		// Guesses end with the budget of the challenge, and that of the subject.
		for want := 3; want > 0; want-- {
			if _, err = m.Open(ctx, s, again.Token, challenge.ExpectSignIn(), t0); err != nil {
				t.Fatalf("a guess with %d left: %v", want, err)
			}
		}
		if _, err = m.Open(ctx, s, again.Token, challenge.ExpectSignIn(), t0); err == nil {
			t.Error("a fourth guess on a challenge of three")
		}
		if err = m.Discard(ctx, s, "s", t0); err != nil {
			t.Fatal(err)
		}
		if _, err = m.OpenRecovery(ctx, s, h.Token, challenge.ExpectSignIn().At("mailed"), t0); !errors.Is(err, challenge.ErrInvalidChallenge) {
			t.Errorf("a recovery that was discarded = %v, want challenge.ErrInvalidChallenge", err)
		}
	})
}

func TestChallengeStore_ExpiryAtStoredPrecision(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s, ctx := newStores(t, d.migrated(t, options{}).handle(t)), t.Context()
		const tick, rest = time.Microsecond, 999 * time.Nanosecond
		n := 0
		for name, tc := range map[string]struct {
			now  time.Time
			live bool
		}{"a microsecond before": {t0.Add(rest - tick), true}, "inside the dropped remainder": {t0.Add(rest / 2), false}, "at the end": {t0.Add(rest), false}} {
			n++
			a := arg{subject: fmt.Sprintf("s%d", n), flow: fmt.Sprintf("f%d", n), id: []byte{byte(n)}, handle: []byte{byte(n)}}
			r := a.challenge()
			r.ExpiresAt = t0.Add(rest)
			createAll(t, s, r)
			if _, err := s.challenges.Find(ctx, []keyring.Digest{r.Token}, tc.now); (err == nil) != tc.live {
				t.Errorf("%s of the expiry: Find = %v, want it live: %v", name, err, tc.live)
			}
			spent, err := s.challenges.Spend(ctx, a.attempt(), tc.now)
			if err != nil || (spent.Outcome == challenge.OutcomeSpent) != tc.live {
				t.Errorf("%s of the expiry: Spend = (%+v, %v), want it live: %v", name, spent, err, tc.live)
			}
			if ok, consumeErr := s.challenges.Consume(ctx, r.ID, r.Token, nil, tc.now); consumeErr != nil || ok != tc.live {
				t.Errorf("%s of the expiry: Consume = (%v, %v), want %v", name, ok, consumeErr, tc.live)
			}
			// A window that opened at t0 and a remainder closes at a whole microsecond.
			c := []challenge.Charge{{Counter: challenge.Counter{Subject: a.subject, Class: challenge.SignIn}, Limit: 1, Window: time.Hour}}
			first, err := s.challenges.Charge(ctx, c, t0.Add(rest))
			if err != nil || first.Outcome != challenge.OutcomeSpent || !first.Receipts[0].WindowEnds.Equal(t0.Add(time.Hour)) {
				t.Fatalf("Charge = (%+v, %v), want a window that ends a whole hour after t0", first, err)
			}
			second, err := s.challenges.Charge(ctx, c, tc.now.Add(time.Hour))
			if locked := second.Outcome == challenge.OutcomeLocked; err != nil || locked != tc.live {
				t.Errorf("%s of the window: Charge = (%+v, %v), want it open: %v", name, second, err, tc.live)
			}
		}
	})
}
