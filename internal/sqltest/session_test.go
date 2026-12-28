package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// stated is a statement as the contract of the package states it, with a name for each
// argument. A broken variant says what it changes in this text.
type stated string

var argumentName = regexp.MustCompile(`:[a-z_]+`)

// asked is the statement with question marks.
func (s stated) asked() string { return argumentName.ReplaceAllString(string(s), "?") }

// pattern matches the statement, whole, in the placeholders of either database.
func (s stated) pattern() string {
	parts := strings.Fields(s.asked())
	for i := range parts {
		parts[i] = strings.ReplaceAll(regexp.QuoteMeta(parts[i]), `\?`, `(\?|\$\d+)`)
	}
	return `^` + strings.Join(parts, `\s+`) + `$`
}

const (
	familyColumns = `family, subject, state, generation, methods, proofs, fingerprint, stand_in, ` +
		`auth_time, created_at, activate_by, last_seen_at, expires_at, revoked_at, attrs_version, attrs_rev`
	allFamilyColumns = familyColumns + `, attrs`
	sessionColumns   = `digest, state, generation, created_at, rotated_at, successor`

	lockUnpurged stated = `INSERT INTO goauth_subjects (subject, rev) VALUES (:subject, 1) ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1 ` +
		`WHERE goauth_subjects.purged_at IS NULL RETURNING rev`
	putFamily stated = `INSERT INTO goauth_families (` + allFamilyColumns + `) VALUES (:family, :subject, :state, :generation, :methods, :proofs, :fingerprint, :stand_in, ` +
		`:auth_time, :created_at, :activate_by, :last_seen_at, :expires_at, :revoked_at, :attrs_version, :attrs_rev, :attrs) ON CONFLICT (family) DO NOTHING`
	putTokenRow stated = `INSERT INTO goauth_session_tokens (family, ` + sessionColumns + `) ` +
		`VALUES (:family, :digest, :state, :generation, :created_at, :rotated_at, :successor) ON CONFLICT (digest) DO NOTHING`
	lockFamily     stated = `UPDATE goauth_families SET generation = generation WHERE family = :family RETURNING subject, state, generation, expires_at`
	activateMint   stated = `UPDATE goauth_families SET state = 2 WHERE family = :family AND state = 1 AND activate_by > :now`
	promotePending stated = `UPDATE goauth_session_tokens SET state = 1 WHERE digest = :digest AND family = :family AND state = 2`
	retireCurrent  stated = `UPDATE goauth_session_tokens SET state = 3, rotated_at = :now WHERE family = :family AND state = 1`
	clearOlder     stated = `UPDATE goauth_session_tokens SET successor = NULL WHERE family = :family AND state = 3 AND generation < :generation AND successor IS NOT NULL`
	raise          stated = `UPDATE goauth_families SET generation = generation + 1, last_seen_at = :now, fingerprint = :fingerprint WHERE family = :family`
	familyByID     stated = `SELECT ` + allFamilyColumns + ` FROM goauth_families WHERE family = :family`
	rekeyFamily    stated = `UPDATE goauth_families SET generation = generation + 1, methods = :methods, proofs = :proofs, fingerprint = :fingerprint, ` +
		`auth_time = :auth_time, last_seen_at = :now WHERE family = :family AND subject = :subject AND state = 2 AND generation = :generation AND expires_at > :at`
	dropForRekey   stated = `DELETE FROM goauth_session_tokens WHERE family = :family AND (state IN (1, 2) OR rotated_at >= :since)`
	revokeFamily   stated = `UPDATE goauth_families SET state = 3, revoked_at = :now, attrs = NULL WHERE family = :family AND subject = :subject AND state IN (1, 2)`
	clearFamily    stated = `UPDATE goauth_session_tokens SET successor = NULL WHERE family = :family AND successor IS NOT NULL`
	revokeFamilies stated = `UPDATE goauth_families SET state = 3, revoked_at = :now, attrs = NULL WHERE subject = :subject AND family <> :except AND state IN (1, 2)`
	clearFamilies  stated = `UPDATE goauth_session_tokens SET successor = NULL WHERE successor IS NOT NULL ` +
		`AND family IN (SELECT family FROM goauth_families WHERE subject = :subject AND family <> :except AND state = 3)`
	tokensToDecide  stated = `SELECT ` + sessionColumns + ` FROM goauth_session_tokens WHERE family = :family AND (digest = :digest OR state IN (1, 2))`
	dropPending     stated = `DELETE FROM goauth_session_tokens WHERE family = :family AND state = 2`
	setSuccessor    stated = `UPDATE goauth_session_tokens SET successor = :successor WHERE digest = :digest AND family = :family`
	familiesToErase stated = `SELECT DISTINCT family FROM goauth_session_tokens WHERE successor IS NOT NULL AND state = 3 AND rotated_at < :before`
	eraseFamily     stated = `UPDATE goauth_session_tokens SET successor = NULL WHERE family = :family AND state = 3 AND rotated_at < :before AND successor IS NOT NULL`
	touchFamily     stated = `UPDATE goauth_families SET last_seen_at = :seen WHERE family = :family AND state = 2 AND last_seen_at < :before`
	liveFamilies    stated = `SELECT ` + familyColumns + ` FROM goauth_families WHERE subject = :subject AND state = 2 AND expires_at > :now ORDER BY created_at, family`
	purgeSubject    stated = `INSERT INTO goauth_subjects (subject, rev, purged_at) VALUES (:subject, 1, :now) ` +
		`ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1, purged_at = excluded.purged_at`
	lockFamilies  stated = `UPDATE goauth_families SET state = 3 WHERE subject = :subject`
	purgeTokens   stated = `DELETE FROM goauth_session_tokens WHERE family IN (SELECT family FROM goauth_families WHERE subject = :subject)`
	purgeFamilies stated = `DELETE FROM goauth_families WHERE subject = :subject`
	writeAttrs    stated = `UPDATE goauth_families SET attrs = :attrs, attrs_version = :version, attrs_rev = attrs_rev + 1 ` +
		`WHERE family = :family AND state = 2 AND attrs_rev = :revision AND expires_at > :now`
)

// of puts a table's name before each column of a list.
func of(table, columns string) string {
	return table + "." + strings.ReplaceAll(columns, ", ", ", "+table+".")
}

// familyByDigest has the two digests that the methods below pass.
var familyByDigest = stated(`SELECT ` + of("f", allFamilyColumns) + `, ` + of("t", sessionColumns) +
	` FROM goauth_session_tokens t JOIN goauth_families f ON f.family = t.family WHERE t.digest IN (:first, :second)`)

// What the session store is given, all of it made from an arg.

func (a arg) family() string { return "fam-" + a.flow }

// The tokens of a family: the head, the one before it, the one that waits, and the next
// one that a call stores.
func (a arg) head() keyring.Digest    { return append(keyring.Digest{0xf1}, a.id...) }
func (a arg) old() keyring.Digest     { return append(keyring.Digest{0xf0}, a.id...) }
func (a arg) waiting() keyring.Digest { return append(keyring.Digest{0xf2}, a.id...) }
func (a arg) next() keyring.Digest    { return append(keyring.Digest{0xe1}, a.handle...) }

// rotatedAt is when the family of an arg was rotated: a minute earlier for each world, so
// that an instant right after it finds this family and none of an earlier world.
func (a arg) rotatedAt() time.Time {
	return t0.Add(-time.Duration(int(a.id[len(a.id)-1])+1) * time.Minute)
}

func (a arg) session() session.Record {
	return session.Record{
		Family: a.family(), Subject: a.subject, State: session.StatePending, Generation: 1,
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{1}}}, Fingerprint: "stamp",
		AuthTime: a.rotatedAt().Add(-time.Hour), CreatedAt: a.rotatedAt().Add(-time.Hour), ActivateBy: t0.Add(time.Hour),
		LastSeenAt: a.rotatedAt().Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Attrs: keyring.Sealed{1, 2}, AttrsVersion: 1, AttrsRev: 1,
	}
}

func (a arg) row(d keyring.Digest, generation uint64, state session.TokenState) session.TokenRow {
	return session.TokenRow{Digest: d, Family: a.family(), Generation: generation, State: state, CreatedAt: a.rotatedAt()}
}

func (a arg) rotation(presented keyring.Digest) session.Rotation {
	return session.Rotation{
		Family: a.family(), Presented: presented, Next: a.row(a.next(), 3, session.TokenPending), Successor: keyring.Sealed{3},
		Grace: 24 * time.Hour, Skew: time.Second, PendingFor: time.Second,
	}
}

func (a arg) rekey() session.Rekey {
	return session.Rekey{
		Family: a.family(), Subject: a.subject, Generation: 2, Next: a.row(a.next(), 3, session.TokenCurrent),
		Methods: []amr.Method{amr.HWK}, Fingerprint: "again", AuthTime: t0, DropRotatedSince: t0.Add(-24 * time.Hour),
	}
}

// seedSession gives a subject an active family with a rotated, a current and a pending
// token. That of taken is revoked.
func seedSession(t *testing.T, s stores, a arg) {
	t.Helper()
	ctx, at := t.Context(), a.rotatedAt()
	activate := func(d keyring.Digest) {
		t.Helper()
		if ok, err := s.sessions.Activate(ctx, session.Activation{Family: a.family(), Digest: d, Fingerprint: "stamp"}, at); err != nil || !ok {
			t.Fatalf("Activate = (%v, %v)", ok, err)
		}
	}
	rotate := func(from, to keyring.Digest, generation uint64) {
		t.Helper()
		r := a.rotation(from)
		r.Next = a.row(to, generation, session.TokenPending)
		if got, err := s.sessions.Rotate(ctx, r, at); err != nil || got.Outcome != session.RotateRotated {
			t.Fatalf("Rotate = (%+v, %v)", got, err)
		}
	}
	if err := s.sessions.Create(ctx, a.session(), a.row(a.old(), 1, session.TokenPending), at); err != nil {
		t.Fatal(err)
	}
	activate(a.old())
	rotate(a.old(), a.head(), 2)
	activate(a.head())
	rotate(a.head(), a.waiting(), 3)
	switch {
	case a.isTaken():
		if ok, err := s.sessions.Revoke(ctx, a.subject, a.family(), t0); err != nil || !ok {
			t.Fatalf("Revoke = (%v, %v)", ok, err)
		}
	case strings.HasPrefix(a.flow, "held-"):
		if err := s.sessions.Purge(ctx, purged(world{held: a}).subject, t0); err != nil {
			t.Fatal(err)
		}
	}
}

// isTaken reports whether an arg is the one of a world whose records have come to their
// end.
func (a arg) isTaken() bool { return strings.HasPrefix(a.flow, "taken-") }

// purged is a subject of its own that seed purges.
func purged(w world) arg {
	a := w.fresh
	a.subject = "purged-" + w.held.subject
	return a
}

// justAfterRotation moves the call to one second after the rotation of its family.
func justAfterRotation(pick func(w world) arg) func(w world) arg {
	return func(w world) arg {
		a := pick(w)
		a.at = a.rotatedAt().Add(time.Second)
		return a
	}
}

// atItsEnd moves the call to the instant at which everything that seed stores ends.
func atItsEnd(pick func(w world) arg) func(w world) arg {
	return func(w world) arg { a := pick(w); a.at = t0.Add(time.Hour); return a }
}

// found is what Lookup answers.
type found struct {
	record session.Record
	row    session.TokenRow
}

// number is the answer of a method that counts.
func number(n int, err error) (any, error) { return n, err } //nolint:nilnil // what stands beside an error is checked

// readySession is a family of its own for one of many callers.
func readySession(t *testing.T, s stores, a arg) arg {
	t.Helper()
	a = readyArg(a)
	seedSession(t, s, a)
	return a
}

// readyArg makes what is stored under a flow or a handle a caller's own.
func readyArg(a arg) arg {
	a.flow, a.handle = "own-"+string('a'+rune(a.id[len(a.id)-1])), append([]byte{7}, a.id...)
	return a
}

// What a rotation asks, in the prev of its arg.
const (
	presentsOld uint32 = iota + 1
	isImpatient
	hasNoGrace
)

func asking(what uint32) func(w world) arg {
	return func(w world) arg { w.held.prev = what; return w.held }
}

// sessionIdle is a database that is never opened. A suite asks for a store to look at
// its methods; a pool behind that one would keep the connections its subtests need.
type sessionIdle struct{}

func (sessionIdle) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("the suite used the store it only looks at")
}
func (sessionIdle) Driver() driver.Driver { return nil }

func idleHandle(t *testing.T, d db) sqlstore.Handle {
	t.Helper()
	pool := sql.OpenDB(sessionIdle{})
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	})
	h, err := sqlstore.New(pool, d.dialect)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// sessionFault is what a broken variant does beside the rules of its pool. The zero value
// is the shipped store.
type sessionFault struct {
	rules  func(t *testing.T, d db) []*rule
	loose  bool // each statement of a unit commits by itself, in the calls that are wrong
	inside bool // the seam runs inside a replaced statement, and not after the first one
	schema []string

	sessions   func(s *sqlstore.SessionStore, p *pool) session.Store
	challenges func(s *sqlstore.ChallengeStore, p *pool) challenge.Store
	meet       func(t *testing.T) *meeting // the two calls that meet, nil for none
	opened     func(p *pool)               // sees every pool
	// bound edits the store of a caller's transaction, and end how the transaction ends.
	bound func(s *sqlstore.SessionStore, p *pool) session.Store
	end   func(tx *sql.Tx, err error) error
}

func (f *sessionFault) meeting(t *testing.T) *meeting {
	t.Helper()
	if f.meet == nil {
		return nil
	}
	return f.meet(t)
}

// broken returns the rules of a run. They belong to its test and to none of the subtests:
// one that was never used must not fail the subtest that is to catch the fault.
func (f *sessionFault) broken(t *testing.T, d db) []*rule {
	t.Helper()
	if f.rules == nil {
		return nil
	}
	return f.rules(t, d)
}

// conns is how many connections a subtest gets. In one of them a holder writes without a
// pause until a revoke is through. Between two connections SQLite decides by luck who
// writes next, so there the shipped store gets the one connection that its package comment
// asks for: the pool hands it to the call that waits. A broken store keeps its pool: its
// wrong revoke waits for the holder in the middle of its unit.
func (f *sessionFault) conns(t *testing.T, d db) int {
	t.Helper()
	if d.dialect == sqlstore.SQLite && f.rules == nil && strings.HasSuffix(t.Name(), "/RevokeWinsAgainstARotationLoop") {
		return 1
	}
	return suitePool
}

// open makes a pool for one subtest of a suite, whose 32 callers find their connections
// open.
func (f *sessionFault) open(t *testing.T, d db, rules []*rule, between func()) *pool {
	t.Helper()
	p := d.migrated(t, options{conns: f.conns(t, d), rules: rules})
	if f.opened != nil {
		f.opened(p)
	}
	for _, text := range f.schema {
		mustExec(t, p, text)
	}
	if m := f.meeting(t); f.loose {
		p.w.loose = func(ctx context.Context) bool { return m == nil || m.has(ctx) }
	}
	switch {
	case between == nil:
	case f.inside:
		p.w.inner = between
	default:
		p.w.seam(between)
	}
	return p
}

var atomicSession = []string{"Lookup", "Touch", "SetAttrs"}

// sessionSuite runs the session suite with every capability. atomicMethods names the methods
// that touch the data once: Lookup is one statement that joins a token to its family.
func sessionSuite(d db, atomicMethods []string, f *sessionFault) func(t *testing.T) {
	return func(outer *testing.T) {
		outer.Helper()
		var pools sync.Map // from a store to the pool behind it
		rules := f.broken(outer, d)
		open := func(t *testing.T, between func()) session.Store {
			t.Helper()
			if t == outer {
				return newStores(t, idleHandle(t, d)).sessions
			}
			p := f.open(t, d, rules, between)
			shipped := newStores(t, p.handle(t)).sessions
			var s session.Store = shipped
			if f.sessions != nil {
				s = f.sessions(shipped, p)
			}
			if b, ok := s.(*brokenSessions); ok {
				b.m = f.meeting(outer)
			}
			pools.Store(s, p)
			return s
		}
		sessiontest.Suite(sessiontest.Harness{
			New:          func(t *testing.T) session.Store { return open(t, nil) },
			NewSubject:   func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
			Capabilities: sessiontest.Capabilities{Rotate: true, Touch: true, List: true, Purge: true, Attrs: true, SharedTransaction: true},
			Tx: func(t *testing.T, s session.Store, fn func(bound session.Store) error) error {
				t.Helper()
				behind, ok := pools.Load(s)
				if !ok {
					t.Fatal("the suite asks for a transaction over a store of another harness")
				}
				p := behind.(*pool) //nolint:errcheck // open stores nothing else
				tx, h := newBound(t, p, t.Context())
				var bound session.Store = newStores(t, h).sessions
				if f.bound != nil {
					bound = f.bound(newStores(t, h).sessions, p)
				}
				err := fn(bound)
				if f.end != nil {
					return f.end(tx, err)
				}
				if err != nil {
					return errors.Join(err, tx.Rollback())
				}
				return tx.Commit()
			},
			Seam:   open,
			Atomic: atomicMethods,
		})(outer)
	}
}

func TestSessionStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { sessionSuite(d, atomicSession, &sessionFault{})(t) })
}

// readReleasedSession reads the family that fillReleased wrote.
func readReleasedSession(t *testing.T, h sqlstore.Handle) {
	t.Helper()
	ctx, s, tick := t.Context(), newStores(t, h).sessions, time.Microsecond
	want := session.Record{
		Family: "family", Subject: "owner", State: session.StateActive, Generation: 2, Methods: []amr.Method{amr.PWD, amr.OTP},
		Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{0xff}}, {Kind: amr.TOTPInput}}, Fingerprint: "stamp", FederatedStandIn: true,
		AuthTime: releasedAt, CreatedAt: releasedAt.Add(tick), ActivateBy: releasedAt.Add(2 * tick), LastSeenAt: releasedAt.Add(3 * tick),
		ExpiresAt: releasedAt.Add(4 * tick), Attrs: keyring.Sealed{5}, AttrsVersion: 3, AttrsRev: 4,
	}
	for i, row := range []*session.TokenRow{
		{Digest: keyring.Digest{1}, Family: "family", Generation: 1, State: session.TokenRotated, CreatedAt: releasedAt.Add(tick), RotatedAt: releasedAt.Add(2 * tick), Successor: keyring.Sealed{6}},
		{Digest: keyring.Digest{2}, Family: "family", Generation: 2, State: session.TokenCurrent, CreatedAt: releasedAt.Add(2 * tick)},
	} {
		r, got, err := s.Lookup(ctx, []keyring.Digest{row.Digest})
		requireSame(t, "the family", r, want, err)
		requireSame(t, "token "+string('1'+rune(i)), got, *row, err)
	}
	// The old token replays its successor, so the family goes on where it was.
	r := session.Rotation{Family: "family", Presented: keyring.Digest{1}, Next: session.TokenRow{Family: "family", CreatedAt: releasedAt}, Grace: time.Second}
	got, err := s.Rotate(ctx, r, releasedAt.Add(3*tick))
	requireSame(t, "the replay", got, session.RotateResult{Outcome: session.RotateReplayed, Successor: keyring.Sealed{6}, SuccessorDigest: keyring.Digest{2}, Generation: 2}, err)
	fresh := arg{subject: "erased", flow: "new", id: []byte{9}}
	if err = s.Create(ctx, fresh.session(), fresh.row(fresh.head(), 1, session.TokenPending), releasedAt); !errors.Is(err, session.ErrPurged) {
		t.Errorf("Create for a subject that was purged before the upgrade = %v, want session.ErrPurged", err)
	}
}

// sessionAccount is the application's table of credentials, which a session manager reads.
type sessionAccount struct{ state amr.CredentialState }

func (a *sessionAccount) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return a.state, nil
}

func newSessionAccount() *sessionAccount {
	return &sessionAccount{amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.Held([]byte("authenticator")),
		Recovery: amr.Held([]byte("sheet")), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}}
}

// sessionRing is a ring of one key made for this run.
func sessionRing(t *testing.T) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keyring.Key{ID: "run", Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 64))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// sessionManager has the longest deadline there is: most tests make each call once.
func sessionManager(t *testing.T) *session.Manager {
	t.Helper()
	return sessionManagerWithin(t, 30*time.Second)
}

func sessionManagerWithin(t *testing.T, deadline time.Duration) *session.Manager {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: sessionRing(t), Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 24 * time.Hour, Idle: 12 * time.Hour, Deadline: deadline,
		TouchEvery: time.Minute, Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1_000_000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// signIn mints a session after a password and a code. A disk that stands still for longer
// than the deadline of the manager says nothing about the store, so the sign-in is made
// again, as a person would. The one that was cut short can leave a session of its own.
// One that is cut short for as long as overlapLimit fails.
func signIn(ctx context.Context, m *session.Manager, s session.Store, a *sessionAccount, subject string, at time.Time) (session.Issued, error) {
	for began := time.Now(); ; {
		issued, err := signInOnce(ctx, m, s, a, subject, at)
		if !cutShort(err) || ctx.Err() != nil || time.Since(began) > overlapLimit {
			return issued, err
		}
	}
}

// cutShort reports whether err is that of a call which the deadline of the manager ended.
// database/sql closes the connection then, and what comes to it next finds it bad.
func cutShort(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, driver.ErrBadConn)
}

func signInOnce(ctx context.Context, m *session.Manager, s session.Store, a *sessionAccount, subject string, at time.Time) (session.Issued, error) {
	since, err := m.Fingerprint(ctx, a, subject)
	if err != nil {
		return session.Issued{}, err
	}
	return m.Mint(ctx, s, a, session.AdmitAll(), session.MintRequest{
		Subject: subject, Methods: []amr.Method{amr.PWD, amr.OTP}, Since: since, AuthTime: at, Phase: session.PhaseSecondFactor,
		Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, {Kind: amr.TOTPInput, ID: []byte("authenticator")}},
	}, at)
}

// What an application does with its sessions, on this store alone.
func TestSessions_OnRealDatabases(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s, m, a, ctx := newStores(t, d.migrated(t, options{conns: 2}).handle(t)).sessions, sessionManager(t), newSessionAccount(), t.Context()
		mint := func() session.Issued {
			t.Helper()
			issued, err := signIn(ctx, m, s, a, "s", t0)
			if err != nil {
				t.Fatalf("Mint: %v", err)
			}
			return issued
		}
		works := func(what string, token keyring.Secret, at time.Time, want bool) {
			t.Helper()
			if _, err := m.Verify(ctx, s, a, token, at); (err == nil) != want || !want && !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("%s: Verify = %v, want it to work: %v", what, err, want)
			}
		}
		first := mint()
		works("a new session", first.Token, t0, true)
		second, err := m.Refresh(ctx, s, a, session.AdmitAll(), first.Token, t0.Add(time.Minute))
		if err != nil || second.Session.Generation != 2 {
			t.Fatalf("Refresh = (%+v, %v)", second.Session, err)
		}
		again, err := m.Refresh(ctx, s, a, session.AdmitAll(), first.Token, t0.Add(time.Minute+time.Second))
		if err != nil || again.Token.Reveal() != second.Token.Reveal() {
			t.Errorf("a refresh whose answer was lost gives another token, or %v", err)
		}
		since, err := m.Fingerprint(ctx, a, "s")
		if err != nil {
			t.Fatal(err)
		}
		at := t0.Add(2 * time.Minute)
		stepped, err := m.Reauthenticate(ctx, s, a, session.AdmitAll(), session.ReauthRequest{
			Family: second.Session.Family, Subject: "s", Methods: []amr.Method{amr.PWD, amr.OTP}, Since: since, AuthTime: at,
			Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, {Kind: amr.TOTPInput, ID: []byte("authenticator")}},
		}, at)
		if err != nil || stepped.Session.Generation != 3 || !stepped.Session.AuthTime.Equal(at) {
			t.Fatalf("Reauthenticate = (%+v, %v)", stepped.Session, err)
		}
		works("the token before a step-up", second.Token, at, false)
		works("the token after a step-up", stepped.Token, at, true)
		if _, err = m.Refresh(ctx, s, a, session.AdmitAll(), first.Token, at); !errors.Is(err, session.ErrInvalidSession) {
			t.Errorf("a token that was rotated twice = %v, want session.ErrInvalidSession", err)
		}
		works("a session whose old token came back", stepped.Token, at, false)

		kept, ended := mint(), mint()
		if list, listErr := m.List(ctx, s, "s", t0); listErr != nil || len(list) != 2 {
			t.Errorf("List = (%d sessions, %v), want 2", len(list), listErr)
		}
		if n, revokeErr := m.RevokeSubject(ctx, s, "s", kept.Session.Family, t0); revokeErr != nil || n != 1 {
			t.Errorf("RevokeSubject = (%d, %v), want 1", n, revokeErr)
		}
		works("a session that was spared", kept.Token, t0, true)
		works("a session that was not", ended.Token, t0, false)
		if n, sweepErr := m.Sweep(ctx, s, t0.Add(time.Hour)); sweepErr != nil || n != 0 {
			t.Errorf("Sweep of successors that ended with their families = (%d, %v), want 0", n, sweepErr)
		}
		if err = m.Purge(ctx, s, "s", t0); err != nil {
			t.Fatal(err)
		}
		works("a session of an erased subject", kept.Token, t0, false)
		if _, err = signIn(ctx, m, s, a, "s", t0); err == nil {
			t.Error("an erased subject signed in")
		}
	})
}

// The attack: whoever holds a token rotates it without pause, so that no revoke finds the
// session at rest (CWE-613). Each way to end it is taken while a rotation is under way,
// and wins at its first call, which has no deadline: however long the disk stands still,
// the test waits.
func TestRevoke_WinsAgainstARotationLoop(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, end := range map[string]func(ctx context.Context, m *session.Manager, s *sqlstore.SessionStore, first session.Issued) error{
			"End": func(ctx context.Context, m *session.Manager, s *sqlstore.SessionStore, first session.Issued) error {
				return m.End(ctx, s, first.Token, t0)
			},
			"Revoke": func(ctx context.Context, m *session.Manager, s *sqlstore.SessionStore, first session.Issued) error {
				return m.Revoke(ctx, s, "s", first.Session.Family, t0)
			},
			"RevokeSubject": func(ctx context.Context, m *session.Manager, s *sqlstore.SessionStore, _ session.Issued) error {
				n, err := m.RevokeSubject(ctx, s, "s", "", t0)
				return applied(n > 0, err) // more than one after a sign-in that was made again
			},
			"Purge": func(ctx context.Context, m *session.Manager, s *sqlstore.SessionStore, _ session.Issued) error {
				return m.Purge(ctx, s, "s", t0)
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var pools []*pool
				if d.dialect == sqlstore.SQLite { // on one connection, for the reason that conns gives
					p := d.migrated(t, options{conns: 1})
					pools = []*pool{p, p}
				} else {
					pools = d.migratedAll(t, options{conns: 2}, options{conns: 2})
				}
				holder, owner := newStores(t, pools[0].handle(t)).sessions, newStores(t, pools[1].handle(t)).sessions
				// Shorter than the grace window, so that a rotation can be made again inside it.
				m, a, ctx := sessionManagerWithin(t, 5*time.Second), newSessionAccount(), t.Context()
				first, err := signIn(ctx, m, owner, a, "s", t0)
				if err != nil {
					t.Fatal(err)
				}
				var over atomic.Bool
				var rotations atomic.Int64
				begun, once := make(chan struct{}), sync.Once{}
				pools[0].w.on(func(_ context.Context, e event) error {
					// Not the first ones: by then the holder rotates without pause.
					if e.phase == after && squeeze(e.text) == d.marks(tokensToDecide.asked()) && rotations.Load() >= 5 {
						once.Do(func() { close(begun) })
					}
					return nil
				})
				loop := started(func() error {
					token, at := first.Token, t0
					for {
						late := over.Load()
						next, loopErr := m.Refresh(ctx, holder, a, session.AdmitAll(), token, at)
						switch {
						case errors.Is(loopErr, session.ErrInvalidSession):
							return nil
						case cutShort(loopErr):
							// The disk stood still for longer than the deadline of the manager. The
							// holder has its token still and tries again at the same moment: a
							// rotation that was written after all is then inside its grace window.
							continue
						case errors.Is(loopErr, session.ErrRetry):
							// That left a rotation half-way, which is given up after a deadline.
							at = at.Add(5 * time.Second)
							continue
						case loopErr != nil:
							return loopErr
						case late:
							return errors.New("a rotation that began after the end had returned succeeded")
						}
						token = next.Token
						rotations.Add(1)
					}
				})
				select {
				case <-begun:
				case loopErr := <-loop.done:
					t.Fatalf("the holder stopped by itself: %v", loopErr)
				case <-time.After(2 * overlapLimit):
					t.Fatal("the holder never rotated")
				}
				if err = end(ctx, m, owner, first); err != nil {
					t.Errorf("the call that ends the session: %v", err)
				}
				over.Store(true)
				if err = loop.wait(t); err != nil {
					t.Error(err)
				}
				if r, getErr := owner.Get(ctx, first.Session.Family); getErr == nil && r.State != session.StateRevoked || getErr != nil && !errors.Is(getErr, store.ErrNotFound) {
					t.Errorf("the family afterwards = (state %d, %v), want it ended", r.State, getErr)
				}
			})
		}
	})
}

func TestBoundHandle_RefusesMintWrites(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		tx, h := newBound(t, p, t.Context())
		bound := newStores(t, h)
		was := p.snapshot(t)
		p.w.forget()
		for _, name := range []string{"Create", "Activate", "Rekey", "Rotate", "EraseSuccessors"} {
			m := methodNamed(t, "SessionStore."+name)
			for _, o := range m.outcomes {
				result, err := m.call(t.Context(), bound, o.arg(w))
				requireFault(t, name+" in a transaction, "+o.name, result, err)
			}
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("a refused write ran %q", ran)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		p.requireUnchanged(t, "a refused write", was)
		for i, name := range []string{"Revoke", "RevokeSubject"} {
			w = seed(t, s, byte(i)+2)
			was = p.snapshot(t)
			for _, commits := range []bool{false, true} {
				tx, h := newBound(t, p, t.Context())
				if result, err := methodNamed(t, "SessionStore."+name).call(t.Context(), newStores(t, h), w.held); err != nil || isZero(result) {
					t.Fatalf("%s in a transaction = (%v, %v)", name, result, err)
				}
				end := tx.Rollback
				if commits {
					end = tx.Commit
				}
				if err := end(); err != nil {
					t.Fatal(err)
				}
				if changed := p.snapshot(t) != was; changed != commits {
					t.Errorf("%s: the caller commits: %v, and the tables changed: %v", name, commits, changed)
				}
			}
		}
	})
}

// A false leaves every row as it was: the token that was marked rotated on the way to it
// is still the head, or the next request with it would look like a theft.
func TestActivate_FalseWritesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		if err := s.sessions.Create(ctx, w.fresh.session(), w.fresh.row(w.fresh.waiting(), 1, session.TokenPending), t0); err != nil {
			t.Fatal(err)
		}
		was := p.snapshot(t)
		for name, tc := range map[string]struct {
			family string
			digest keyring.Digest
			now    time.Time
		}{
			"a late mint": {w.fresh.family(), w.fresh.waiting(), t0.Add(time.Hour)},
			"an unknown digest beside a pending family": {w.fresh.family(), keyring.Digest{0xff}, t0},
			"an unknown digest beside an active family": {w.held.family(), keyring.Digest{0xff}, t0},
			"another family's pending digest":           {w.held.family(), w.fresh.waiting(), t0},
			"the current digest":                        {w.held.family(), w.held.head(), t0},
			"an expired family":                         {w.held.family(), w.held.waiting(), t0.Add(time.Hour)},
			"a revoked family":                          {w.taken.family(), w.taken.waiting(), t0},
		} {
			if ok, err := s.sessions.Activate(ctx, session.Activation{Family: tc.family, Digest: tc.digest, Fingerprint: "again"}, tc.now); ok || err != nil {
				t.Errorf("%s: Activate = (%v, %v), want false", name, ok, err)
			}
			p.requireUnchanged(t, name, was)
		}
		if ok, err := s.sessions.Activate(ctx, session.Activation{Family: w.held.family(), Digest: w.held.waiting(), Fingerprint: "again"}, t0); !ok || err != nil {
			t.Errorf("the right call afterwards = (%v, %v), want true", ok, err)
		}
	})
}

func TestRekey_HeldDigestRollsBack(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		was := p.snapshot(t)
		k, r := w.held.rekey(), w.held.rotation(w.held.head())
		k.Next.Digest, r.Next.Digest = w.taken.head(), w.taken.head()
		if ok, err := s.sessions.Rekey(t.Context(), k, t0); ok || !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("Rekey to another family's digest = (%v, %v), want store.ErrDuplicate", ok, err)
		}
		p.requireUnchanged(t, "Rekey", was)
		if got, err := s.sessions.Rotate(t.Context(), r, t0); !isZero(got) || !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("Rotate to another family's digest = (%+v, %v), want store.ErrDuplicate", got, err)
		}
		p.requireUnchanged(t, "Rotate", was)
	})
}

// rotatedTimes makes an active family that was rotated n times, at t0, and returns its
// first and its last token.
func rotatedTimes(t *testing.T, s stores, subject string, n int) (first, last arg) {
	t.Helper()
	ctx, a := t.Context(), arg{subject: subject, flow: subject, id: []byte{0}}
	r := a.session()
	r.State = session.StateActive
	name := func(i int) arg { a.id = []byte(fmt.Sprintf("%s-%d ", subject, i)); return a }
	if err := s.sessions.Create(ctx, r, name(0).row(name(0).head(), 1, session.TokenCurrent), t0); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		r := name(i).rotation(name(i).head())
		r.Next = session.TokenRow{Digest: name(i + 1).head(), Family: a.family(), Generation: uint64(i) + 2, State: session.TokenPending, CreatedAt: t0}
		if got, err := s.sessions.Rotate(ctx, r, t0); err != nil || got.Outcome != session.RotateRotated {
			t.Fatalf("rotation %d = (%+v, %v)", i, got, err)
		}
		if ok, err := s.sessions.Activate(ctx, session.Activation{Family: a.family(), Digest: r.Next.Digest}, t0); err != nil || !ok {
			t.Fatalf("activation %d = (%v, %v)", i, ok, err)
		}
	}
	return name(0), name(n)
}

func TestEraseSuccessors_CountsWhatItDropped(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		held := func() int { return p.count(t, "goauth_session_tokens WHERE successor IS NOT NULL") }
		rotatedTimes(t, s, "twice", 2)
		rotatedTimes(t, s, "thrice", 3)
		if n := held(); n != 2 {
			t.Fatalf("%d successors after five rotations of two families, want one for each family", n)
		}
		// The third event of the second unit is its erasure.
		units, seen := 0, 0
		p.w.on(func(_ context.Context, e event) error {
			if e.phase != before {
				return nil
			}
			if e.kind == begin {
				units, seen = units+1, 0
			}
			seen++
			if units == 2 && seen == 3 {
				return errInjected
			}
			return nil
		})
		n, err := s.sessions.EraseSuccessors(ctx, t0.Add(time.Second))
		requireFault(t, "a failure in the second family", n, err)
		p.w.unhook()
		if left := held(); left != 1 {
			t.Errorf("%d successors after a failure in the second family, want 1: the first family stays erased", left)
		}
		rotatedTimes(t, s, "again", 3)
		for _, want := range []int{2, 0} {
			if n, err = s.sessions.EraseSuccessors(ctx, t0.Add(time.Second)); err != nil || n != want {
				t.Errorf("EraseSuccessors = (%d, %v), want %d", n, err, want)
			}
		}
	})
}

// sessionWrites notes how many rows each statement affected.
type sessionWrites struct {
	sqlstore.DBTX
	rows *[]int64
}

func (w sessionWrites) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	res, err := w.DBTX.ExecContext(ctx, query, args...)
	if err == nil {
		n, countErr := res.RowsAffected()
		*w.rows, err = append(*w.rows, n), countErr
	}
	return res, err //nolint:nilnil // as the call answered
}

// revokesAlike ends families that were rotated a few times and many times, in each of the
// three ways, and compares how many rows each statement wrote.
func revokesAlike(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	p := d.migrated(t, options{rules: rules})
	var rows []int64
	plain := newStores(t, p.handle(t))
	counted := newStores(t, p.handle(t).Wrap(func(q sqlstore.DBTX) sqlstore.DBTX { return sessionWrites{q, &rows} })).sessions
	for name, end := range map[string]func(first, last arg) error{
		"Revoke": func(_, last arg) error { return applied(counted.Revoke(t.Context(), last.subject, last.family(), t0)) },
		"RevokeSubject": func(_, last arg) error {
			n, err := counted.RevokeSubject(t.Context(), last.subject, "", t0)
			return applied(n == 1, err)
		},
		"a detected reuse": func(first, _ arg) error {
			r := first.rotation(first.head())
			r.Grace = 0
			got, err := counted.Rotate(t.Context(), r, t0)
			return applied(got.Outcome == session.RotateReuseDetected, err)
		},
	} {
		var wrote [2][]int64
		for i, rotations := range []int{2, 200} {
			first, last := rotatedTimes(t, plain, fmt.Sprintf("%s %d", name, rotations), rotations)
			rows = nil
			if err := end(first, last); err != nil {
				t.Fatalf("%s after %d rotations: %v", name, rotations, err)
			}
			wrote[i] = rows
		}
		if !slices.Equal(wrote[0], wrote[1]) || slices.Max(wrote[1]) > 1 {
			t.Errorf("%s wrote %v rows after 2 rotations and %v after 200, want one of a family and one of its tokens", name, wrote[0], wrote[1])
		}
	}
}

// The attack: a holder rotates for days, so that the revoke that is to end it writes more
// and more rows (CWE-400).
func TestRevoke_WritesTheSameAfterManyRotations(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { revokesAlike(t, d) })
}

// The same of the rotation itself: it clears the successor of the token before, and names
// no row that has none.
func TestActivate_WritesTheSameAfterManyRotations(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		var rows []int64
		plain := newStores(t, p.handle(t))
		counted := newStores(t, p.handle(t).Wrap(func(q sqlstore.DBTX) sqlstore.DBTX { return sessionWrites{q, &rows} })).sessions
		var wrote [2][]int64
		for i, rotations := range []int{2, 40} {
			_, last := rotatedTimes(t, plain, fmt.Sprint(rotations), rotations)
			last.handle = last.id
			r := last.rotation(last.head())
			r.Next.Generation = uint64(rotations) + 2 //nolint:gosec // G115: a small count
			rows = nil
			if got, err := counted.Rotate(t.Context(), r, t0); err != nil || got.Outcome != session.RotateRotated {
				t.Fatalf("Rotate = (%+v, %v)", got, err)
			}
			if err := applied(counted.Activate(t.Context(), session.Activation{Family: r.Family, Digest: r.Next.Digest}, t0)); err != nil {
				t.Fatal(err)
			}
			wrote[i] = rows
		}
		if !slices.Equal(wrote[0], wrote[1]) || slices.Max(wrote[1]) > 1 {
			t.Errorf("a rotation wrote %v rows after 2 rotations and %v after 40, want one row at most for each statement", wrote[0], wrote[1])
		}
	})
}

// The order of a device list. Neither the order in which the sessions were stored nor that
// of their ids gives it.
func TestSessionStore_ListsTheOldestFirst(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t)).sessions
		for i, f := range []struct {
			name string
			age  time.Duration
		}{{"b", 2}, {"z", 3}, {"a", 1}, {"c", 3}} {
			a := arg{subject: "s", flow: f.name, id: []byte{byte(i)}}
			r := a.session()
			r.State, r.CreatedAt = session.StateActive, t0.Add(-f.age*time.Hour)
			if err := s.Create(t.Context(), r, a.row(a.head(), 1, session.TokenCurrent), t0); err != nil {
				t.Fatal(err)
			}
		}
		list, err := s.List(t.Context(), "s", t0)
		got := make([]string, len(list))
		for i := range list {
			got[i] = list[i].Family
		}
		// Two of one instant come in the order of their ids.
		requireSame(t, "List", got, []string{"fam-c", "fam-z", "fam-b", "fam-a"}, err)
	})
}

func TestRotate_ReplayWritesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 3})
		s := newStores(t, p.handle(t)).sessions
		a := asking(presentsOld)(seed(t, newStores(t, p.handle(t)), 1))
		was := p.snapshot(t)
		p.w.forget()
		var answers [3]session.RotateResult
		if err := together(len(answers), func(i int) (err error) {
			answers[i], err = s.Rotate(t.Context(), a.rotation(a.old()), t0)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		want := session.RotateResult{Outcome: session.RotateReplayed, Successor: keyring.Sealed{3}, SuccessorDigest: a.head(), Generation: 2}
		for _, got := range answers {
			requireSame(t, "a replay", got, want, nil)
		}
		ends := 0
		for _, text := range p.w.trace() {
			if text == string(commit) {
				t.Error("a replay committed")
			}
			if text == string(rollback) {
				ends++
			}
		}
		if ends != len(answers) {
			t.Errorf("%d of %d replays were rolled back", ends, len(answers))
		}
		p.requireUnchanged(t, "a replay", was)
	})
}

// columnsOf reads one row as the database holds it.
func (p *pool) columnsOf(t *testing.T, table, columns, where string, args ...any) string {
	t.Helper()
	n := strings.Count(columns, ",") + 1
	values, into := make([]any, n), make([]any, n)
	for i := range values {
		into[i] = &values[i]
	}
	if err := p.QueryRowContext(t.Context(), p.d.marks(`SELECT `+columns+` FROM `+table+` WHERE `+where), args...).Scan(into...); err != nil { //nolint:gosec // G202: names from the tests
		t.Fatalf("%s: %v", table, err)
	}
	return fmt.Sprintf("%v", values)
}

func TestSessionStore_EncodedColumns(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, micro := newStores(t, p.handle(t)).sessions, t.Context(), func(at time.Time) int64 { return at.UnixMicro() }
		full := session.Record{
			Family: "full", Subject: "s", State: session.StateRevoked, Generation: 1<<63 - 1, Methods: []amr.Method{amr.PWD, "a\x00\"b"},
			Proofs: []amr.Proof{{Kind: 255, ID: []byte{0xfb, 0xff}}, {Kind: 0}}, Fingerprint: "stamp", FederatedStandIn: true,
			AuthTime: t0, CreatedAt: t0.Add(1 * time.Microsecond), ActivateBy: t0.Add(2 * time.Microsecond), LastSeenAt: t0.Add(3 * time.Microsecond),
			ExpiresAt: t0.Add(4 * time.Microsecond), RevokedAt: t0.Add(5 * time.Microsecond), Attrs: keyring.Sealed{0, 1}, AttrsVersion: 65535, AttrsRev: 1<<63 - 1,
		}
		least := session.Record{Family: "least", Subject: "s", State: session.StatePending, AuthTime: t0, CreatedAt: t0, LastSeenAt: t0, ExpiresAt: t0, Attrs: keyring.Sealed{}}
		fullRow := session.TokenRow{Digest: keyring.Digest{0, 2}, Family: "full", Generation: 7, State: session.TokenRotated, CreatedAt: t0, RotatedAt: t0.Add(time.Microsecond), Successor: keyring.Sealed{0, 3}}
		leastRow := session.TokenRow{Digest: keyring.Digest{4}, Family: "least", State: session.TokenPending, CreatedAt: t0, Successor: keyring.Sealed{}}
		for _, c := range []struct {
			record session.Record
			row    session.TokenRow
		}{{full, fullRow}, {least, leastRow}} {
			if err := s.Create(ctx, c.record, c.row, t0); err != nil {
				t.Fatal(err)
			}
			got, row, err := s.Lookup(ctx, []keyring.Digest{c.row.Digest})
			requireSame(t, c.record.Family, got, c.record, err)
			requireSame(t, "the token of "+c.record.Family, row, c.row, err)
		}
		at := micro(t0)
		for family, want := range map[string]string{
			"full": fmt.Sprint([]any{
				"full", "s", 3, int64(1<<63 - 1), `["pwd","a\u0000\"b"]`, `[{"k":255,"id":"-_8"},{"k":0,"id":""}]`, "stamp", 1,
				at, at + 1, at + 2, at + 3, at + 4, at + 5, 65535, int64(1<<63 - 1), []byte{0, 1},
			}),
			"least": fmt.Sprint([]any{"least", "s", 1, 0, `[]`, `[]`, "", 0, at, at, nil, at, at, nil, 0, 0, nil}),
		} {
			if got := p.columnsOf(t, "goauth_families", allFamilyColumns, "family = ?", family); got != want {
				t.Errorf("the family is stored as\n%s\nwant\n%s", got, want)
			}
		}
		for family, want := range map[string]string{
			"full": fmt.Sprint([]any{[]byte{0, 2}, 3, 7, at, at + 1, []byte{0, 3}}), "least": fmt.Sprint([]any{[]byte{4}, 2, 0, at, nil, nil}),
		} {
			if got := p.columnsOf(t, "goauth_session_tokens", sessionColumns, "family = ?", family); got != want {
				t.Errorf("the token is stored as %s, want %s", got, want)
			}
		}
	})
}

// What a kind is worth is for the package that reads the record to say.
func TestSessionStore_KeepsEveryProofKind(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s, ctx := newStores(t, d.migrated(t, options{}).handle(t)).sessions, t.Context()
		a := arg{subject: "s", flow: "f", id: []byte{1}, handle: []byte{2}}
		r := a.session()
		r.State, r.Generation, r.Proofs = session.StateActive, 2, everyProofKind()
		if err := s.Create(ctx, r, a.row(a.head(), 2, session.TokenCurrent), t0); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, r.Family)
		requireSame(t, "after Create", got.Proofs, r.Proofs, err)
		k := a.rekey()
		k.Proofs = everyProofKind()
		slices.Reverse(k.Proofs)
		if ok, rekeyErr := s.Rekey(ctx, k, t0); rekeyErr != nil || !ok {
			t.Fatalf("Rekey = (%v, %v)", ok, rekeyErr)
		}
		got, _, err = s.Lookup(ctx, []keyring.Digest{a.next()})
		requireSame(t, "after Rekey", got.Proofs, k.Proofs, err)
		list, err := s.List(ctx, "s", t0)
		if err != nil || len(list) != 1 {
			t.Fatalf("List = (%d, %v)", len(list), err)
		}
		requireSame(t, "in a list", list[0].Proofs, k.Proofs, nil)
	})
}

func everyProofKind() []amr.Proof {
	list := make([]amr.Proof, 256)
	for kind := range list {
		list[kind] = amr.Proof{Kind: amr.InputKind(kind), ID: []byte{byte(kind)}}
	}
	return list
}

// loosen makes a table again without what it refuses: no check, no unique column but its
// key, and on SQLite no fixed type of a column.
func (p *pool) loosen(t *testing.T, table string) {
	t.Helper()
	steps, err := sqlstore.Schema(p.d.dialect)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		for _, text := range s.Statements {
			if !strings.HasPrefix(text, "CREATE TABLE "+table+" ") {
				continue
			}
			mustExec(t, p, "DROP TABLE "+table)
			text = regexp.MustCompile(`CHECK \([a-z_]+ (IN \([0-9, ]+\)|BETWEEN \d+ AND \d+)\)`).ReplaceAllString(text, "")
			mustExec(t, p, strings.Replace(text, ") STRICT", ")", 1))
			return
		}
	}
	t.Fatalf("no statement makes %s", table)
}

// spoil writes one value into a column of the rows that where selects. It reports false
// for a value that the database cannot hold there.
func (p *pool) spoil(t *testing.T, table, column string, value any, where string, args ...any) bool {
	t.Helper()
	_, isNumber := value.(int)
	if text, isText := value.(string); isText && strings.HasPrefix(text, "number:") {
		if p.d.dialect == sqlstore.Postgres {
			return false // its column takes a number and nothing else
		}
		value = []byte(strings.TrimPrefix(text, "number:"))
	} else if isNumber {
		value = int64(value.(int)) //nolint:errcheck // checked above
	}
	mustExec(t, p, p.d.marks(`UPDATE `+table+` SET `+column+` = ? WHERE `+where), append([]any{value}, args...)...) //nolint:gosec // G202: names from the tests
	return true
}

// A row that this release did not write is a fault, never a record with something missing
// and never "not found" (CWE-754). number: marks digits that a loose SQLite column holds
// as bytes.
func TestSessionStore_FaultsOfTheStoredRow(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		p.loosen(t, "goauth_families")
		p.loosen(t, "goauth_session_tokens")
		s, ctx := newStores(t, p.handle(t)), t.Context()
		good := seed(t, s, 1).held
		n := byte(1)
		all := []string{"Get", "Lookup", "List"}
		for _, tc := range []struct {
			table, column string
			values        []any
			fails         []string
		}{
			{"goauth_families", "state", []any{0, 4, -1}, []string{"Get", "Lookup", "Rotate"}}, // List asks for active ones
			{"goauth_families", "generation", []any{-1, "number:2"}, slices.Concat(all, []string{"Rotate"})},
			{"goauth_families", "methods", []any{"", "null", "[null]", "{}", `["pwd"`}, all},
			{"goauth_families", "proofs", []any{"", "null", `[{"k":256,"id":""}]`, `[{"k":1,"id":"AQ=="}]`, `[{"id":"AQ","k":1}]`}, all},
			{"goauth_families", "stand_in", []any{2, -1}, all},
			{"goauth_families", "auth_time", []any{"number:7"}, all},
			{"goauth_families", "last_seen_at", []any{"number:7"}, all},
			{"goauth_families", "activate_by", []any{"number:7"}, all},
			{"goauth_families", "revoked_at", []any{"number:7"}, all},
			{"goauth_families", "attrs_version", []any{-1, 65536}, all},
			{"goauth_families", "attrs_rev", []any{-1}, all},
			{"goauth_session_tokens", "state", []any{0, 4}, []string{"Lookup"}},
			{"goauth_session_tokens", "generation", []any{-1, "number:2"}, []string{"Lookup", "Rotate"}},
			{"goauth_session_tokens", "created_at", []any{"number:7"}, []string{"Lookup", "Rotate"}},
			{"goauth_session_tokens", "rotated_at", []any{"number:7"}, []string{"Lookup", "Rotate"}},
		} {
			for _, value := range tc.values {
				n++
				bad := seed(t, s, n).held
				if !p.spoil(t, tc.table, tc.column, value, "family = ?", bad.family()) {
					continue
				}
				was := p.snapshot(t)
				for _, name := range tc.fails {
					m := methodNamed(t, "SessionStore."+name)
					result, err := m.call(ctx, s, bad)
					requireFault(t, fmt.Sprintf("%s with %s.%s = %v", name, tc.table, tc.column, value), result, err)
				}
				p.requireUnchanged(t, "a fault", was)
				for _, name := range all {
					if result, err := methodNamed(t, "SessionStore."+name).call(ctx, s, good); err != nil || isZero(result) {
						t.Errorf("%s of the good row beside it = (%v, %v)", name, result, err)
					}
				}
			}
		}
	})
}

func TestSessionStore_UnknownIdsAreAnswers(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		was := p.snapshot(t)
		p.w.forget()
		for _, id := range []string{"", strings.Repeat("a", 256), "a\xff", "a\x00b"} {
			ctx, sessions := t.Context(), s.sessions
			k, r := w.held.rekey(), w.held.rotation(w.held.head())
			k.Family, k.Next.Family, r.Family, r.Next.Family = id, id, id, id
			got := map[string]any{}
			note := func(name string, answer any, err error) {
				got[name] = answer
				if err != nil {
					got[name] = errors.Is(err, store.ErrNotFound)
				}
			}
			_, err := sessions.Get(ctx, id)
			note("Get", nil, err)
			ok, err := sessions.Activate(ctx, session.Activation{Family: id, Digest: w.held.waiting()}, t0)
			note("Activate", ok, err)
			ok, err = sessions.Rekey(ctx, k, t0)
			note("Rekey", ok, err)
			ok, err = sessions.Revoke(ctx, w.held.subject, id, t0)
			note("Revoke", ok, err)
			ok, err = sessions.SetAttrs(ctx, id, 1, nil, 1, t0)
			note("SetAttrs", ok, err)
			res, err := sessions.Rotate(ctx, r, t0)
			note("Rotate", res.Outcome, err)
			note("Touch", nil, sessions.Touch(ctx, id, t0))
			want := map[string]any{
				"Get": true, "Activate": false, "Rekey": false, "Revoke": false, "SetAttrs": false, "Rotate": session.RotateRefused, "Touch": nil,
			}
			if !maps.Equal(got, want) {
				t.Errorf("the family %.10q: %v, want %v", id, got, want)
			}
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("an id that no family can have ran %q", ran)
		}
		p.requireUnchanged(t, "an id that no family can have", was)
	})
}

// What an application's own index refuses is no held family: a caller would take it for a
// session id that repeated, and try again.
func TestSessionConflicts_OnlyTheNamedKeyIsDuplicate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		mustExec(t, p, `CREATE UNIQUE INDEX app_families ON goauth_families (subject)`)
		mustExec(t, p, `DELETE FROM goauth_session_tokens WHERE family <> '`+w.held.family()+`'`)
		mustExec(t, p, `CREATE UNIQUE INDEX app_tokens ON goauth_session_tokens (family, state, created_at)`)
		was := p.snapshot(t)
		create := func(a arg, digest keyring.Digest) error {
			return s.sessions.Create(ctx, a.session(), a.row(digest, 1, session.TokenPending), t0)
		}
		second := w.fresh
		second.subject = w.held.subject
		requireFault(t, "Create against the application's index of families", nil, create(second, keyring.Digest{9}))
		k := w.held.rekey() // drops the pending token and the current one, and keeps the rotated
		k.DropRotatedSince = t0
		k.Next.State = session.TokenRotated
		ok, err := s.sessions.Rekey(ctx, k, t0)
		requireFault(t, "Rekey against the application's index of tokens", ok, err)
		// A held key breaks the application's index too, and the key decides.
		if err = create(w.held, keyring.Digest{9}); !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("Create of a held family = %v, want store.ErrDuplicate", err)
		}
		if err = create(w.fresh, w.held.head()); !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("Create of a held digest = %v, want store.ErrDuplicate", err)
		}
		p.requireUnchanged(t, "a refused write", was)
	})
}

// What an instant has below a microsecond is dropped: an end comes early, never late
// (CWE-613).
func TestSessionStore_ExpiryAtStoredPrecision(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		const tick, rest = time.Microsecond, 999 * time.Nanosecond
		n := byte(0)
		family := func(state session.State, change func(r *session.Record)) arg {
			t.Helper()
			n++
			a := arg{subject: fmt.Sprintf("s%d", n), flow: fmt.Sprintf("f%d", n), id: []byte{n}, handle: []byte{n}}
			r := a.session()
			r.State = state
			change(&r)
			row := a.row(a.head(), 1, session.TokenCurrent)
			if state == session.StatePending {
				row.State = session.TokenPending
			}
			if err := s.sessions.Create(ctx, r, row, t0); err != nil {
				t.Fatal(err)
			}
			return a
		}
		for _, tc := range []struct {
			name string
			now  time.Time
			live bool
		}{{"a microsecond before", t0.Add(rest - tick), true}, {"inside the dropped remainder", t0.Add(rest / 2), false}, {"at the end", t0.Add(rest), false}} {
			a := family(session.StateActive, func(r *session.Record) { r.ExpiresAt = t0.Add(rest) })
			list, err := s.sessions.List(ctx, a.subject, tc.now)
			if err != nil || (len(list) == 1) != tc.live {
				t.Errorf("%s of the expiry: List = (%d, %v), want it live: %v", tc.name, len(list), err, tc.live)
			}
			if got, rotateErr := s.sessions.Rotate(ctx, a.rotation(a.head()), tc.now); rotateErr != nil || (got.Outcome == session.RotateRotated) != tc.live {
				t.Errorf("%s of the expiry: Rotate = (%+v, %v), want it live: %v", tc.name, got, rotateErr, tc.live)
			}
			b := family(session.StatePending, func(r *session.Record) { r.ActivateBy = t0.Add(rest) })
			if ok, activateErr := s.sessions.Activate(ctx, session.Activation{Family: b.family(), Digest: b.head()}, tc.now); activateErr != nil || ok != tc.live {
				t.Errorf("%s of the deadline: Activate = (%v, %v), want %v", tc.name, ok, activateErr, tc.live)
			}
		}
		// A rotation at t0 and a remainder. Its window goes from the pending time and the
		// skew before t0 to the grace and the skew after it; the skew has an extra.
		window := func(now time.Time, extra time.Duration) session.RotateOutcome {
			t.Helper()
			a := family(session.StateActive, func(*session.Record) {})
			r := a.rotation(a.head())
			r.Next.Generation, r.Grace, r.Skew, r.PendingFor = 2, 10*time.Second, 2*time.Second+extra, 5*time.Second
			at := t0.Add(rest)
			if got, err := s.sessions.Rotate(ctx, r, at); err != nil || got.Outcome != session.RotateRotated {
				t.Fatalf("Rotate = (%+v, %v)", got, err)
			}
			if ok, err := s.sessions.Activate(ctx, session.Activation{Family: r.Family, Digest: r.Next.Digest}, at); err != nil || !ok {
				t.Fatalf("Activate = (%v, %v)", ok, err)
			}
			r.Next.Digest = append(r.Next.Digest, 1)
			got, err := s.sessions.Rotate(ctx, r, now)
			if err != nil {
				t.Fatal(err)
			}
			return got.Outcome
		}
		opens, closes := t0.Add(-7*time.Second), t0.Add(12*time.Second)
		for name, tc := range map[string]struct {
			now  time.Time
			want session.RotateOutcome
		}{
			"before it opens":                    {opens.Add(-tick + rest), session.RotateRefused},
			"as it opens":                        {opens, session.RotateReplayed},
			"as it opens, and a remainder":       {opens.Add(rest), session.RotateReplayed},
			"before it closes":                   {closes.Add(-tick), session.RotateReplayed},
			"before it closes, and a remainder":  {closes.Add(-tick + rest), session.RotateReplayed},
			"as it closes":                       {closes, session.RotateReuseDetected},
			"as it closes, inside the remainder": {closes.Add(rest / 2), session.RotateReuseDetected},
		} {
			if got := window(tc.now, 0); got != tc.want {
				t.Errorf("a rotated token %s: outcome %d, want %d", name, got, tc.want)
			}
		}
		// The skew ends inside a microsecond. Every instant of that microsecond has the answer
		// of its start, so it does not depend on how fine the clock of the caller is.
		const extra = tick / 2
		for name, tc := range map[string]struct {
			start time.Time
			want  session.RotateOutcome
		}{
			"where the window opens":  {opens.Add(-tick), session.RotateRefused},
			"where the window closes": {closes, session.RotateReplayed},
		} {
			for _, now := range []time.Time{tc.start, tc.start.Add(rest)} {
				if got := window(now, extra); got != tc.want {
					t.Errorf("a rotated token in the microsecond %s, at %v: outcome %d, want %d", name, now, got, tc.want)
				}
			}
		}
	})
}

// losingRekey is a store whose Rekey answers an error: once it has committed, or
// without a write.
type losingRekey struct {
	*sqlstore.SessionStore
	commits bool
}

var errLostRekey = errors.New("the connection is gone")

func (s losingRekey) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if s.commits {
		if moved, err := s.SessionStore.Rekey(ctx, k, now); err != nil || !moved {
			return moved, err
		}
	}
	return false, errLostRekey
}

// again is the request of the same person with a proof made now.
func again(ctx context.Context, m *session.Manager, a *sessionAccount, i *session.Issued, at time.Time) (session.ReauthRequest, error) {
	since, err := m.Fingerprint(ctx, a, i.Session.Subject)
	return session.ReauthRequest{
		Family: i.Session.Family, Subject: i.Session.Subject, Methods: i.Session.Methods, Proofs: i.Session.Proofs, Since: since, AuthTime: at,
	}, err
}

// Nobody holds the token of a re-key whose answer was lost, so the family ends, whether
// it was written or not (CWE-613).
func TestReauthenticate_LostRekeyEndsTheFamily(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, m, a, ctx := newStores(t, p.handle(t)).sessions, sessionManager(t), newSessionAccount(), t.Context()
		at := t0.Add(time.Minute)
		for i, commits := range []bool{false, true} {
			held, err := signIn(ctx, m, s, a, fmt.Sprintf("owner-%d", i), t0)
			if err != nil {
				t.Fatal(err)
			}
			req, err := again(ctx, m, a, &held, at)
			if err != nil {
				t.Fatal(err)
			}
			got, err := m.Reauthenticate(ctx, losingRekey{s, commits}, a, session.AdmitAll(), req, at)
			if !errors.Is(err, errLostRekey) || !got.Token.IsZero() || strings.Contains(err.Error(), "may still be live") {
				t.Fatalf("written %v: Reauthenticate = (%+v, %v), want the lost answer alone", commits, got.Session, err)
			}
			r, err := s.Get(ctx, held.Session.Family)
			if err != nil || r.State != session.StateRevoked || (r.Generation == held.Session.Generation+1) != commits {
				t.Errorf("written %v: the store holds state %d and generation %d, %v", commits, r.State, r.Generation, err)
			}
			if _, err = m.Verify(ctx, s, a, held.Token, at); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("written %v: the old token: %v", commits, err)
			}
			if _, err = m.VerifyFamily(ctx, s, a, held.Session.Family, held.Session.Subject, at); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("written %v: the family: %v", commits, err)
			}
		}
	})
}

// A store that is bound to a transaction refuses the re-key, and the revoke that follows
// stands or falls with that transaction.
func TestReauthenticate_OnABoundStoreRevokesInTheTransaction(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, m, a, ctx := newStores(t, p.handle(t)).sessions, sessionManager(t), newSessionAccount(), t.Context()
		at := t0.Add(time.Minute)
		held, err := signIn(ctx, m, s, a, "owner-1", t0)
		if err != nil {
			t.Fatal(err)
		}
		req, err := again(ctx, m, a, &held, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, commits := range []bool{false, true} {
			tx, h := newBound(t, p, ctx)
			got, err := m.Reauthenticate(ctx, newStores(t, h).sessions, a, session.AdmitAll(), req, at)
			if err == nil || errors.Is(err, session.ErrRefused) || errors.Is(err, session.ErrRetry) || !got.Token.IsZero() || strings.Contains(err.Error(), "may still be live") {
				t.Fatalf("Reauthenticate = (%+v, %v), want the refusal of the store", got.Session, err)
			}
			end := tx.Rollback
			if commits {
				end = tx.Commit
			}
			if err = end(); err != nil {
				t.Fatal(err)
			}
			_, err = m.Verify(ctx, s, a, held.Token, at)
			if live := err == nil; live == commits || err != nil && !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("after the end of the transaction, committed %v: %v", commits, err)
			}
		}
	})
}
