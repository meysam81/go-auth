package sqltest

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/tokentest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

func tokenSuite(d db, rules ...*rule) func(t *testing.T) {
	return tokenSuiteBound(d, func(s *sqlstore.TokenStore) token.Store { return s }, rules...)
}

// tokenSuiteBound is tokenSuite with something around the store that a unit is given, for
// a variant that breaks the calls inside a unit and no other.
func tokenSuiteBound(d db, bind func(s *sqlstore.TokenStore) token.Store, rules ...*rule) func(t *testing.T) {
	var pools sync.Map // from a store to the pool behind it
	plain := func(t *testing.T) token.Store {
		// The subtests of this one open stores of their own beside it.
		if strings.HasSuffix(t.Name(), "/UnitHoldsTheSubjectLock") {
			return credentialIdleStores(t, d).tokens
		}
		p := d.migrated(t, options{conns: suitePool, rules: rules})
		s := newStores(t, p.handle(t)).tokens
		pools.Store(s, p)
		return s
	}
	_, seamed := opener(d, rules...)
	return tokentest.Suite(tokentest.Harness{
		New:          plain,
		NewSubject:   func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
		Capabilities: tokentest.Capabilities{Find: true, Import: true, Units: true},
		Seam:         func(t *testing.T, between func()) token.Store { return seamed(t, between).tokens },
		Unit: func(t *testing.T, st token.Store, fn func(bound token.Store) error) error {
			t.Helper()
			p, ok := pools.Load(st)
			if !ok {
				t.Fatal("the suite asks for a unit over a store of another harness")
			}
			tx, h := newBound(t, p.(*pool), t.Context()) //nolint:errcheck // plain stores nothing else
			if err := fn(bind(newStores(t, h).tokens)); err != nil {
				return errors.Join(err, tx.Rollback())
			}
			return tx.Commit()
		},
	})
}

func TestTokenStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { tokenSuite(d)(t) })
}

// holder is an arg of one token of the subject "s".
func holder(n byte) arg { return arg{subject: "s", id: []byte{n}, at: t0} }

// requireLive fails unless the tokens of these args are the live ones, and no other row
// is unused.
func requireLive(t *testing.T, p *pool, want ...arg) {
	t.Helper()
	s := newStores(t, p.handle(t))
	for _, a := range want {
		if _, err := s.tokens.Find(t.Context(), resetPurpose, a.digests(), t0); err != nil {
			t.Errorf("the token %x: %v, want it live", a.id, err)
		}
	}
	if n := p.count(t, "goauth_tokens WHERE used_at IS NULL"); n != len(want) {
		t.Errorf("%d tokens are live, want %d", n, len(want))
	}
}

// A reset spends its token and then ends the others, while another link is asked for.
// Consume takes the subject's row before that of the token, so the Replace waits at the
// row that the transaction holds already, and nobody waits in a circle.
func TestTokenStore_ResetAgainstReplace_NoDeadlock(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	admin, resetting, replacing := pools[0], pools[1], pools[2]
	ctx, presented, other, next := t.Context(), holder(1), holder(2), holder(3)
	s, outside := newStores(t, admin.handle(t)), newStores(t, replacing.handle(t))
	if err := errors.Join(s.tokens.Insert(ctx, presented.token(), t0), s.tokens.Insert(ctx, other.token(), t0)); err != nil {
		t.Fatal(err)
	}
	tx := credentialBegin(t, resetting, sql.LevelDefault)
	if _, err := tx.tokens.Consume(ctx, resetPurpose, presented.digests(), t0); err != nil {
		t.Fatal(err)
	}
	replaced := started(func() error { return outside.tokens.Replace(ctx, next.token(), t0) })
	blockedBy(t, admin, replacing, replaced, tx.held)
	if n, err := tx.tokens.Invalidate(ctx, resetPurpose, "s", t0); err != nil || n != 1 {
		t.Errorf("Invalidate after the Consume = (%d, %v), want the 1 other token", n, err)
	}
	if err := errors.Join(tx.end(tx.Commit), replaced.wait(t)); err != nil {
		t.Error(err)
	}
	requireLive(t, admin, next)
}

// Under a stricter level the second of two transactions keeps the snapshot it began with
// after it has waited, and does not see the token of the first. The lock is a write, so
// the second fails; an advisory lock would let it leave two live tokens (CWE-367).
func TestTokenStore_StrictIsolationNeverLeavesTwoLive(t *testing.T) {
	t.Parallel()
	for name, level := range map[string]sql.IsolationLevel{"repeatable read": sql.LevelRepeatableRead, "serializable": sql.LevelSerializable} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pools := onPostgres.migratedAll(t, options{}, options{}, options{})
			admin, ctx := pools[0], t.Context()
			if err := newStores(t, admin.handle(t)).tokens.Insert(ctx, holder(1).token(), t0); err != nil {
				t.Fatal(err)
			}
			first, second := credentialBegin(t, pools[1], level), credentialBegin(t, pools[2], level)
			for _, tx := range []*credentialTx{first, second} { // a transaction takes its snapshot at its first statement
				if _, err := tx.tokens.Find(ctx, resetPurpose, holder(1).digests(), t0); err != nil {
					t.Fatal(err)
				}
			}
			if err := first.tokens.Replace(ctx, holder(2).token(), t0); err != nil {
				t.Fatal(err)
			}
			call := started(func() error { return second.tokens.Replace(ctx, holder(3).token(), t0) })
			blockedBy(t, admin, pools[2], call, first.held)
			if err := first.end(first.Commit); err != nil {
				t.Fatal(err)
			}
			requireCode(t, "the second Replace", call.wait(t), serializationCode)
			if err := second.Rollback(); err != nil {
				t.Fatal(err)
			}
			requireLive(t, admin, holder(2))
		})
	}
}

// Consume cannot lock the subject of a row that is not there yet. When an Import commits
// one between its lock and its UPDATE, a transaction that writes for the subject next can
// deadlock. The database ends one of the two, and neither has granted anything.
func TestTokenStore_ImportInsideConsume_FailsClosed(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{}, options{})
	admin, resetting, importing, replacing := pools[0], pools[1], pools[2], pools[3]
	ctx, moved, next := t.Context(), holder(1), holder(2)
	importer, outside := newStores(t, importing.handle(t)), newStores(t, replacing.handle(t))
	resetting.w.on(func(_ context.Context, e event) error {
		if e.phase == before && strings.HasPrefix(e.text, "UPDATE goauth_tokens") && strings.Contains(e.text, "digest IN") {
			return importer.tokens.Import(ctx, moved.token(), moved.digests(), t0)
		}
		return nil
	})
	tx := credentialBegin(t, resetting, sql.LevelDefault)
	got, err := tx.tokens.Consume(ctx, resetPurpose, moved.digests(), t0)
	resetting.w.unhook()
	if err != nil || got.Subject != "s" {
		t.Fatalf("Consume = (%+v, %v), want the record that was moved in meanwhile", got, err)
	}
	replaced := started(func() error { return outside.tokens.Replace(ctx, next.token(), t0) })
	blockedBy(t, admin, replacing, replaced, tx.held)
	_, unitErr := tx.tokens.Invalidate(ctx, resetPurpose, "s", t0) // the subject's row, which the Replace holds
	end := tx.Commit
	if unitErr != nil {
		end = tx.Rollback
	}
	if err = tx.end(end); err != nil {
		t.Fatal(err)
	}
	replaceErr := replaced.wait(t)
	switch {
	case unitErr != nil && replaceErr == nil:
		requireCode(t, "Invalidate", unitErr, deadlockCode)
		if _, err = importer.tokens.Consume(ctx, resetPurpose, moved.digests(), t0); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the reset, repeated = %v, want store.ErrNotFound: the Replace ended its token", err)
		}
	case unitErr == nil && replaceErr != nil:
		requireCode(t, "Replace", replaceErr, deadlockCode)
		if err = outside.tokens.Replace(ctx, next.token(), t0); err != nil {
			t.Errorf("the Replace, repeated: %v", err)
		}
	default:
		t.Fatalf("Invalidate = %v and Replace = %v, want one of them to be ended", unitErr, replaceErr)
	}
	requireLive(t, admin, next)
}

func tokenManager(t *testing.T, r *keyring.Ring) *token.Manager {
	t.Helper()
	m, err := token.New(token.Config{Ring: r, Audit: audit.Discard(), Purpose: resetPurpose, TTL: time.Hour, Older: token.KeepOlder})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The attack: one secret is moved in for two subjects by instances of which each has
// another active key, at the same moment. Neither sees the other's row, so the secret has
// two live records, and whoever holds it would get into the account that is found first
// (a confused deputy, CWE-441).
func TestTokenStore_OneSecretForTwoSubjects_GrantsNeither(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	admin, holding, second := pools[0], pools[1], pools[2]
	ctx, old, fresh := t.Context(), ringKey(t, "old"), ringKey(t, "fresh")
	before, after, alone := tokenManager(t, ring(t, old, fresh)), tokenManager(t, ring(t, fresh, old)), tokenManager(t, ring(t, old))
	presented := keyring.NewSecret(base64.RawURLEncoding.EncodeToString(roundtrip.Bytes(t, 32)))
	request := func(subject string) token.ImportRequest {
		r := token.ImportRequest{Subject: subject, IssuedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour)}
		r.Token = presented
		return r
	}
	one, two, s := newStores(t, holding.handle(t)), newStores(t, second.handle(t)), newStores(t, admin.handle(t))
	h := holding.w.hold(t)
	held := started(func() error { return before.Import(ctx, one.tokens, request("first"), t0) })
	h.wait(t)
	if err := after.Import(ctx, two.tokens, request("second"), t0); err != nil {
		t.Fatalf("the Import for the second subject: %v", err)
	}
	h.release()
	if err := held.wait(t); err != nil {
		t.Fatalf("the Import for the first subject: %v", err)
	}
	if n := admin.count(t, "goauth_tokens WHERE used_at IS NULL"); n != 2 {
		t.Fatalf("%d live records of the secret, want the 2 that this test is about", n)
	}
	refused := func(what string, grant token.Grant, err error) {
		t.Helper()
		if !errors.Is(err, token.ErrInvalidToken) || grant.Subject != "" {
			t.Errorf("%s = (%+v, %v), want token.ErrInvalidToken and no grant", what, grant, err)
		}
	}
	grant, err := after.Check(ctx, s.tokens, presented, t0)
	refused("Check", grant, err)
	grant, err = after.Consume(ctx, s.tokens, presented, t0)
	refused("Consume", grant, err)
	requireLive(t, admin)
	grant, err = alone.Consume(ctx, s.tokens, presented, t0)
	refused("Consume once a key has left the ring", grant, err)
}

func TestTokenStore_SubjectsCompareAsBytes(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		subjects := []string{"caf\u00e9", "cafe\u0301", "CAF\u00c9", "caf\u00e9 ", " caf\u00e9", "caf%", "caf_"}
		tokens := make([]arg, len(subjects))
		for i, subject := range subjects {
			tokens[i] = arg{subject: subject, id: []byte{byte(i)}, at: t0}
			if err := s.tokens.Insert(ctx, tokens[i].token(), t0); err != nil {
				t.Fatal(err)
			}
		}
		next := tokens[0]
		next.id = []byte{100}
		if err := s.tokens.Replace(ctx, next.token(), t0); err != nil {
			t.Fatal(err)
		}
		tokens[0] = next
		requireLive(t, p, tokens...)
		for i, a := range tokens {
			if i%2 == 0 {
				if n, err := s.tokens.Invalidate(ctx, resetPurpose, a.subject, t0); n != 1 || err != nil {
					t.Errorf("Invalidate of %q = (%d, %v), want its 1 token", a.subject, n, err)
				}
			} else if got, err := s.tokens.Consume(ctx, resetPurpose, a.digests(), t0); err != nil || got.Subject != a.subject {
				t.Errorf("Consume = (%q, %v), want the token of %q", got.Subject, err, a.subject)
			}
			requireLive(t, p, tokens[i+1:]...)
		}
	})
}

// A Consume that marked two rows is refused and keeps its marks: a row left live would be
// granted once the other is gone.
func TestTokenStore_TwoLiveMatchesCommitTheMarks(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		one, two := arg{subject: "one", id: []byte{1}}, arg{subject: "two", id: []byte{2}}
		both := []keyring.Digest{one.digest(), two.digest()}
		again := func(t *testing.T) {
			t.Helper()
			mustExec(t, p, `DELETE FROM goauth_tokens`)
			if err := errors.Join(s.tokens.Insert(t.Context(), one.token(), t0), s.tokens.Insert(t.Context(), two.token(), t0)); err != nil {
				t.Fatal(err)
			}
			p.w.forget()
		}
		refused := func(t *testing.T, s stores) {
			t.Helper()
			if got, err := s.tokens.Consume(t.Context(), resetPurpose, both, t0); !errors.Is(err, store.ErrNotFound) || !isZero(got) {
				t.Errorf("Consume of two = (%+v, %v), want store.ErrNotFound", got, err)
			}
		}
		t.Run("unbound", func(t *testing.T) { //nolint:paralleltest // one database for the three
			again(t)
			refused(t, s)
			if want := []string{"Begin", d.marks(lockOwners), d.marks(consumeLinks), "Commit"}; !slices.Equal(p.w.trace(), want) {
				t.Errorf("it ran %q, want %q", p.w.trace(), want)
			}
			requireLive(t, p)
		})
		t.Run("a commit that fails", func(t *testing.T) { //nolint:paralleltest // see above
			again(t)
			p.w.failAt(4, before)
			got, err := s.tokens.Consume(t.Context(), resetPurpose, both, t0)
			p.w.unhook()
			requireFault(t, "Consume of two whose commit fails", got, err)
			requireLive(t, p, one, two)
		})
		for _, commits := range []bool{true, false} {
			t.Run(map[bool]string{true: "bound and committed", false: "bound and rolled back"}[commits], func(t *testing.T) { //nolint:paralleltest // see above
				again(t)
				tx, h := newBound(t, p, t.Context())
				refused(t, newStores(t, h))
				if want := []string{"Begin", "Savepoint", d.marks(lockOwners), d.marks(consumeLinks), "Release"}; !slices.Equal(p.w.trace(), want) {
					t.Errorf("it ran %q, want %q", p.w.trace(), want)
				}
				if commits {
					if err := tx.Commit(); err != nil {
						t.Fatal(err)
					}
					requireLive(t, p)
					return
				}
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				requireLive(t, p, one, two)
			})
		}
	})
}

// consumeWaits holds the first of two Consume of one token before its commit. The second
// waits, and has the token only when the first rolls back (replay, CWE-294).
func consumeWaits(t *testing.T, d db, commits bool, rules ...*rule) {
	t.Helper()
	pools := d.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, first, second := pools[0], pools[1], pools[2]
	ctx, a := t.Context(), holder(1)
	if err := newStores(t, admin.handle(t)).tokens.Insert(ctx, a.token(), t0); err != nil {
		t.Fatal(err)
	}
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
	consume := func(s stores) *running {
		return started(func() error { _, err := s.tokens.Consume(ctx, resetPurpose, a.digests(), t0); return err })
	}
	holding := consume(one)
	h.wait(t)
	waiting := consume(two)
	blockedBy(t, admin, second, waiting, h)
	h.release()
	firstErr, secondErr := holding.wait(t), waiting.wait(t)
	if commits && (firstErr != nil || !errors.Is(secondErr, store.ErrNotFound)) {
		t.Errorf("the first commits: (%v, %v), want nil and store.ErrNotFound", firstErr, secondErr)
	}
	if !commits && (!errors.Is(firstErr, errInjected) || secondErr != nil) {
		t.Errorf("the first rolls back: (%v, %v), want its failure and the token", firstErr, secondErr)
	}
	requireLive(t, admin)
}

func TestTokenStore_ConsumeWaitsForTheFirst(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for _, commits := range []bool{true, false} {
			t.Run(map[bool]string{true: "committed", false: "rolled back"}[commits], func(t *testing.T) {
				t.Parallel()
				consumeWaits(t, d, commits)
			})
		}
	})
}

func TestTokenStore_EncodedColumns(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, a := newStores(t, p.handle(t)), t.Context(), holder(1)
		read := func(what string, want token.Record) {
			t.Helper()
			var digest, binding []byte
			var purpose, subject string
			var issued, expires int64
			var used sql.NullInt64
			if err := p.QueryRowContext(t.Context(), `SELECT `+linkColumns+` FROM goauth_tokens`).Scan(&digest, &purpose, &subject, &binding, &issued, &expires, &used); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(digest, want.Digest) || purpose != string(want.Purpose) || subject != want.Subject || !bytes.Equal(binding, want.Binding) ||
				(binding == nil) != (len(want.Binding) == 0) || issued != want.IssuedAt.UnixMicro() || expires != want.ExpiresAt.UnixMicro() ||
				used.Valid == want.UsedAt.IsZero() || used.Valid && used.Int64 != want.UsedAt.UnixMicro() {
				t.Errorf("%s is stored as %x, %q, %q, %x, %d, %d, %+v; the record is %+v", what, digest, purpose, subject, binding, issued, expires, used, want)
			}
			mustExec(t, p, `DELETE FROM goauth_tokens`)
		}
		for what, binding := range map[string][]byte{"a nil binding": nil, "an empty binding": {}, "a binding with a NUL": {0, 1}} {
			r := a.token()
			r.Binding = binding
			if err := s.tokens.Insert(ctx, r, t0); err != nil {
				t.Fatal(err)
			}
			got, err := s.tokens.Find(ctx, resetPurpose, a.digests(), t0)
			if err != nil || (got.Binding == nil) != (len(binding) == 0) {
				t.Errorf("%s comes back as %#v, %v", what, got.Binding, err)
			}
			read(what, r)
		}
		r := a.token()
		r.UsedAt = t0.Add(-time.Microsecond)
		if err := s.tokens.Insert(ctx, r, t0); err != nil {
			t.Fatal(err)
		}
		read("a used token", r)
	})
}

// Sweep deletes expired tokens and no other: a used one that was moved in is what refuses
// its secret a second time.
func TestTokenPurge_DeletesOnlyExpired(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, now := newStores(t, p.handle(t)), t.Context(), t0.Add(time.Hour)
		for n, tc := range []struct{ expires, used time.Time }{
			{now, time.Time{}}, {now, t0}, {now.Add(-time.Microsecond), time.Time{}}, {now.Add(-time.Microsecond), t0},
		} {
			r := holder(byte(n)).token()
			r.ExpiresAt, r.UsedAt = tc.expires, tc.used
			if err := s.tokens.Insert(ctx, r, t0); err != nil {
				t.Fatal(err)
			}
		}
		// One microsecond before the live ones end.
		if got, err := sqlstore.Sweep(ctx, s.on(), now.Add(-time.Microsecond), 10); err != nil || got != (sqlstore.Swept{Tokens: 2}) {
			t.Fatalf("Sweep = %+v, %v, want the 2 tokens that have expired", got, err)
		}
		for n, want := range []error{store.ErrDuplicate, store.ErrDuplicate, nil, nil} {
			if err := s.tokens.Import(ctx, holder(byte(n)).token(), holder(byte(n)).digests(), now); !errors.Is(err, want) {
				t.Errorf("Import of the token %d after the sweep = %v, want %v", n, err, want)
			}
		}
	})
}

// Run by a clock that is ahead, Sweep takes what has expired at its own instant and
// nothing else. For the other instances some of those links were still good:
// they end early, and nobody is let in.
func TestTokenPurge_ClockAheadTakesExactlyWhatIsDue(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, ahead := newStores(t, p.handle(t)), t.Context(), t0.Add(10*time.Minute)
		expires := []time.Time{t0.Add(time.Microsecond), ahead.Add(-time.Microsecond), ahead, t0.Add(time.Hour)}
		for n, at := range expires {
			r := holder(byte(n)).token()
			r.ExpiresAt = at
			if err := s.tokens.Insert(ctx, r, t0); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := sqlstore.Sweep(ctx, s.on(), ahead, 10); err != nil || got != (sqlstore.Swept{Tokens: 3}) {
			t.Fatalf("Sweep ten minutes ahead = %+v, %v, want the 3 tokens that are due then", got, err)
		}
		for n, want := range []error{store.ErrNotFound, store.ErrNotFound, store.ErrNotFound, nil} { // by a clock that is right
			if _, err := s.tokens.Consume(ctx, resetPurpose, holder(byte(n)).digests(), t0); !errors.Is(err, want) {
				t.Errorf("Consume of the token that expires at %v = %v, want %v", expires[n].Sub(t0), err, want)
			}
		}
	})
}
