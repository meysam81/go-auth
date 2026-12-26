package sqltest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// Many units at once, on a data source name that asks for no immediate lock. A unit
// that read before it took the lock would fail at once.
func TestUnit_LocksBeforeReadingOnSQLite(t *testing.T) {
	t.Parallel()
	for _, m := range methods {
		if !m.unit {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			p := onSQLite.migrated(t, options{conns: suitePool})
			s := newStores(t, p.handle(t))
			args := make([]arg, 32)
			for i := range args {
				args[i] = arg{subject: fmt.Sprintf("s%d", i/2), id: []byte{1, byte(i)}, handle: []byte{1, byte(i / 2)}, at: t0}
				if m.name == "CredentialStore.Delete" {
					if err := s.creds.Insert(t.Context(), args[i].credential()); err != nil {
						t.Fatal(err)
					}
				}
			}
			for i := range args {
				args[i] = m.prepared(t, s, args[i])
			}
			if err := together(len(args), func(i int) error { _, err := m.call(t.Context(), s, args[i]); return err }); err != nil {
				t.Errorf("32 units at once: %v", err)
			}
		})
	}
}

// writer holds SQLite's write lock until release.
func writer(t *testing.T, p *pool) (release func()) {
	t.Helper()
	handle, h := p.handle(t), p.w.hold(t)
	unit := started(func() error {
		return handle.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
			_, err := q.ExecContext(ctx, `INSERT INTO goauth_subjects (subject, rev) VALUES ('writer', 1)`)
			return err
		})
	})
	h.wait(t)
	return func() {
		t.Helper()
		h.release()
		if err := unit.wait(t); err != nil {
			t.Errorf("the writer: %v", err)
		}
	}
}

func TestBusy_WaiterOutlivesTheWriter(t *testing.T) {
	t.Parallel()
	pools := onSQLite.migratedAll(t, options{conns: 4}, options{})
	s := newStores(t, pools[0].handle(t))
	w := seed(t, s, 1)
	release := writer(t, pools[1])
	pools[0].w.forget()
	names := []string{"FlowStore.Put", "FlowStore.Take", "CredentialStore.Insert", "CredentialStore.RecordAssertion"}
	calls := make([]*running, len(names))
	for i, name := range names {
		m := methodNamed(t, name)
		calls[i] = started(func() error {
			result, err := m.call(t.Context(), s, m.outcomes[0].arg(w))
			if err == nil && result != nil && isZero(result) {
				err = errors.New(name + " answered the zero value")
			}
			return err
		})
	}
	for deadline := time.Now().Add(overlapLimit); len(pools[0].w.trace()) < len(calls); {
		pause(t, deadline, "the four calls did not reach their first statement")
	}
	release()
	for _, call := range calls {
		if err := call.wait(t); err != nil {
			t.Error(err)
		}
	}
	for _, e := range pools[0].w.events() {
		if e.err != nil {
			t.Errorf("%s: %v", describe(e), e.err)
		}
	}
}

func TestBusy_TimeoutIsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	pools := onSQLite.migratedAll(t, options{params: map[string]string{"busy_timeout": "1"}}, options{})
	s := newStores(t, pools[0].handle(t))
	w := seed(t, s, 1)
	was := pools[0].snapshot(t)
	release := writer(t, pools[1])
	for _, m := range methods {
		if !m.writes {
			continue
		}
		result, err := m.call(t.Context(), s, m.outcomes[0].arg(w))
		requireFault(t, m.name, result, err)
		if err == nil || !strings.Contains(err.Error(), "SQLITE_BUSY") {
			t.Errorf("%s = %v, want the busy database", m.name, err)
		}
	}
	pools[0].requireUnchanged(t, "a busy database", was)
	release()
	for _, m := range methods {
		if _, err := m.call(t.Context(), s, w.fresh); err != nil && !matchesSentinel(err) {
			t.Errorf("%s after the writer: %v", m.name, err)
		}
	}
}

func TestBusy_ReadersDoNotWait(t *testing.T) {
	t.Parallel()
	pools := onSQLite.migratedAll(t, options{params: map[string]string{"busy_timeout": "1"}}, options{})
	s := newStores(t, pools[0].handle(t))
	w := seed(t, s, 1)
	release := writer(t, pools[1])
	defer release()
	for _, m := range methods {
		if m.writes {
			continue
		}
		if result, err := m.call(t.Context(), s, w.held); err != nil || isZero(result) {
			t.Errorf("%s beside a writer = (%v, %v)", m.name, result, err)
		}
	}
}

// documentedPragmas reads the settings that the package tells an application to use.
func documentedPragmas(t *testing.T) map[string]string {
	t.Helper()
	params := map[string]string{}
	for name := range sqlitePragmas {
		_, value, ok := strings.Cut(documented(t, "PRAGMA "+name+" ="), " = ")
		if !ok {
			t.Fatalf("the package documentation gives no value for %s", name)
		}
		params[name] = value
	}
	return params
}

func TestSQLite_DocumentedSettings(t *testing.T) {
	t.Parallel()
	params := documentedPragmas(t)
	p := onSQLite.migrated(t, options{conns: 4, params: params})
	want := map[string]string{"busy_timeout": params["busy_timeout"], "journal_mode": strings.ToLower(params["journal_mode"]), "synchronous": "2"}
	if params["synchronous"] != "FULL" || params["journal_mode"] != "WAL" || params["busy_timeout"] != "60000" {
		t.Errorf("the documented settings are %v", params)
	}
	for range 4 {
		conn, err := p.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() }) //nolint:errcheck,gosec // held, so that each turn gets another one
		for name, value := range want {
			var got string
			if err = conn.QueryRowContext(t.Context(), `PRAGMA `+name).Scan(&got); err != nil || got != value {
				t.Errorf("%s = (%q, %v), want %q on every connection", name, got, err, value)
			}
		}
	}
	t.Run("round", func(t *testing.T) { //nolint:paralleltest // its parent is parallel
		p := onSQLite.migrated(t, options{conns: 2, params: params})
		s := newStores(t, p.handle(t))
		for i, m := range methods {
			if result, err := m.call(t.Context(), s, m.outcomes[0].arg(seed(t, s, byte(i)))); err != nil || result != nil && isZero(result) {
				t.Errorf("%s = (%v, %v)", m.name, result, err)
			}
		}
	})
}

var errNotApplied = errors.New("not applied")

// applied is the error of a call that has to apply.
func applied(ok bool, err error) error {
	if err == nil && !ok {
		return errNotApplied
	}
	return err
}

// round is what one of many callers does with ids of its own. A call that answers that
// the database is busy has written nothing, and is made again.
type round struct {
	longest atomic.Int64 // the longest single call
	busy    atomic.Int64 // calls that waited out the busy timeout
}

func (r *round) run(ctx context.Context, s stores, a arg) error {
	for _, step := range []struct {
		name string
		call func() error
	}{
		{"Put", func() error {
			return s.flows.Put(ctx, a.flow, store.Flow{Kind: "k", Payload: []byte(a.flow), ExpiresAt: a.at.Add(time.Hour)}, a.at)
		}},
		{"Take", func() error { _, err := s.flows.Take(ctx, a.flow, "k", a.at); return err }},
		{"Session Create", func() error {
			return s.sessions.Create(ctx, a.session(), a.row(a.head(), 1, session.TokenPending), a.at)
		}},
		{"Activate", func() error {
			return applied(s.sessions.Activate(ctx, session.Activation{Family: a.family(), Digest: a.head()}, a.at))
		}},
		{"Rotate", func() error {
			r := a.rotation(a.head())
			r.Next.Generation = 2
			got, err := s.sessions.Rotate(ctx, r, a.at)
			return applied(got.Outcome == session.RotateRotated, err)
		}},
		{"Session Revoke", func() error { return applied(s.sessions.Revoke(ctx, a.subject, a.family(), a.at)) }},
		{"Challenge Create", func() error { return s.challenges.Create(ctx, a.challenge(), a.at) }},
		{"Challenge Spend", func() error {
			r := a.attempt()
			r.Charges[0].Counter.Session = a.flow // half of the callers share a subject
			got, err := s.challenges.Spend(ctx, r, a.at)
			return applied(got.Outcome == challenge.OutcomeSpent, err)
		}},
		{"Challenge Advance", func() error { return applied(s.challenges.Advance(ctx, a.advance(), a.at)) }},
		{"Challenge Consume", func() error {
			return applied(s.challenges.Consume(ctx, a.challengeID(), a.nextHandoff(), nil, a.at))
		}},
		{"Insert", func() error { return s.creds.Insert(ctx, a.credential()) }},
		{"Ensure", func() error { _, err := s.handles.Ensure(ctx, a.subject, a.handle); return err }},
		{"RecordAssertion", func() error {
			applied, err := s.creds.RecordAssertion(ctx, a.update())
			if err == nil && !applied {
				err = errors.New("not applied")
			}
			return err
		}},
		{"MarkCloneSuspected", func() error { return s.creds.MarkCloneSuspected(ctx, a.subject, a.id, a.at) }},
		{"Delete", func() error { return s.creds.Delete(ctx, a.subject, a.id) }},
		{"Token Insert", func() error { return s.tokens.Insert(ctx, a.token(), a.at) }},
		{"Token Consume", func() error { _, err := s.tokens.Consume(ctx, resetPurpose, a.digests(), a.at); return err }},
		{"Hit", func() error { _, err := s.attempts.Hit(ctx, a.key(), time.Hour, a.at); return err }},
		{"Mark", func() error { return s.attempts.Mark(ctx, a.key(), a.at) }},
		{"PutPending", func() error { return s.totps.PutPending(ctx, a.pending(), a.at) }},
		// Another caller of the same subject may have enabled the record or replaced the sheet.
		{"Enable", func() error { _, err := s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 1, a.at); return err }},
		{"Sheet Replace", func() error { return s.sheets.Replace(ctx, a.sheet(), a.at) }},
		{"Spend", func() error {
			_, err := s.sheets.Spend(ctx, a.subject, a.digests(), a.at)
			if errors.Is(err, store.ErrNotFound) {
				err = nil
			}
			return err
		}},
	} {
		for {
			begun := time.Now()
			err := step.call()
			for took := int64(time.Since(begun)); ; {
				if most := r.longest.Load(); took <= most || r.longest.CompareAndSwap(most, took) {
					break
				}
			}
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "SQLITE_BUSY") {
				return fmt.Errorf("%s: %w", step.name, err)
			}
			r.busy.Add(1)
		}
	}
	return nil
}

// The settings the package documents, on a file on a disk, and 32 callers that write at
// the same moment. How long a call waits depends on the disk, so no time is asserted.
//
// With one connection the callers wait in the pool, where nothing but a context ends a
// wait, and no call is told that the database is busy. With a connection each they wait
// in SQLite, which does not serve them in turn: on a slow disk one can wait out any
// timeout. What it is told then must be true, that nothing was written.
//
// It runs alone: its disk syncs would hold up every other test of the process.
func TestSQLite_DocumentedSettingsUnderContention(t *testing.T) { //nolint:paralleltest // see above
	for _, conns := range []int{1, 32} { //nolint:paralleltest // see above
		t.Run(fmt.Sprintf("connections %d", conns), func(t *testing.T) {
			const callers = 32
			p := onSQLite.migrated(t, options{conns: conns, params: documentedPragmas(t)})
			s := newStores(t, p.handle(t))
			var r round
			if err := together(callers, func(i int) error {
				a := arg{subject: "shared", flow: fmt.Sprintf("flow-%d", i), id: []byte{1, byte(i)}, handle: []byte{1, byte(i)}, at: t0}
				if i%2 == 1 {
					a.subject = fmt.Sprintf("s%d", i)
				}
				return r.run(t.Context(), s, a)
			}); err != nil {
				t.Errorf("%d callers at once: %v", callers, err)
			}
			t.Logf("the longest call took %v, and %d calls waited out the busy timeout", time.Duration(r.longest.Load()), r.busy.Load())
			if conns == 1 && r.busy.Load() != 0 {
				t.Errorf("%d calls were told that the database is busy, with nobody else on it", r.busy.Load())
			}
			flows, handles, creds, subjects := p.count(t, "goauth_flows WHERE used_at IS NOT NULL"), p.count(t, "goauth_webauthn_handles"),
				p.count(t, "goauth_webauthn_credentials"), p.count(t, "goauth_subjects")
			if flows != callers || handles != callers/2+1 || creds != 0 || subjects != callers/2+1 {
				t.Errorf("%d used flows, %d handles, %d credentials, %d subjects, want %d, %d, 0, %d", flows, handles, creds, subjects, callers, callers/2+1, callers/2+1)
			}
		})
	}
}
