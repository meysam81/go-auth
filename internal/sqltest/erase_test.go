package sqltest

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/totp"
)

// erasedTables are the tables that DeleteSubject clears, in its order.
var erasedTables = []string{
	"goauth_tokens", "goauth_challenges", "goauth_challenge_counters", "goauth_totp",
	"goauth_recovery_codes", "goauth_recovery_sheets", "goauth_webauthn_credentials", "goauth_webauthn_handles",
}

func deletionsOfSubject() []string {
	statements := make([]string, len(erasedTables))
	for i, table := range erasedTables {
		statements[i] = `DELETE FROM ` + table + ` WHERE subject = ?`
	}
	return statements
}

// plainRow is one row of a table that is written around the stores.
type plainRow struct {
	table  string
	values map[string]any
}

func (p *pool) put(t *testing.T, rows ...plainRow) { t.Helper(); putInto(t, p.d, p, rows...) }

func putInto(t *testing.T, d db, q sqlstore.DBTX, rows ...plainRow) {
	t.Helper()
	for _, r := range rows {
		columns := slices.Sorted(maps.Keys(r.values))
		args := make([]any, len(columns))
		for i, column := range columns {
			args[i] = r.values[column]
		}
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(columns)), ", ")
		mustExec(t, q, d.marks(`INSERT INTO `+r.table+` (`+strings.Join(columns, ", ")+`) VALUES (`+marks+`)`), args...)
	}
}

// credentialRows are what seed does not give a subject: a token that is used and expired, and
// a used code. n tells the subjects apart.
func credentialRows(subject string, n byte) []plainRow {
	at := t0.UnixMicro()
	return []plainRow{
		{"goauth_tokens", map[string]any{
			"digest": []byte{2, n}, "purpose": "reset", "subject": subject, "issued_at": at, "expires_at": at, "used_at": at,
		}},
		{"goauth_recovery_codes", map[string]any{"subject": subject, "digest": []byte{2}, "used_at": at}},
	}
}

// seedEverything writes the nth world and gives both of its subjects a row of every kind.
func seedEverything(t *testing.T, p *pool, n byte) world {
	t.Helper()
	w := seed(t, newStores(t, p.handle(t)), n)
	p.put(t, credentialRows(w.held.subject, 2*n)...)
	p.put(t, credentialRows(w.taken.subject, 2*n+1)...)
	return w
}

func (p *pool) of(t *testing.T, table, subject string) int {
	t.Helper()
	return p.count(t, table+" WHERE subject = ?", subject)
}

// credentialsOf counts what a subject holds in each table that DeleteSubject clears.
func (p *pool) credentialsOf(t *testing.T, subject string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range erasedTables {
		out[table] = p.of(t, table, subject)
	}
	return out
}

func TestDeleteSubject_RemovesEveryCredential(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		w := seedEverything(t, p, 1)
		subject, other := w.held.subject, w.taken.subject
		s := newStores(t, p.handle(t))
		others := p.credentialsOf(t, other)
		for table, n := range others {
			if n == 0 || p.of(t, table, subject) == 0 {
				t.Fatalf("the subjects have %d and %d rows of %s, want some of each", p.of(t, table, subject), n, table)
			}
		}
		kept := map[string]int{
			"goauth_attempts": 2, "goauth_attempt_marks": 1, "goauth_flows": 2, "goauth_session_tokens": 6, "goauth_families": 2,
			"goauth_subjects WHERE purged_at IS NOT NULL": 1, "goauth_subjects WHERE purged_at IS NULL": 2,
		}
		p.requireRows(t, "before", kept)
		if err := sqlstore.DeleteSubject(t.Context(), s.on(), subject); err != nil {
			t.Fatal(err)
		}
		for table, n := range p.credentialsOf(t, subject) {
			if n != 0 {
				t.Errorf("%d rows of the subject are left in %s", n, table)
			}
		}
		if after := p.credentialsOf(t, other); !maps.Equal(after, others) {
			t.Errorf("the other subject has %v, want %v", after, others)
		}
		p.requireRows(t, "a deletion that leaves sessions, the tombstone and what names no subject", kept)
		// The tombstone of a subject that was purged before stays one.
		purgedSubject := purged(w).subject
		if err := sqlstore.DeleteSubject(t.Context(), s.on(), purgedSubject); err != nil {
			t.Fatal(err)
		}
		if n := p.count(t, "goauth_subjects WHERE subject = ? AND purged_at = ?", purgedSubject, t0.UnixMicro()); n != 1 {
			t.Error("the tombstone is gone, or was moved")
		}
	})
}

// tableColumns returns the columns of every table of the library, as the database lists them.
func (p *pool) tableColumns(t *testing.T) map[string][]string {
	t.Helper()
	text := `SELECT m.name, c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c WHERE m.type = 'table' AND m.name LIKE 'goauth%'`
	if p.d.dialect == sqlstore.Postgres {
		text = `SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name LIKE 'goauth%'`
	}
	rows, err := p.QueryContext(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for rows.Next() {
		var table, column string
		if err = rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], column)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil || len(out) == 0 {
		t.Fatalf("%d tables, %v", len(out), err)
	}
	return out
}

// withoutSubject are the tables in which nothing says whose a row is: the keys and the
// payloads in the first three are the application's, and the last one is the migrator's.
var withoutSubject = []string{"goauth_attempt_marks", "goauth_attempts", "goauth_flows", "goauth_schema"}

// eraseAll is what an application calls when an account is deleted.
func eraseAll(ctx context.Context, h sqlstore.Handle, s *sqlstore.SessionStore, subject string) error {
	if err := s.Purge(ctx, subject, t0); err != nil {
		return err
	}
	return sqlstore.DeleteSubject(ctx, h, subject)
}

// rowsOf counts what a subject and its family hold in every table that names one of the two,
// as the schema has them, but for the tombstone.
func (p *pool) rowsOf(t *testing.T, subject, family string) map[string]int {
	t.Helper()
	var none []string
	out := map[string]int{}
	for table, columns := range p.tableColumns(t) {
		switch {
		case table == "goauth_subjects":
			out[table] = p.count(t, "goauth_subjects WHERE subject = ? AND purged_at IS NULL", subject)
		case slices.Contains(columns, "subject"):
			out[table] = p.of(t, table, subject)
		case slices.Contains(columns, "family"):
			out[table] = p.count(t, table+" WHERE family = ?", family)
		default:
			none = append(none, table)
		}
	}
	slices.Sort(none)
	if !slices.Equal(none, withoutSubject) {
		t.Errorf("the tables without a subject and a family are %v, want %v: say how an erasure finds what is in a new one", none, withoutSubject)
	}
	return out
}

// erasedWhole fails when anything in the database is the subject's but its tombstone.
func (p *pool) erasedWhole(t *testing.T, subject, family string) {
	t.Helper()
	for table, n := range p.rowsOf(t, subject, family) {
		if n != 0 {
			t.Errorf("%d rows of the subject are left in %s", n, table)
		}
	}
	if n := p.count(t, "goauth_subjects WHERE subject = ? AND purged_at IS NOT NULL", subject); n != 1 {
		t.Errorf("%d tombstones of the subject, want 1", n)
	}
}

// The tables come from the schema, so one that a later step adds and that names a subject
// fails this test twice: until the seed writes a row in it, and until the erasure deletes it.
func TestErasure_LeavesNoRowOfTheSubject(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		w := seedEverything(t, p, 1)
		s := newStores(t, p.handle(t))
		for table, n := range p.rowsOf(t, w.held.subject, w.held.family()) {
			if n == 0 {
				t.Errorf("the subject holds nothing in %s before the erasure, so nothing shows whether it is cleared", table)
			}
		}
		if err := eraseAll(t.Context(), s.on(), s.sessions, w.held.subject); err != nil {
			t.Fatal(err)
		}
		p.erasedWhole(t, w.held.subject, w.held.family())
		if n := p.of(t, "goauth_families", w.taken.subject); n != 1 {
			t.Errorf("the other subject has %d families, want 1", n)
		}
	})
}

// A table that a later step adds must not be forgotten.
func TestDeleteSubject_NamesEveryTableWithASubject(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		p.w.forget()
		if err := sqlstore.DeleteSubject(t.Context(), s.on(), "s"); err != nil {
			t.Fatal(err)
		}
		ran := p.w.trace()
		for table, columns := range p.tableColumns(t) {
			cleared := slices.Contains(ran, d.marks(`DELETE FROM `+table+` WHERE subject = ?`))
			// Purge deletes families, and the subject's row is the lock and the tombstone.
			want := slices.Contains(columns, "subject") && table != "goauth_families" && table != "goauth_subjects"
			if cleared != want {
				t.Errorf("DeleteSubject clears %s: %v, want %v", table, cleared, want)
			}
		}
	})
}

// The attack: an erasure breaks off, and a session is left that no credential stands
// behind and that nobody can end. Every step fails in turn, and takes its connection with
// it as a crash does. The sessions go first, so whenever a credential is gone nobody can
// sign in, and no session works.
func TestErasure_OrderLeavesNoUsableSession(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, erase := range map[string]func(t *testing.T, p *pool, subject string) error{
			"each on its own": func(t *testing.T, p *pool, subject string) error {
				t.Helper()
				s := newStores(t, p.handle(t))
				return eraseAll(t.Context(), s.on(), s.sessions, subject)
			},
			"in one transaction": func(t *testing.T, p *pool, subject string) error {
				t.Helper()
				return inTransaction(t.Context(), p.handle(t), func(ctx context.Context, h sqlstore.Handle, _ stores) error {
					s, err := sqlstore.NewSessionStore(h)
					if err != nil {
						return err
					}
					return eraseAll(ctx, h, s, subject)
				})
			},
		} {
			for _, when := range []phase{before, after} {
				t.Run(name+", "+string(when), func(t *testing.T) {
					t.Parallel()
					p := d.migrated(t, options{})
					ends := map[bool]int{}
					for nth := 1; ; nth++ {
						w := seedEverything(t, p, byte(nth))
						a := w.held
						whole := p.credentialsOf(t, a.subject)
						events := 0
						p.w.on(func(_ context.Context, e event) error {
							if e.phase == before {
								events++
							}
							if events > nth || events == nth && (e.phase == when || when == before) {
								return driver.ErrBadConn
							}
							return nil
						})
						err := erase(t, p, a.subject)
						p.w.unhook()
						if err == nil {
							if events != nth-1 {
								t.Fatalf("the erasure succeeded after %d events, of which number %d failed", events, nth)
							}
							break
						}
						if events < nth { // or every later turn would end so too, and there is no last one
							t.Fatalf("the erasure failed after %d events, of which none was made to: %v", events, err)
						}
						gone := !maps.Equal(p.credentialsOf(t, a.subject), whole)
						ends[gone]++
						s := newStores(t, p.handle(t))
						live := p.count(t, "goauth_families WHERE subject = ? AND state IN (1, 2)", a.subject)
						again := a
						again.flow, again.id = "again", []byte{0xee, byte(nth)}
						createErr := s.sessions.Create(t.Context(), again.session(), again.row(again.head(), 1, session.TokenPending), t0)
						if gone && (live != 0 || !errors.Is(createErr, session.ErrPurged)) {
							t.Errorf("a failure %s event %d: a credential is gone, %d sessions live, and a sign-in answers %v", when, nth, live, createErr)
						}
						if err = erase(t, p, a.subject); err != nil {
							t.Errorf("the erasure repeated after a failure %s event %d: %v", when, nth, err)
						}
						p.erasedWhole(t, a.subject, a.family())
					}
					if ends[false] == 0 {
						t.Error("no failure left the credentials whole")
					}
				})
			}
		}
	})
}

func TestErasure_TwiceChangesNothingMore(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		w := seedEverything(t, p, 1)
		s := newStores(t, p.handle(t))
		all := func() string {
			var b strings.Builder
			for line := range strings.Lines(p.snapshot(t)) {
				if !strings.HasPrefix(line, "goauth_subjects") { // its rev counts the locks
					b.WriteString(line)
				}
			}
			return b.String()
		}
		var once string
		for i := range 2 {
			if err := eraseAll(t.Context(), s.on(), s.sessions, w.held.subject); err != nil {
				t.Fatal(err)
			}
			p.erasedWhole(t, w.held.subject, w.held.family())
			if i == 0 {
				once = all()
			} else if twice := all(); twice != once {
				t.Errorf("a second erasure changed\n%s\nto\n%s", once, twice)
			}
		}
	})
}

func TestDeleteSubject_OfASubjectWithoutRows(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		if err := sqlstore.DeleteSubject(t.Context(), s.on(), "nobody"); err != nil {
			t.Fatal(err)
		}
		// Its row is the lock, and no tombstone: the subject can sign in.
		p.requireRows(t, "a subject without rows", map[string]int{"goauth_subjects WHERE purged_at IS NULL": 1, "goauth_subjects": 1})
		a := arg{subject: "nobody", flow: "f", id: []byte{1}}
		if err := s.sessions.Create(t.Context(), a.session(), a.row(a.head(), 1, session.TokenPending), t0); err != nil {
			t.Errorf("Create after it: %v", err)
		}
	})
}

// expiring returns one row of every kind that Sweep deletes, all of which end at an
// instant, with an id made from name.
func expiring(name string, at time.Time) []plainRow {
	end, begun := at.UnixMicro(), at.Add(-time.Hour).UnixMicro()
	flow := func(kind string, usedAt any) plainRow {
		return plainRow{"goauth_flows", map[string]any{"id": kind + name, "kind": "k", "payload": []byte{}, "expires_at": end, "used_at": usedAt}}
	}
	link := func(kind string, usedAt any) plainRow {
		return plainRow{"goauth_tokens", map[string]any{
			"digest": []byte(kind + name), "purpose": "p", "subject": "s", "issued_at": begun, "expires_at": end, "used_at": usedAt,
		}}
	}
	rows := make([]plainRow, 0, 16)
	rows = append(rows,
		flow("unused ", nil), flow("used ", begun), link("unused ", nil), link("used ", begun),
		plainRow{"goauth_challenges", map[string]any{
			"id": name, "token": []byte(name), "subject": "s", "class": 1, "action": "", "session": name, "stage": "", "methods": "[]", "proofs": "[]",
			// It cannot be used any more, and is kept until its hard end.
			"since": "", "attempts": 0, "created_at": begun, "expires_at": begun, "hard_expires_at": end,
		}},
		plainRow{"goauth_challenge_counters", map[string]any{"subject": "s", "class": 1, "session": name, "used": 1, "window_ends": end}},
		plainRow{"goauth_attempts", map[string]any{"k": name, "n": 1, "reset_at": end}},
		totpRow("enrolling "+name, 1, totp.Pending, end),
	)
	for state := range 3 {
		id := fmt.Sprintf("state %d %s", state+1, name)
		rows = append(rows, familyRow(id, state+1, begun, end)...)
	}
	return rows
}

// sealedColumn holds the sealed key of an authenticator.
const sealedColumn = "secret"

// totpRow is an authenticator of a subject in a slot, 1 for the pending one and 2 for the
// current one. end is an instant, or nil for none.
func totpRow(subject string, slot int, state totp.State, end any) plainRow {
	return plainRow{"goauth_totp", map[string]any{
		"subject": subject, "slot": slot, "id": "a", sealedColumn: oneByte, "state": int(state), "last_step": 0, "failures": 0, "created_at": 1, "expires_at": end,
	}}
}

// familyRow is a family of a state with a rotated and a current token.
func familyRow(id string, state int, begun, end int64) []plainRow {
	tokenRow := func(kind string, tokenState int, rotatedAt any) plainRow {
		return plainRow{"goauth_session_tokens", map[string]any{
			"family": id, "digest": []byte(kind + id), "state": tokenState, "generation": 1, "created_at": begun, "rotated_at": rotatedAt,
		}}
	}
	return []plainRow{
		{"goauth_families", map[string]any{
			"family": id, "subject": "s", "state": state, "generation": 2, "methods": "[]", "proofs": "[]", "fingerprint": "", "stand_in": 0,
			"auth_time": begun, "created_at": begun, "last_seen_at": begun, "expires_at": end, "attrs_version": 0, "attrs_rev": 0,
		}},
		tokenRow("rotated ", 3, begun), tokenRow("current ", 1, nil),
	}
}
