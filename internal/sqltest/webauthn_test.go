package sqltest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// one returns the only credential of the subject.
func one(t *testing.T, s stores, subject string) webauthn.Credential {
	t.Helper()
	list, err := s.creds.List(t.Context(), subject, rpID)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = (%d credentials, %v), want 1", len(list), err)
	}
	return list[0]
}

// The attack is a loss: a synced passkey keeps a zero counter, so two assertions both
// apply, and the later one without user verification must not take away what the
// earlier one proved.
func TestRecordAssertion_UVNeverLowers(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := d.migratedAll(t, options{}, options{})
		first, second := newStores(t, pools[0].handle(t)), newStores(t, pools[1].handle(t))
		for i, order := range [][]bool{{true, false}, {false, true}, {false, false}} {
			w := seed(t, first, byte(i))
			for j, s := range []stores{first, second} {
				u := w.held.update()
				u.SignCount, u.UVInitialized = 0, order[j]
				if applied, err := s.creds.RecordAssertion(t.Context(), u); !applied || err != nil {
					t.Fatalf("RecordAssertion = (%v, %v)", applied, err)
				}
			}
			if got, want := one(t, first, w.held.subject).UVInitialized, slices.Contains(order, true); got != want {
				t.Errorf("after user verification %v: UVInitialized = %v, want %v", order, got, want)
			}
		}
	})
}

// requireOnly requires that a call changed what change does to the credential of the
// first subject of w, and nothing else of either subject.
func requireOnly(t *testing.T, s stores, w world, what string, call func() error, change func(c *webauthn.Credential)) {
	t.Helper()
	want, other := one(t, s, w.held.subject), one(t, s, w.taken.subject)
	if err := call(); err != nil {
		t.Errorf("%s: %v", what, err)
	}
	change(&want)
	requireSame(t, what, one(t, s, w.held.subject), want, nil)
	requireSame(t, what+", the other subject", one(t, s, w.taken.subject), other, nil)
}

func TestConfirm_Table(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t))
		w := seed(t, s, 1)
		for _, what := range []string{"an unconfirmed credential", "a confirmed one"} {
			requireOnly(t, s, w, what, func() error { return s.creds.Confirm(t.Context(), w.held.subject, w.held.id) },
				func(c *webauthn.Credential) { c.Confirmation = webauthn.Confirmed })
		}
		for what, a := range map[string]arg{"another subject": strangers(w), "another id": {subject: w.held.subject, id: w.fresh.id}, "a prefix of the id": {subject: w.held.subject, id: w.held.id[:1]}} {
			if err := s.creds.Confirm(t.Context(), a.subject, a.id); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: %v, want store.ErrNotFound", what, err)
			}
		}
	})
}

func TestClearCloneSuspected_Table(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t))
		w := seed(t, s, 1)
		for _, what := range []string{"a marked credential", "one without a mark"} {
			requireOnly(t, s, w, what, func() error { return s.creds.ClearCloneSuspected(t.Context(), w.held.subject, w.held.id) },
				func(c *webauthn.Credential) { c.CloneSuspectedAt = time.Time{} })
		}
		for what, a := range map[string]arg{"another subject": strangers(w), "another id": {subject: w.held.subject, id: w.fresh.id}} {
			if err := s.creds.ClearCloneSuspected(t.Context(), a.subject, a.id); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: %v, want store.ErrNotFound", what, err)
			}
		}
	})
}

// revision returns how often the subject's row was taken by a unit that committed.
func (p *pool) revision(t *testing.T, subject string) int {
	t.Helper()
	var rev int
	if err := p.QueryRowContext(t.Context(), p.d.marks(`SELECT coalesce(max(rev), 0) FROM goauth_subjects WHERE subject = ?`), subject).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	return rev
}

func TestDelete_RemovesOneCredential(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		sibling := w.held
		sibling.id = []byte{4}
		if err := s.creds.Insert(t.Context(), sibling.credential()); err != nil {
			t.Fatal(err)
		}
		refuse := func(what string, a arg) {
			t.Helper()
			was := p.revision(t, a.subject)
			if err := s.creds.Delete(t.Context(), a.subject, a.id); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: %v, want store.ErrNotFound", what, err)
			}
			if got := p.revision(t, a.subject); got != was {
				t.Errorf("%s left the subject's row at revision %d, and it was %d", what, got, was)
			}
		}
		refuse("another subject's credential", strangers(w))
		refuse("an unknown id", arg{subject: w.held.subject, id: []byte{5}})
		refuse("an unknown subject", arg{subject: "nobody", id: w.held.id})
		if err := s.creds.Delete(t.Context(), w.held.subject, w.held.id); err != nil {
			t.Fatal(err)
		}
		refuse("a credential deleted before", w.held)
		if got := one(t, s, w.held.subject); !bytes.Equal(got.ID, sibling.id) {
			t.Errorf("the credential %x is left, want the sibling %x", got.ID, sibling.id)
		}
		one(t, s, w.taken.subject)
	})
}

func TestEnsure_HandleOfAnotherSubject(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		was, rev := p.snapshot(t), p.revision(t, w.fresh.subject)
		h, err := s.handles.Ensure(t.Context(), w.fresh.subject, w.held.handle)
		if !errors.Is(err, store.ErrDuplicate) || h != nil {
			t.Errorf("Ensure of another subject's handle = (%x, %v), want store.ErrDuplicate", h, err)
		}
		if got := p.revision(t, w.fresh.subject); got != rev {
			t.Errorf("the subject's row is at revision %d, and it was %d", got, rev)
		}
		p.requireUnchanged(t, "a refused Ensure", was)
		// A subject that has a handle keeps it, whoever holds the one proposed.
		if h, err = s.handles.Ensure(t.Context(), w.taken.subject, w.held.handle); err != nil || !bytes.Equal(h, w.taken.handle) {
			t.Errorf("Ensure for a subject with a handle = (%x, %v), want its own %x", h, err, w.taken.handle)
		}
	})
}

func TestEnsure_RefusesBadHandles(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		tx, h := newBound(t, p, t.Context())
		s := newStores(t, h)
		for _, size := range []int{0, 65} {
			got, err := s.handles.Ensure(t.Context(), "s", make([]byte, size))
			requireFault(t, fmt.Sprintf("a handle of %d bytes", size), got, err)
		}
		if _, err := s.handles.Ensure(t.Context(), "s", make([]byte, 64)); err != nil {
			t.Errorf("the transaction after a refusal: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Error(err)
		}
	})
}

// The columns are what another release, or another database after a copy, reads.
func TestEncodings_StoredColumns(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		n := byte(0)
		for _, tc := range []struct {
			name, column string
			change       func(c *webauthn.Credential)
			want         any
		}{
			{"no transports", "transports", func(c *webauthn.Credential) { c.Transports = nil }, "[]"},
			{"empty transports", "transports", func(c *webauthn.Credential) { c.Transports = []string{} }, "[]"},
			{"two transports", "transports", func(c *webauthn.Credential) { c.Transports = []string{"internal", "hybrid"} }, `["internal","hybrid"]`},
			{"a transport with a quote and a NUL", "transports", func(c *webauthn.Credential) { c.Transports = []string{"a\"\x00", ""} }, `["a\"\u0000",""]`},
			{"backup eligible", "backup_eligible", func(c *webauthn.Credential) { c.BackupEligible = true }, int64(1)},
			{"not backup eligible", "backup_eligible", func(*webauthn.Credential) {}, int64(0)},
			{"backed up", "backup_state", func(c *webauthn.Credential) { c.BackupState = true }, int64(1)},
			{"not backed up", "backup_state", func(*webauthn.Credential) {}, int64(0)},
			{"user verification", "uv_initialized", func(c *webauthn.Credential) { c.UVInitialized = true }, int64(1)},
			{"no user verification", "uv_initialized", func(*webauthn.Credential) {}, int64(0)},
			{"discoverable unknown", "discoverable", func(*webauthn.Credential) {}, nil},
			{"not discoverable", "discoverable", func(c *webauthn.Credential) { c.Discoverable = &no }, int64(0)},
			{"discoverable", "discoverable", func(c *webauthn.Credential) { c.Discoverable = &yes }, int64(1)},
			{"confirmed", "confirmation", func(c *webauthn.Credential) { c.Confirmation = webauthn.Confirmed }, int64(1)},
			{"unconfirmed", "confirmation", func(*webauthn.Credential) {}, int64(2)},
			{"creation", "created_at", func(*webauthn.Credential) {}, t0.UnixMicro()},
			{"never used", "last_used_at", func(*webauthn.Credential) {}, nil},
			{"used", "last_used_at", func(c *webauthn.Credential) { c.LastUsedAt = t0.Add(time.Second) }, t0.UnixMicro() + 1e6},
			{"no mark", "clone_suspected_at", func(*webauthn.Credential) {}, nil},
			{"a mark", "clone_suspected_at", func(c *webauthn.Credential) { c.CloneSuspectedAt = t0.Add(time.Second) }, t0.UnixMicro() + 1e6},
			{"the smallest counter", "sign_count", func(*webauthn.Credential) {}, int64(0)},
			{"the largest counter", "sign_count", func(c *webauthn.Credential) { c.SignCount = 1<<32 - 1 }, int64(1<<32 - 1)},
			{"no AAGUID", "aaguid", func(*webauthn.Credential) {}, make([]byte, 16)},
			{"an algorithm", "algorithm", func(*webauthn.Credential) {}, int64(-7)},
			{"a version", "version", func(*webauthn.Credential) {}, int64(2)},
		} {
			n++
			c := arg{subject: fmt.Sprintf("s%d", n), id: []byte{n}, at: t0}.credential()
			tc.change(&c)
			if err := s.creds.Insert(t.Context(), c); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			var got any
			if err := p.QueryRowContext(t.Context(), d.marks(`SELECT `+tc.column+` FROM goauth_webauthn_credentials WHERE credential_id = ?`), c.ID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%T %v", got, got) != fmt.Sprintf("%T %v", tc.want, tc.want) {
				t.Errorf("%s is stored as %T %v, want %T %v", tc.name, got, got, tc.want, tc.want)
			}
			requireSame(t, tc.name+" read back", one(t, s, c.Subject), c, nil)
		}
	})
}

// A row that was damaged, or written around the store, fails the call. Skipped, it
// would hide a passkey from its owner; read loosely, a flag nobody set would count
// towards a second factor (CWE-20).
func TestList_StoreFaults(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		// The same table without its checks, which refuse most of these rows.
		mustExec(t, p, `DROP TABLE goauth_webauthn_credentials`)
		types := map[db]string{onSQLite: "BLOB INTEGER", onPostgres: "BYTEA BIGINT"}[d]
		bytesType, intType, _ := strings.Cut(types, " ")
		columns := make([]string, 0, 17)
		table := checkedTable(t, "goauth_webauthn_credentials")
		for _, column := range table.columns {
			kind := intType
			switch table.row[column].(type) {
			case []byte:
				kind = bytesType
			case string:
				kind = "TEXT"
			}
			columns = append(columns, column+" "+kind)
		}
		mustExec(t, p, `CREATE TABLE goauth_webauthn_credentials (`+strings.Join(columns, ", ")+`)`)
		s := newStores(t, p.handle(t))
		good := with(with(table.row, "rp_id", rpID), "credential_id", []byte{7})
		if err := insertRow(t, p, table.table, table.columns, good); err != nil {
			t.Fatal(err)
		}
		one(t, s, "s") // the control
		for column, values := range map[string][]any{
			"transports":      {"", "null", `"usb"`, "{}", "[1]", "[null]", `["usb"`, `["usb"] []`, `["usb",null]`},
			"backup_eligible": {-1, 2}, "backup_state": {-1, 2}, "uv_initialized": {-1, 2}, "discoverable": {-1, 2},
			"confirmation": {0, 3, -1, 257, 258},
			"sign_count":   {-1, int64(4294967296)},
			"version":      {-1, 65536},
			"aaguid":       {make([]byte, 15), make([]byte, 17), []byte{}},
		} {
			for _, value := range values {
				if err := insertRow(t, p, table.table, table.columns, with(with(good, "credential_id", []byte{8}), column, value)); err != nil {
					t.Fatal(err)
				}
				list, err := s.creds.List(t.Context(), "s", rpID)
				requireFault(t, fmt.Sprintf("List beside %s = %v", column, value), list, err)
				mustExec(t, p, d.marks(`DELETE FROM goauth_webauthn_credentials WHERE credential_id = ?`), []byte{8})
			}
		}
		one(t, s, "s")
	})
}

const origin = "https://app.example.test"

// ceremonies is a relying party and one authenticator, on the stores given to each
// call.
type ceremonies struct {
	rp  *webauthn.RP
	key *webauthntest.Authenticator
}

func newCeremonies(t *testing.T, cfg webauthntest.AuthenticatorConfig) ceremonies {
	t.Helper()
	rp, err := webauthn.New(webauthn.Config{RPID: rpID, RPName: "Example", Origins: []string{origin}, Audit: audit.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	key, err := webauthntest.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ceremonies{rp: rp, key: key}
}

func (c ceremonies) register(t *testing.T, s stores, subject string) {
	t.Helper()
	begun, err := c.rp.BeginRegistration(t.Context(), s.flows, s.creds, s.handles, webauthn.Subject{ID: subject, Name: subject},
		webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	response, err := c.key.Register(begun.Options, origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.rp.FinishRegistration(t.Context(), s.flows, s.creds, webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: subject}, response); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
}

// passkey begins a sign-in and returns what finishes it.
func (c ceremonies) passkey(t *testing.T, s stores) (webauthn.Expect, []byte) {
	t.Helper()
	begun, err := c.rp.BeginPasskey(t.Context(), s.flows, webauthn.PasskeyOptions{Purpose: "login"})
	if err != nil {
		t.Fatalf("BeginPasskey: %v", err)
	}
	response, err := c.key.Assert(begun.Options, origin)
	if err != nil {
		t.Fatal(err)
	}
	return webauthn.Expect{FlowID: begun.FlowID, Purpose: "login"}, response
}

func TestCeremonies_OnRealDatabases(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t))
		c := newCeremonies(t, webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, SignCount: 5, CounterStep: 1})
		c.register(t, s, "owner")
		e, response := c.passkey(t, s)
		v, err := c.rp.FinishPasskey(t.Context(), s.flows, s.creds, s.handles, e, response)
		if err != nil || v.Subject != "owner" || !slices.Contains(v.Methods, amr.MFA) {
			t.Errorf("FinishPasskey = (%q, %v, %v), want the owner with two factors", v.Subject, v.Methods, err)
		}
		if _, err = c.rp.FinishPasskey(t.Context(), s.flows, s.creds, s.handles, e, response); err == nil {
			t.Error("a response was accepted twice")
		}
		begun, err := c.rp.BeginSecondFactor(t.Context(), s.flows, s.creds, s.handles, "owner", webauthn.SecondFactorOptions{Purpose: "step-up"})
		if err != nil {
			t.Fatalf("BeginSecondFactor: %v", err)
		}
		if response, err = c.key.Assert(begun.Options, origin); err != nil {
			t.Fatal(err)
		}
		v, err = c.rp.FinishSecondFactor(t.Context(), s.flows, s.creds, webauthn.Expect{FlowID: begun.FlowID, Purpose: "step-up", Subject: "owner"}, response)
		if err != nil || v.Subject != "owner" {
			t.Errorf("FinishSecondFactor = (%q, %v)", v.Subject, err)
		}
		if got := one(t, s, "owner"); got.SignCount < 7 || got.LastUsedAt.IsZero() || !got.UVInitialized {
			t.Errorf("after two assertions the credential is %+v", got)
		}
	})
}

// The library lets no canceled request drop a clone mark, and a transaction still can:
// database/sql rolls it back when the context it began with ends. The clone would sign
// in again (CWE-294).
func TestFinish_CloneMarkSurvivesOnlyADetachedContext(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 3})
		s := newStores(t, p.handle(t))
		for _, tc := range []struct {
			subject string
			begin   func(request context.Context) context.Context
			kept    bool
		}{
			{"with the request's context", func(request context.Context) context.Context { return request }, false},
			{"with a detached context", context.WithoutCancel, true},
		} {
			c := newCeremonies(t, webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, SignCount: 50, CounterStep: 1})
			c.register(t, s, tc.subject)
			c.key.SetSignCount(1) // a copy of the key that was used less
			e, response := c.passkey(t, s)
			request, hangUp := context.WithCancel(t.Context())
			taken := store.TakeFirst(request, s.flows, e.FlowID, webauthn.KindPasskey, time.Now())
			tx, err := p.BeginTx(tc.begin(request), nil)
			if err != nil {
				t.Fatal(err)
			}
			h, err := sqlstore.NewTx(tx, d.dialect)
			if err != nil {
				t.Fatal(err)
			}
			bound := newStores(t, h)
			if _, err = c.rp.FinishPasskey(request, taken, bound.creds, bound.handles, e, response); !errors.Is(err, webauthn.ErrCloneSuspected) {
				t.Fatalf("FinishPasskey with a counter that fell = %v, want webauthn.ErrCloneSuspected", err)
			}
			hangUp()
			if err = tx.Commit(); (err == nil) != tc.kept {
				t.Errorf("a transaction begun %s: Commit = %v, want it to succeed %v", tc.subject, err, tc.kept)
			}
			if kept := !one(t, s, tc.subject).CloneSuspectedAt.IsZero(); kept != tc.kept {
				t.Errorf("a transaction begun %s: the mark is kept %v, want %v", tc.subject, kept, tc.kept)
			}
		}
	})
}

// A credential that cannot be stored is refused before a statement, so that inside a
// caller's transaction it costs nothing: on PostgreSQL a check that fails would end it
// were it not for the savepoint.
func TestInsert_RefusesWhatTheSchemaRefuses(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		tx, h := newBound(t, p, t.Context())
		s := newStores(t, h)
		p.w.forget()
		tooFar := time.Unix(1<<62, 0)
		for name, change := range map[string]func(c *webauthn.Credential){
			"no id":                    func(c *webauthn.Credential) { c.ID = nil },
			"an id of 1024 bytes":      func(c *webauthn.Credential) { c.ID = make([]byte, 1024) },
			"no public key":            func(c *webauthn.Credential) { c.PublicKey = nil },
			"no confirmation":          func(c *webauthn.Credential) { c.Confirmation = webauthn.ConfirmationUnset },
			"an unknown confirmation":  func(c *webauthn.Credential) { c.Confirmation = 3 },
			"an RP ID with a NUL":      func(c *webauthn.Credential) { c.RPID = "a\x00" },
			"a transport not in UTF-8": func(c *webauthn.Credential) { c.Transports = []string{"\xff"} },
			"a creation out of range":  func(c *webauthn.Credential) { c.CreatedAt = tooFar },
			"a last use out of range":  func(c *webauthn.Credential) { c.LastUsedAt = tooFar },
			"a mark out of range":      func(c *webauthn.Credential) { c.CloneSuspectedAt = tooFar },
		} {
			c := arg{subject: "s", id: []byte{1}, at: t0}.credential()
			change(&c)
			requireFault(t, "Insert with "+name, nil, s.creds.Insert(t.Context(), c))
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("the refusals ran %q", ran)
		}
		if err := s.creds.Insert(t.Context(), arg{subject: "s", id: make([]byte, 1023), at: t0}.credential()); err != nil {
			t.Errorf("the transaction after the refusals: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Error(err)
		}
		one(t, newStores(t, p.handle(t)), "s")
	})
}
