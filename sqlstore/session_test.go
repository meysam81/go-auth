package sqlstore_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// The instants of the tests below, encoded and not.
var (
	sessionNow     = now.UnixMicro()
	sessionHour    = time.Hour.Microseconds()
	sessionTooFar  = time.Unix(math.MaxInt64, 0)
	sessionDigest  = keyring.Digest{1, 2}
	sessionDigests = []keyring.Digest{{9}, sessionDigest}
)

const sessionTooLarge = uint64(math.MaxInt64) + 1

// badSubjectTexts are the subjects that no store takes, and why.
var badSubjectTexts = map[string]string{
	"": "empty subject", strings.Repeat("a", 256): "subject longer than 255 bytes", "a\xff": "subject is not valid UTF-8", "a\x00b": "subject holds a NUL byte",
}

// badSessionIDs are the ids that no record can have.
var badSessionIDs = []string{"", strings.Repeat("a", 256), "a\xff", "a\x00b"}

func familyRecord() session.Record {
	return session.Record{
		Family: "f", Subject: "s", State: session.StateActive, Generation: 3, Methods: []amr.Method{amr.PWD, amr.OTP},
		Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{0xff}}}, Fingerprint: "stamp", FederatedStandIn: true,
		AuthTime: now.Add(-2 * time.Hour), CreatedAt: now.Add(-time.Hour), ActivateBy: now.Add(time.Hour), LastSeenAt: now,
		ExpiresAt: now.Add(3 * time.Hour), RevokedAt: now.Add(2 * time.Hour), Attrs: keyring.Sealed{5}, AttrsVersion: 65535, AttrsRev: 7,
	}
}

func familyToken() session.TokenRow {
	return session.TokenRow{
		Digest: sessionDigest, Family: "f", Generation: 3, State: session.TokenRotated, CreatedAt: now.Add(-time.Hour), RotatedAt: now, Successor: keyring.Sealed{6},
	}
}

// The columns of the two, as an insert is given them and as a select answers them.
func familyValues() []driver.Value {
	return []driver.Value{
		"f", "s", int64(2), int64(3), `["pwd","otp"]`, `[{"k":1,"id":"_w"}]`, "stamp", int64(1),
		sessionNow - 2*sessionHour, sessionNow - sessionHour, sessionNow + sessionHour, sessionNow, sessionNow + 3*sessionHour, sessionNow + 2*sessionHour,
		int64(65535), int64(7), []byte{5},
	}
}

func tokenValues() []driver.Value {
	return []driver.Value{[]byte{1, 2}, int64(3), int64(3), sessionNow - sessionHour, sessionNow, []byte{6}}
}

func rekeyOfFamily() session.Rekey {
	next := familyToken()
	next.State, next.RotatedAt, next.Successor = session.TokenCurrent, time.Time{}, nil
	return session.Rekey{
		Family: "f", Subject: "s", Generation: 2, Next: next, Methods: []amr.Method{amr.HWK}, Fingerprint: "again",
		AuthTime: now.Add(-time.Hour), DropRotatedSince: now.Add(-2 * time.Hour),
	}
}

func rotationOfFamily() session.Rotation {
	next := familyToken()
	next.Digest, next.Generation, next.State, next.RotatedAt, next.Successor = keyring.Digest{7}, 4, session.TokenPending, time.Time{}, nil
	return session.Rotation{
		Family: "f", Presented: sessionDigest, Next: next, Successor: keyring.Sealed{8}, Grace: 10 * time.Second, Skew: time.Second, PendingFor: 5 * time.Second,
	}
}

func newSessionStore(t *testing.T, h sqlstore.Handle) *sqlstore.SessionStore {
	t.Helper()
	s, err := sqlstore.NewSessionStore(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewSessionStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewSessionStore(sqlstore.Handle{})
	requireRefusal(t, "NewSessionStore of the zero handle", err, "NewSessionStore: the zero Handle")
	if s != nil {
		t.Error("NewSessionStore returned a store beside its error")
	}
}

// sessionCalls is every method of s with what succeeds, at an instant.
func sessionCalls(ctx context.Context, s *sqlstore.SessionStore, at time.Time) map[string]func() ([]any, error) {
	return map[string]func() ([]any, error){
		"SessionStore.Create": func() ([]any, error) { return nil, s.Create(ctx, familyRecord(), familyToken(), at) },
		"SessionStore.Activate": func() ([]any, error) {
			ok, err := s.Activate(ctx, session.Activation{Family: "f", Digest: sessionDigest, Fingerprint: "again"}, at)
			return answers(ok), err
		},
		"SessionStore.Get":    func() ([]any, error) { r, err := s.Get(ctx, "f"); return answers(r), err },
		"SessionStore.Lookup": func() ([]any, error) { r, row, err := s.Lookup(ctx, sessionDigests); return answers(r, row), err },
		"SessionStore.Rekey":  func() ([]any, error) { ok, err := s.Rekey(ctx, rekeyOfFamily(), at); return answers(ok), err },
		"SessionStore.Revoke": func() ([]any, error) { ok, err := s.Revoke(ctx, "s", "f", at); return answers(ok), err },
		"SessionStore.RevokeSubject": func() ([]any, error) {
			n, err := s.RevokeSubject(ctx, "s", "other", at)
			return answers(n), err
		},
		"SessionStore.Rotate":          func() ([]any, error) { r, err := s.Rotate(ctx, rotationOfFamily(), at); return answers(r), err },
		"SessionStore.EraseSuccessors": func() ([]any, error) { n, err := s.EraseSuccessors(ctx, at); return answers(n), err },
		"SessionStore.Touch":           func() ([]any, error) { return nil, s.Touch(ctx, "f", at) },
		"SessionStore.List":            func() ([]any, error) { l, err := s.List(ctx, "s", at); return answers(l), err },
		"SessionStore.Purge":           func() ([]any, error) { return nil, s.Purge(ctx, "s", at) },
		"SessionStore.SetAttrs": func() ([]any, error) {
			ok, err := s.SetAttrs(ctx, "f", 7, keyring.Sealed{4}, 2, at)
			return answers(ok), err
		},
	}
}

func TestSessionStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for _, s := range []*sqlstore.SessionStore{nil, {}} {
		requireNilStores(t, sessionCalls(t.Context(), s, time.Time{}))
	}
}

// durableSessionCalls must commit on their own: a rollback of the caller's would take a
// session back that a client holds, or a detected reuse.
var durableSessionCalls = []string{
	"SessionStore.Create", "SessionStore.Activate", "SessionStore.Rekey", "SessionStore.Rotate", "SessionStore.EraseSuccessors",
}

// Every refusal answers before a statement, in one order: the store, a bound handle, the
// instant, the subject, the rest.
func TestSessionStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		bound, err := sqlstore.NewTx(new(sql.Tx), d)
		if err != nil {
			t.Fatal(err)
		}
		inTx := sessionCalls(ctx, newSessionStore(t, bound), time.Time{})
		for _, name := range durableSessionCalls {
			results, refusal := inTx[name]()
			requireRefusal(t, name+" in a transaction", refusal, name+": refused on a handle bound to a transaction")
			if !allZero(results) {
				t.Errorf("%s in a transaction: %+v beside the error", name, results)
			}
		}

		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s := newSessionStore(t, h)
		var calls []refused
		add := func(method, what, want string, call func() ([]any, error)) {
			calls = append(calls, refused{method + ", " + what, call, "SessionStore." + method + ": " + want})
		}
		instants := map[string]string{"Touch": "seen", "EraseSuccessors": "rotated before"}
		for at, want := range map[time.Time]string{{}: ": zero instant", sessionTooFar: ": instant out of range"} {
			for name, call := range sessionCalls(ctx, s, at) {
				method := strings.TrimPrefix(name, "SessionStore.")
				if method == "Get" || method == "Lookup" {
					continue
				}
				field := instants[method]
				if field == "" {
					field = "now"
				}
				add(method, "an instant", field+want, call)
			}
		}
		create := func(what, want string, at time.Time, change func(r *session.Record, row *session.TokenRow)) {
			r, row := familyRecord(), familyToken()
			change(&r, &row)
			add("Create", what, want, func() ([]any, error) { return nil, s.Create(ctx, r, row, at) })
		}
		rekey := func(what, want string, at time.Time, change func(k *session.Rekey)) {
			k := rekeyOfFamily()
			change(&k)
			add("Rekey", what, want, func() ([]any, error) { ok, err := s.Rekey(ctx, k, at); return answers(ok), err })
		}
		rotate := func(what, want string, at time.Time, change func(r *session.Rotation)) {
			r := rotationOfFamily()
			change(&r)
			add("Rotate", what, want, func() ([]any, error) { got, err := s.Rotate(ctx, r, at); return answers(got), err })
		}
		create("the instant before all else", "now: zero instant", time.Time{}, func(r *session.Record, row *session.TokenRow) { *r, *row = session.Record{}, session.TokenRow{} })
		rekey("the instant before all else", "now: zero instant", time.Time{}, func(k *session.Rekey) { *k = session.Rekey{} })
		rotate("the instant before all else", "now: zero instant", time.Time{}, func(r *session.Rotation) { *r = session.Rotation{Next: session.TokenRow{Family: "x"}} })
		for subject, want := range badSubjectTexts {
			create("a bad subject before the rest", want, now, func(r *session.Record, _ *session.TokenRow) { *r = session.Record{Subject: subject} })
			rekey("a bad subject before the rest", want, now, func(k *session.Rekey) { *k = session.Rekey{Subject: subject} })
			add("Revoke", "a bad subject", want, func() ([]any, error) { ok, err := s.Revoke(ctx, subject, "", now); return answers(ok), err })
			add("RevokeSubject", "a bad subject", want, func() ([]any, error) {
				n, err := s.RevokeSubject(ctx, subject, "\x00", now)
				return answers(n), err
			})
			add("List", "a bad subject", want, func() ([]any, error) { l, err := s.List(ctx, subject, now); return answers(l), err })
			add("Purge", "a bad subject", want, func() ([]any, error) { return nil, s.Purge(ctx, subject, now) })
		}
		for id, want := range map[string]string{"": "empty family", "\x00": "family holds a NUL byte", strings.Repeat("a", 256): "family longer than 255 bytes"} {
			create("a bad family id", want, now, func(r *session.Record, row *session.TokenRow) { r.Family, row.Family = id, id })
		}
		for id, want := range map[string]string{"\x00": "except holds a NUL byte", strings.Repeat("a", 256): "except longer than 255 bytes"} {
			add("RevokeSubject", "a bad except", want, func() ([]any, error) { n, err := s.RevokeSubject(ctx, "s", id, now); return answers(n), err })
		}
		for what, tc := range map[string]struct {
			want   string
			change func(r *session.Record, row *session.TokenRow)
		}{
			"a method that is not UTF-8": {"method is not valid UTF-8", func(r *session.Record, _ *session.TokenRow) { r.Methods = []amr.Method{"\xff"} }},
			"a fingerprint with a NUL":   {"fingerprint holds a NUL byte", func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = "\x00" }},
			"a generation":               {"generation: number above 2^63-1", func(r *session.Record, _ *session.TokenRow) { r.Generation = sessionTooLarge }},
			"a revision":                 {"attributes revision: number above 2^63-1", func(r *session.Record, _ *session.TokenRow) { r.AttrsRev = sessionTooLarge }},
			"no auth time":               {"auth time: zero instant", func(r *session.Record, _ *session.TokenRow) { r.AuthTime = time.Time{} }},
			"no creation":                {"created at: zero instant", func(r *session.Record, _ *session.TokenRow) { r.CreatedAt = time.Time{} }},
			"a deadline too far":         {"activate by: instant out of range", func(r *session.Record, _ *session.TokenRow) { r.ActivateBy = sessionTooFar }},
			"no last visit":              {"last seen at: zero instant", func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = time.Time{} }},
			"no expiry":                  {"expires at: zero instant", func(r *session.Record, _ *session.TokenRow) { r.ExpiresAt = time.Time{} }},
			"a revoke too far":           {"revoked at: instant out of range", func(r *session.Record, _ *session.TokenRow) { r.RevokedAt = sessionTooFar }},
			"another family's token":     {"a token of another family", func(_ *session.Record, row *session.TokenRow) { row.Family = "g" }},
			"a token generation":         {"token generation: number above 2^63-1", func(_ *session.Record, row *session.TokenRow) { row.Generation = sessionTooLarge }},
			"no token creation":          {"token created at: zero instant", func(_ *session.Record, row *session.TokenRow) { row.CreatedAt = time.Time{} }},
			"a token rotated too far":    {"token rotated at: instant out of range", func(_ *session.Record, row *session.TokenRow) { row.RotatedAt = sessionTooFar }},
		} {
			create(what, tc.want, now, tc.change)
		}
		for what, tc := range map[string]struct {
			want   string
			change func(k *session.Rekey)
		}{
			"a method that is not UTF-8": {"method is not valid UTF-8", func(k *session.Rekey) { k.Methods = []amr.Method{"\xff"} }},
			"a fingerprint":              {"fingerprint is not valid UTF-8", func(k *session.Rekey) { k.Fingerprint = "\xff" }},
			"a generation":               {"generation: number above 2^63-1", func(k *session.Rekey) { k.Generation = sessionTooLarge }},
			"no auth time":               {"auth time: zero instant", func(k *session.Rekey) { k.AuthTime = time.Time{} }},
			"no start of the window":     {"drop rotated since: zero instant", func(k *session.Rekey) { k.DropRotatedSince = time.Time{} }},
			"the next generation":        {"token generation: number above 2^63-1", func(k *session.Rekey) { k.Next.Generation = sessionTooLarge }},
			"another family's token":     {"a token of another family", func(k *session.Rekey) { k.Next.Family = "g" }},
		} {
			rekey(what, tc.want, now, tc.change)
		}
		rotate("the next generation", "token generation: number above 2^63-1", now, func(r *session.Rotation) { r.Next.Generation = sessionTooLarge })
		rotate("another family's token", "a token of another family", now, func(r *session.Rotation) { r.Next.Family = "g" })
		for _, stamp := range []amr.Fingerprint{"\x00", "\xff"} {
			add("Activate", "a fingerprint", "fingerprint ", func() ([]any, error) {
				ok, err := s.Activate(ctx, session.Activation{Family: "f", Fingerprint: stamp}, now)
				return answers(ok), err
			})
		}
		add("SetAttrs", "a revision", "revision: number above 2^63-1", func() ([]any, error) {
			ok, err := s.SetAttrs(ctx, "f", sessionTooLarge, nil, 1, now)
			return answers(ok), err
		})
		requireRefused(t, u, calls)
		requireUnknownFamilies(t, s)
		if len(u.ran) != 0 {
			t.Errorf("an id that no family can have ran %q", u.ran)
		}
	}
}

// requireUnknownFamilies calls every method with ids that no family can have, and Lookup
// with no digest: each answers as for an unknown one.
func requireUnknownFamilies(t *testing.T, s *sqlstore.SessionStore) {
	t.Helper()
	ctx := t.Context()
	for _, id := range badSessionIDs {
		if r, err := s.Get(ctx, id); !errors.Is(err, store.ErrNotFound) || !allZero(answers(r)) {
			t.Errorf("Get(%.10q) = (%+v, %v), want store.ErrNotFound", id, r, err)
		}
		k, r := rekeyOfFamily(), rotationOfFamily()
		k.Family, k.Next.Family, r.Family, r.Next.Family = id, id, id, id
		for name, call := range map[string]func() (bool, error){
			"Activate": func() (bool, error) { return s.Activate(ctx, session.Activation{Family: id}, now) },
			"Rekey":    func() (bool, error) { return s.Rekey(ctx, k, now) },
			"Revoke":   func() (bool, error) { return s.Revoke(ctx, "s", id, now) },
			"SetAttrs": func() (bool, error) { return s.SetAttrs(ctx, id, 1, nil, 1, now) },
		} {
			if ok, err := call(); ok || err != nil {
				t.Errorf("%s of the family %.10q = (%v, %v), want false", name, id, ok, err)
			}
		}
		if got, err := s.Rotate(ctx, r, now); err != nil || !slices.Equal(answers(got.Outcome, len(got.Successor), got.Generation), answers(session.RotateRefused, 0, uint64(0))) {
			t.Errorf("Rotate of the family %.10q = (%+v, %v), want refused", id, got, err)
		}
		if err := s.Touch(ctx, id, now); err != nil {
			t.Errorf("Touch of the family %.10q = %v, want nil", id, err)
		}
	}
	for _, none := range [][]keyring.Digest{nil, {}} {
		if r, row, err := s.Lookup(ctx, none); !errors.Is(err, store.ErrNotFound) || !allZero(answers(r, row)) {
			t.Errorf("Lookup of no digest = (%+v, %+v, %v), want store.ErrNotFound", r, row, err)
		}
	}
}

// What the database is asked and given, on both dialects: each argument in its place, an
// instant in microseconds, NULL for what is nothing.
func TestSessionStore_ArgumentsOfEachStatement(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	call := func(name string) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) {
			return sessionCalls(ctx, newSessionStore(t, h), now.Add(999*time.Nanosecond))["SessionStore."+name]()
		}
	}
	const active, pending, revoked = int64(session.StateActive), int64(session.StatePending), int64(session.StateRevoked)
	lock := ran{"UPDATE goauth_families SET generation = generation WHERE family", []driver.Value{"f"}}
	held := func(state int64, generation int64) reply { return row("s", state, generation, sessionNow+1) }
	putFamily := ran{"INSERT INTO goauth_families", familyValues()}
	putRow := ran{"INSERT INTO goauth_session_tokens", append([]driver.Value{"f"}, tokenValues()...)}
	lockUnpurged := ran{"INSERT INTO goauth_subjects (subject, rev) VALUES", []driver.Value{"s"}}

	bare, bareHead := familyRecord(), familyToken()
	bare.Methods, bare.Proofs, bare.ActivateBy, bare.RevokedAt, bare.Attrs, bare.FederatedStandIn = nil, nil, time.Time{}, time.Time{}, keyring.Sealed{}, false
	bareHead.Digest, bareHead.RotatedAt, bareHead.Successor = nil, time.Time{}, keyring.Sealed{}
	bareValues, bareRow := familyValues(), tokenValues()
	bare.AttrsVersion, bareValues[14] = 0, int64(0)
	bareValues[4], bareValues[5], bareValues[7], bareValues[10], bareValues[13], bareValues[16] = `[]`, `[]`, int64(0), nil, nil, nil
	bareRow[0], bareRow[4], bareRow[5] = []byte{}, nil, nil
	read, readRow := bare, bareHead // what is nothing comes back as nil
	read.Attrs, readRow.Successor = nil, nil

	rekey := ran{"UPDATE goauth_families SET generation = generation + 1, methods", []driver.Value{
		`["hwk"]`, `[]`, "again", sessionNow - sessionHour, sessionNow, "f", "s", int64(2), sessionNow,
	}}
	drop := ran{"DELETE FROM goauth_session_tokens WHERE family = ", []driver.Value{"f", sessionNow - 2*sessionHour}}
	next := ran{"INSERT INTO goauth_session_tokens", []driver.Value{"f", []byte{1, 2}, int64(1), int64(3), sessionNow - sessionHour, nil, nil}}
	mint := ran{"UPDATE goauth_families SET state = 2", []driver.Value{"f", sessionNow}}
	promote := ran{"UPDATE goauth_session_tokens SET state = 1", []driver.Value{[]byte{1, 2}, "f"}}
	retire := ran{"UPDATE goauth_session_tokens SET state = 3", []driver.Value{sessionNow, "f"}}
	clearOlder := ran{"UPDATE goauth_session_tokens SET successor = NULL WHERE family", []driver.Value{"f", int64(3)}}
	raise := ran{"UPDATE goauth_families SET generation = generation + 1, last_seen_at", []driver.Value{sessionNow, "again", "f"}}
	revoke := ran{"UPDATE goauth_families SET state = 3, revoked_at", []driver.Value{sessionNow, "f", "s"}}
	clearAll := ran{"UPDATE goauth_session_tokens SET successor = NULL WHERE family", []driver.Value{"f"}}
	look := ran{"SELECT digest", []driver.Value{"f", []byte{1, 2}}}
	dropPending := ran{"DELETE FROM goauth_session_tokens WHERE family", []driver.Value{"f"}}
	putNext := ran{"INSERT INTO goauth_session_tokens", []driver.Value{"f", []byte{7}, int64(2), int64(4), sessionNow - sessionHour, nil, nil}}
	setSuccessor := ran{"UPDATE goauth_session_tokens SET successor = ", []driver.Value{[]byte{8}, []byte{1, 2}, "f"}}
	tokenRow := func(digest byte, state session.TokenState, generation, created int64, rotated, successor driver.Value) []driver.Value {
		return []driver.Value{[]byte{digest, 2}, int64(state), generation, created, rotated, successor}
	}
	current := tokenRow(1, session.TokenCurrent, 3, sessionNow-sessionHour, nil, nil)
	rows := func(list ...[]driver.Value) reply { return reply{rows: list} }
	replayed := session.RotateResult{Outcome: session.RotateReplayed, Successor: keyring.Sealed{6}, SuccessorDigest: keyring.Digest{4, 2}, Generation: 4}

	requireStatements(t, []statements{
		{name: "Create", replies: []reply{row(int64(1)), oneRow, oneRow}, call: call("Create"), want: []ran{lockUnpurged, putFamily, putRow}, units: "BEGIN COMMIT"},
		{
			name: "Create of the least", replies: []reply{row(int64(1)), oneRow, oneRow}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) {
				return nil, newSessionStore(t, h).Create(ctx, bare, bareHead, now)
			},
			want: []ran{lockUnpurged, {putFamily.text, bareValues}, {putRow.text, append([]driver.Value{"f"}, bareRow...)}},
		},
		{name: "Create of a purged subject", replies: []reply{nothing}, call: call("Create"), want: []ran{lockUnpurged}, units: "BEGIN ROLLBACK", err: session.ErrPurged},
		{name: "Create of a held family", replies: []reply{row(int64(1)), nothing}, call: call("Create"), want: []ran{lockUnpurged, putFamily}, units: "BEGIN ROLLBACK", err: store.ErrDuplicate},
		{
			name: "Create of a held digest", replies: []reply{row(int64(1)), oneRow, nothing}, call: call("Create"), want: []ran{lockUnpurged, putFamily, putRow},
			units: "BEGIN ROLLBACK", err: store.ErrDuplicate,
		},

		{name: "Activate of a mint", replies: []reply{held(pending, 1), oneRow, oneRow}, call: call("Activate"), want: []ran{lock, mint, promote}, units: "BEGIN COMMIT", answer: answers(true)},
		{name: "Activate of a late mint", replies: []reply{held(pending, 1), nothing}, call: call("Activate"), want: []ran{lock, mint}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Activate of a mint by another digest", replies: []reply{held(pending, 1), oneRow, nothing}, call: call("Activate"), want: []ran{lock, mint, promote}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{
			name: "Activate of a rotation", replies: []reply{held(active, 3), oneRow, oneRow, {affected: 2}, oneRow}, call: call("Activate"),
			want: []ran{lock, retire, promote, clearOlder, raise}, units: "BEGIN COMMIT", answer: answers(true),
		},
		{name: "Activate of a rotation by another digest", replies: []reply{held(active, 3), oneRow, nothing}, call: call("Activate"), want: []ran{lock, retire, promote}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Activate at the expiry", replies: []reply{row("s", active, int64(3), sessionNow)}, call: call("Activate"), want: []ran{lock}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Activate of a revoked family", replies: []reply{held(revoked, 3)}, call: call("Activate"), want: []ran{lock}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Activate of an unknown family", replies: []reply{nothing}, call: call("Activate"), want: []ran{lock}, units: "BEGIN ROLLBACK", answer: answers(false)},

		{name: "Get", replies: []reply{row(familyValues()...)}, call: call("Get"), want: []ran{{"SELECT family", []driver.Value{"f"}}}, answer: answers(familyRecord())},
		{name: "Get of the least", replies: []reply{row(bareValues...)}, call: call("Get"), want: []ran{{"SELECT family", []driver.Value{"f"}}}, answer: answers(read)},
		{name: "Get of none", replies: []reply{nothing}, call: call("Get"), want: []ran{{"SELECT family", []driver.Value{"f"}}}, err: store.ErrNotFound},
		{
			name: "Lookup", replies: []reply{row(slices.Concat(familyValues(), tokenValues())...)}, call: call("Lookup"),
			want: []ran{{"SELECT f.family", []driver.Value{[]byte{9}, []byte{1, 2}}}}, answer: answers(familyRecord(), familyToken()),
		},
		{
			name: "Lookup of the least", replies: []reply{row(slices.Concat(bareValues, bareRow)...)}, answer: answers(read, readRow),
			call: func(h sqlstore.Handle) ([]any, error) {
				r, row, err := newSessionStore(t, h).Lookup(ctx, []keyring.Digest{nil})
				return answers(r, row), err
			},
			want: []ran{{"SELECT f.family", []driver.Value{[]byte{}}}},
		},
		{name: "Lookup of none", replies: []reply{nothing}, call: call("Lookup"), want: []ran{{"SELECT f.family", []driver.Value{[]byte{9}, []byte{1, 2}}}}, err: store.ErrNotFound},

		{name: "Rekey", replies: []reply{oneRow, {affected: 3}, oneRow}, call: call("Rekey"), want: []ran{rekey, drop, next}, units: "BEGIN COMMIT", answer: answers(true)},
		{name: "Rekey of another generation", replies: []reply{nothing}, call: call("Rekey"), want: []ran{rekey}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Rekey to a held digest", replies: []reply{oneRow, oneRow, nothing}, call: call("Rekey"), want: []ran{rekey, drop, next}, units: "BEGIN ROLLBACK", err: store.ErrDuplicate},

		{name: "Revoke", replies: []reply{oneRow, nothing}, call: call("Revoke"), want: []ran{revoke, clearAll}, units: "BEGIN COMMIT", answer: answers(true)},
		{name: "Revoke of none", replies: []reply{nothing}, call: call("Revoke"), want: []ran{revoke}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Revoke in a transaction", bound: true, replies: []reply{oneRow, oneRow}, call: call("Revoke"), want: []ran{revoke, clearAll}, units: "SAVEPOINT RELEASE", answer: answers(true)},
		{
			name: "RevokeSubject", replies: []reply{locked, {affected: 4}, {affected: 9}}, call: call("RevokeSubject"), units: "BEGIN COMMIT", answer: answers(4),
			want: []ran{
				lockUnpurged, {"UPDATE goauth_families SET state = 3, revoked_at", []driver.Value{sessionNow, "s", "other"}},
				{"UPDATE goauth_session_tokens SET successor = NULL WHERE successor IS NOT NULL AND family IN", []driver.Value{"s", "other"}},
			},
		},

		{
			name: "Rotate", replies: []reply{held(active, 3), rows(current), nothing, oneRow, oneRow}, call: call("Rotate"),
			want: []ran{lock, look, dropPending, putNext, setSuccessor}, units: "BEGIN COMMIT", answer: answers(session.RotateResult{Outcome: session.RotateRotated}),
		},
		{
			name: "Rotate without a successor", replies: []reply{held(active, 3), rows(current), nothing, oneRow, oneRow}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) {
				r := rotationOfFamily()
				r.Successor = nil
				got, err := newSessionStore(t, h).Rotate(ctx, r, now)
				return answers(got), err
			},
			want:   []ran{lock, look, dropPending, putNext, {setSuccessor.text, []driver.Value{nil, []byte{1, 2}, "f"}}},
			answer: answers(session.RotateResult{Outcome: session.RotateRotated}),
		},
		{
			name: "Rotate to a held digest", replies: []reply{held(active, 3), rows(current), nothing, nothing}, call: call("Rotate"),
			want: []ran{lock, look, dropPending, putNext}, units: "BEGIN ROLLBACK", err: store.ErrDuplicate,
		},
		{
			name: "Rotate over a young pending one", call: call("Rotate"), want: []ran{lock, look}, units: "BEGIN ROLLBACK",
			replies: []reply{held(active, 3), rows(tokenRow(5, session.TokenPending, 4, sessionNow, nil, nil), current)},
			answer:  answers(session.RotateResult{Outcome: session.RotateRetry}),
		},
		{
			name: "Rotate again", call: call("Rotate"), want: []ran{lock, look}, units: "BEGIN ROLLBACK", answer: answers(replayed),
			replies: []reply{held(active, 4), rows(tokenRow(4, session.TokenCurrent, 4, sessionNow, nil, nil), tokenRow(1, session.TokenRotated, 3, sessionNow, sessionNow, []byte{6}))},
		},
		{
			name: "Rotate of an old one", call: call("Rotate"), want: []ran{lock, look, revoke, clearAll}, units: "BEGIN COMMIT",
			replies: []reply{held(active, 9), rows(tokenRow(1, session.TokenRotated, 3, sessionNow, sessionNow, []byte{6})), oneRow, oneRow},
			answer:  answers(session.RotateResult{Outcome: session.RotateReuseDetected}),
		},
		{name: "Rotate of an unknown token", replies: []reply{held(active, 3), nothing}, call: call("Rotate"), want: []ran{lock, look}, units: "BEGIN ROLLBACK", answer: answers(session.RotateResult{})},
		{name: "Rotate of an unknown family", replies: []reply{nothing}, call: call("Rotate"), want: []ran{lock}, units: "BEGIN ROLLBACK", answer: answers(session.RotateResult{Outcome: session.RotateRefused})},

		{
			name: "EraseSuccessors", replies: []reply{rows([]driver.Value{"f"}, []driver.Value{"g"}), held(active, 3), {affected: 2}, nothing, oneRow}, call: call("EraseSuccessors"),
			units: "BEGIN COMMIT BEGIN COMMIT", answer: answers(3), want: []ran{
				{"SELECT DISTINCT family", []driver.Value{sessionNow}},
				lock, {"UPDATE goauth_session_tokens SET successor = NULL WHERE family", []driver.Value{"f", sessionNow}},
				{lock.text, []driver.Value{"g"}}, {"UPDATE goauth_session_tokens SET successor = NULL WHERE family", []driver.Value{"g", sessionNow}},
			},
		},
		{name: "EraseSuccessors of none", replies: []reply{nothing}, call: call("EraseSuccessors"), want: []ran{{"SELECT DISTINCT family", []driver.Value{sessionNow}}}, answer: answers(0)},
		{name: "Touch", replies: []reply{oneRow}, call: call("Touch"), want: []ran{{"UPDATE goauth_families SET last_seen_at", []driver.Value{sessionNow, "f", sessionNow}}}},
		{name: "Touch of none", replies: []reply{nothing}, call: call("Touch"), want: []ran{{"UPDATE goauth_families SET last_seen_at", []driver.Value{sessionNow, "f", sessionNow}}}},
		{
			name: "List", replies: []reply{rows(bareValues[:16], bareValues[:16])}, call: call("List"),
			want: []ran{{"SELECT family", []driver.Value{"s", sessionNow}}}, answer: answers([]session.Record{read, read}),
		},
		{name: "List of none", replies: []reply{nothing}, call: call("List"), want: []ran{{"SELECT family", []driver.Value{"s", sessionNow}}}, answer: answers([]session.Record(nil))},
		{
			name: "Purge", replies: []reply{oneRow, {affected: 2}, {affected: 5}, {affected: 2}}, call: call("Purge"), units: "BEGIN COMMIT", want: []ran{
				{"INSERT INTO goauth_subjects (subject, rev, purged_at)", []driver.Value{"s", sessionNow}}, {"UPDATE goauth_families SET state = 3 WHERE subject", []driver.Value{"s"}},
				{"DELETE FROM goauth_session_tokens", []driver.Value{"s"}}, {"DELETE FROM goauth_families", []driver.Value{"s"}},
			},
		},
		{
			name: "SetAttrs", replies: []reply{oneRow}, call: call("SetAttrs"), answer: answers(true),
			want: []ran{{"UPDATE goauth_families SET attrs", []driver.Value{[]byte{4}, int64(2), "f", int64(7), sessionNow}}},
		},
		{
			name: "SetAttrs to nothing", replies: []reply{nothing}, answer: answers(false),
			call: func(h sqlstore.Handle) ([]any, error) {
				ok, err := newSessionStore(t, h).SetAttrs(ctx, "f", 7, keyring.Sealed{}, 0, now)
				return answers(ok), err
			},
			want: []ran{{"UPDATE goauth_families SET attrs", []driver.Value{nil, int64(0), "f", int64(7), sessionNow}}},
		},
	})
}

// A row that does not decode, or an end in an error, is a fault of the store: nothing of
// it comes back, and a unit is taken back.
func TestSessionStore_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	call := func(name string) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) {
			return sessionCalls(ctx, newSessionStore(t, h), now)["SessionStore."+name]()
		}
	}
	failing := reply{err: errScripted}
	// Each column of a family in turn holds what no release of today stores.
	bad := map[int][]driver.Value{
		2: {int64(0), int64(4)}, 3: {int64(-1)}, 4: {`null`, `x`}, 5: {`null`, `[{"k":1}]`}, 7: {int64(2), int64(-1)}, 10: {"7"}, 13: {[]byte("7")},
		14: {int64(-1), int64(65536)}, 15: {int64(-1)},
	}
	family := func(tail ...driver.Value) []fault {
		faults := broken(nil, row(slices.Concat(familyValues(), tail)...), nil)
		for column, values := range bad {
			for _, value := range values {
				faults = append(faults, fault{fmt.Sprintf("column %d holds %v", column, value), []reply{changed(row(slices.Concat(familyValues(), tail)...), column, value)}})
			}
		}
		return faults
	}
	requireFaults(t, "SessionStore.Get", family(), call("Get"))
	lookup := family(tokenValues()...)
	for column, values := range map[int][]driver.Value{18: {int64(0), int64(4)}, 19: {int64(-1)}, 21: {"7"}} {
		for _, value := range values {
			lookup = append(lookup, fault{fmt.Sprintf("column %d holds %v", column, value), []reply{changed(row(slices.Concat(familyValues(), tokenValues())...), column, value)}})
		}
	}
	requireFaults(t, "SessionStore.Lookup", lookup, call("Lookup"))
	list := row(familyValues()[:16]...)
	late := reply{rows: [][]driver.Value{list.rows[0], changed(list, 2, int64(9)).rows[0]}}
	cut := list
	cut.last = errScripted
	requireFaults(t, "SessionStore.List", append(broken(nil, list, nil), fault{"the second row", []reply{late}}, fault{"the end of the rows", []reply{cut}}), call("List"))

	lock := row("s", int64(session.StateActive), int64(4), sessionNow+1)
	// What the lock answers, before anything is decided.
	locks := append(broken(nil, lock, nil), fault{"a family state of 0", []reply{changed(lock, 1, int64(0))}}, fault{"a family state of 4", []reply{changed(lock, 1, int64(4))}},
		fault{"a generation below 0", []reply{changed(lock, 2, int64(-1))}})
	head := []driver.Value{[]byte{4, 2}, int64(session.TokenCurrent), int64(4), sessionNow, nil, nil}
	old := []driver.Value{[]byte{1, 2}, int64(session.TokenRotated), int64(3), sessionNow, sessionNow, []byte{6}}
	decide := broken([]reply{lock}, row(old...), nil)
	for name, r := range map[string]reply{
		"a token state of 0": changed(row(old...), 1, int64(0)), "a token state of 4": changed(row(old...), 1, int64(4)), "a token generation below 0": changed(row(old...), 2, int64(-1)),
		"rotated at is text": changed(row(old...), 4, "7"), "no current token": row(old...), "the end of the rows": {rows: [][]driver.Value{head, old}, last: errScripted},
	} {
		decide = append(decide, fault{name, []reply{lock, r}})
	}
	presented := []driver.Value{[]byte{1, 2}, int64(session.TokenCurrent), int64(4), sessionNow, nil, nil}
	for n, r := range [][]reply{{failing}, {nothing, failing}, {nothing, oneRow, failing}, {nothing, oneRow, nothing}, {nothing, {affected: 2}}, {{uncounted: true}}} {
		decide = append(decide, fault{fmt.Sprintf("rotation %d", n), slices.Concat([]reply{lock, row(presented...)}, r)})
	}
	reuse := changed(row(old...), 2, int64(1))
	decide = append(decide, fault{"the revoke of a reuse", []reply{lock, reuse, failing}}, fault{"the clearing of a reuse", []reply{lock, reuse, oneRow, failing}})
	requireFaults(t, "SessionStore.Rotate", append(slices.Clone(locks), decide...), call("Rotate"))

	pending := row("s", int64(session.StatePending), int64(1), sessionNow+1)
	requireFaults(t, "SessionStore.Activate", append(slices.Clone(locks),
		fault{"the mint", []reply{pending, failing}}, fault{"the token of a mint", []reply{pending, oneRow, failing}},
		fault{"the current token", []reply{lock, failing}}, fault{"the pending token", []reply{lock, oneRow, failing}},
		fault{"the older successors", []reply{lock, oneRow, oneRow, failing}}, fault{"the family", []reply{lock, oneRow, oneRow, nothing, failing}},
		fault{"the family is gone", []reply{lock, oneRow, oneRow, nothing, nothing}},
	), call("Activate"))
	select1 := row("f")
	erase := make([]fault, 0, len(locks)+3)
	erase = append(erase, fault{"the look", []reply{failing}}, fault{"the erasure", []reply{select1, lock, failing}}, fault{"the count", []reply{select1, lock, {uncounted: true}}})
	for _, f := range locks {
		erase = append(erase, fault{f.name, append([]reply{select1}, f.replies...)})
	}
	requireFaults(t, "SessionStore.EraseSuccessors", erase, call("EraseSuccessors"))
	requireFaults(t, "SessionStore.Create", []fault{
		{"the lock", []reply{failing}}, {"the lock answers text", []reply{row("x")}}, {"the family", []reply{row(int64(1)), failing}}, {"two families", []reply{row(int64(1)), {affected: 2}}},
		{"the token", []reply{row(int64(1)), oneRow, failing}},
	}, call("Create"))
	requireFaults(t, "SessionStore.Rekey", []fault{{"the family", []reply{failing}}, {"the tokens", []reply{oneRow, failing}}, {"the next one", []reply{oneRow, nothing, failing}}}, call("Rekey"))
	requireFaults(t, "SessionStore.Revoke", []fault{{"the family", []reply{failing}}, {"two families", []reply{{affected: 2}}}, {"the successors", []reply{oneRow, failing}}}, call("Revoke"))
	requireFaults(t, "SessionStore.RevokeSubject", []fault{
		{"the lock", []reply{failing}}, {"the families", []reply{locked, failing}}, {"the count", []reply{locked, {uncounted: true}}}, {"the successors", []reply{locked, {affected: 2}, failing}},
	}, call("RevokeSubject"))
	requireFaults(t, "SessionStore.Purge", []fault{
		{"the mark", []reply{failing}}, {"the locks", []reply{oneRow, failing}}, {"the tokens", []reply{oneRow, oneRow, failing}}, {"the families", []reply{oneRow, oneRow, oneRow, failing}},
	}, call("Purge"))
	requireFaults(t, "SessionStore.Touch", []fault{{"the statement", []reply{failing}}, {"two families", []reply{{affected: 2}}}}, call("Touch"))
	requireFaults(t, "SessionStore.SetAttrs", []fault{{"the statement", []reply{failing}}, {"two families", []reply{{affected: 2}}}}, call("SetAttrs"))
}
