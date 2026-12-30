package token_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// bare returns a Manager without a prefix, for secrets of an earlier format.
func bare(tb testing.TB, keys ...keyring.Key) *token.Manager {
	tb.Helper()
	cfg := config(tb)
	cfg.Prefix = ""
	cfg.Ring = ringOf(tb, keys...)
	return newManager(tb, cfg)
}

func TestImport_HexSecretVerifies(t *testing.T) {
	t.Parallel()
	m, st := bare(t, keyOf(t, "k1")), newSpy()
	req := importRequest(hex.EncodeToString(random(t, 32)))
	if err := m.Import(t.Context(), st, req, now); err != nil {
		t.Fatal(err)
	}
	r := st.made()[0].record
	if !r.ExpiresAt.Equal(req.ExpiresAt) || !r.IssuedAt.Equal(req.IssuedAt) || !r.UsedAt.IsZero() || r.Purpose != "reset" {
		t.Errorf("record = %+v, want the instants of the request, unused", r)
	}
	for _, v := range verifiers {
		g, err := v.call(t.Context(), m, st, req.Token, now)
		if err != nil || g.Subject != subject || !bytes.Equal(g.Binding, binding) || !g.IssuedAt.Equal(req.IssuedAt) {
			t.Fatalf("%s = (%+v, %v), want what was moved in", v.name, g, err)
		}
	}
	g, err := m.Consume(t.Context(), st, req.Token, now)
	wantRefused(t, "the second Consume", g, err)
}

// Version 1.1.0 and 1.1.1 stored the token itself, 32 bytes in base64url. A Manager
// without a Prefix takes one; a Manager with a Prefix refuses it and writes nothing.
func TestImport_TokenOfVersion1(t *testing.T) {
	t.Parallel()
	raw := append([]byte{0xfb, 0xef, 0xff}, random(t, 29)...) // the two characters hexadecimal lacks
	req := importRequest(base64.RawURLEncoding.EncodeToString(raw))
	m, st := bare(t, keyOf(t, "k1")), newSpy()
	if err := m.Import(t.Context(), st, req, now); err != nil {
		t.Fatal(err)
	}
	if g, err := m.Consume(t.Context(), st, req.Token, now); err != nil || g.Subject != subject {
		t.Errorf("Consume = (%+v, %v), want the subject of the request", g, err)
	}
	prefixed, untouched := newManager(t, config(t)), newSpy()
	plainError(t, "under a prefix", prefixed.Import(t.Context(), untouched, req, now))
	if untouched.methods() != "" {
		t.Errorf("a refused token reached the store: %s", untouched.methods())
	}
}

func wantAlreadyMoved(tb testing.TB, what string, err error) {
	tb.Helper()
	if !errors.Is(err, store.ErrDuplicate) || errors.Is(err, token.ErrInvalidToken) || errors.Is(err, store.ErrNotFound) {
		tb.Fatalf("%s: error = %v, want store.ErrDuplicate", what, err)
	}
}

// The answer that a secret was moved before is one answer, with what the store said as
// text. Beside a sentinel of another meaning it is no answer: an error that carries both
// is an outage (CWE-755).
func TestImport_AlreadyMovedMatchesNothingElse(t *testing.T) {
	t.Parallel()
	m, st := newManager(t, config(t)), newSpy()
	run := func(beside error) error {
		st.answers = map[string]answer{"Import": {err: fmt.Errorf("unique index: %w", errors.Join(store.ErrDuplicate, beside))}}
		err := methods(keyring.NewSecret("rst_" + printable(t, 43)))["Import"](t, m, st, now)
		if err == nil || !strings.Contains(err.Error(), "unique index") {
			t.Errorf("error = %v, want one that says what the store said", err)
		}
		return err
	}
	wantAlreadyMoved(t, "Import", run(store.ErrNotFound))
	for _, other := range []error{token.ErrInvalidToken, audit.ErrNotRecorded} {
		plainError(t, "Import, and the answer comes with "+other.Error(), run(other))
	}
}

// A digest names its key, so a second run after a rotation makes a digest the
// store has never seen.
func TestImport_SecondRunAfterRotationRefused(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	before, after, st := bare(t, k1), bare(t, k2, k1), newSpy()
	req := importRequest(hex.EncodeToString(random(t, 32)))
	if err := before.Import(t.Context(), st, req, now); err != nil {
		t.Fatal(err)
	}
	wantAlreadyMoved(t, "the second run", before.Import(t.Context(), st, req, now))
	wantAlreadyMoved(t, "the second run after a rotation", after.Import(t.Context(), st, req, now))
	if _, err := after.Consume(t.Context(), st, req.Token, now); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*token.Manager{before, after} {
		g, err := m.Consume(t.Context(), st, req.Token, now)
		wantRefused(t, "a second Consume", g, err)
	}
}

// The attack: use a link, then have the move run again (replay, CWE-294).
func TestImport_SpentSecretNeverRevives(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	before, after := bare(t, k1), bare(t, k2, k1)
	for name, second := range map[string]*token.Manager{"the same key": before, "a rotation": after} {
		st := newSpy()
		req := importRequest(hex.EncodeToString(random(t, 32)))
		if err := before.Import(t.Context(), st, req, now); err != nil {
			t.Fatal(err)
		}
		if _, err := before.Consume(t.Context(), st, req.Token, now); err != nil {
			t.Fatal(err)
		}
		for _, at := range []time.Time{now, now.Add(2 * ttl)} { // the second one lies behind the first expiry
			again := req
			again.ExpiresAt = at.Add(ttl)
			wantAlreadyMoved(t, "a spent secret, with "+name, second.Import(t.Context(), st, again, at))
			g, err := second.Consume(t.Context(), st, req.Token, at)
			wantRefused(t, "a spent secret, with "+name, g, err)
		}
	}
}

// What is left, pinned as documented: an instance whose ring lacks the key of the first
// import sees neither that import nor that the secret was spent. With the key in its ring,
// which is there before any instance writes under it, the second import is refused.
func TestImport_WithoutTheKeyOfTheFirstImportSeesNone_CWE294(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	promoted, behind, received := bare(t, k2, k1), bare(t, k1), bare(t, k1, k2)
	st := newSpy()
	req := importRequest(hex.EncodeToString(random(t, 32)))
	if err := promoted.Import(t.Context(), st, req, now); err != nil {
		t.Fatal(err)
	}
	if _, err := promoted.Consume(t.Context(), st, req.Token, now); err != nil {
		t.Fatal(err)
	}
	wantAlreadyMoved(t, "where the key was received", received.Import(t.Context(), st, req, now))
	g, err := received.Consume(t.Context(), st, req.Token, now)
	wantRefused(t, "where the key was received", g, err)

	if err = behind.Import(t.Context(), st, req, now); err != nil {
		t.Fatalf("the documentation says that this import is not refused: %v", err)
	}
	if g, err = behind.Consume(t.Context(), st, req.Token, now); err != nil || g.Subject != subject {
		t.Errorf("the documentation says that this is granted: %+v, %v", g, err)
	}
}

// The attack: a faulty move takes one secret in for two accounts at once, from two
// instances with another active key, and its holder is let into the one that the
// store finds first (confused deputy, CWE-441). Two rows cannot say whose it is,
// so it is nobody's, also once a key is gone and one row is all there is to see.
func TestImport_OneSecretForTwoSubjectsGrantsNothing(t *testing.T) {
	t.Parallel()
	k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
	one, other := bare(t, k1, k2), bare(t, k2, k1)
	for name, edit := range map[string]func(*token.ImportRequest){
		"two subjects":                 func(r *token.ImportRequest) { r.Subject = "account-2" },
		"one subject and two bindings": func(r *token.ImportRequest) { r.Binding = []byte("another address") },
	} {
		for _, first := range verifiers {
			st, apart := newSpy(), newSpy()
			req := importRequest(hex.EncodeToString(random(t, 32)))
			if err := one.Import(t.Context(), st, req, now); err != nil {
				t.Fatal(err)
			}
			again := req
			edit(&again)
			// Neither move sees the row of the other.
			if err := other.Import(t.Context(), apart, again, now); err != nil {
				t.Fatal(err)
			}
			if err := st.MemoryStore.Insert(t.Context(), apart.made()[0].record, now); err != nil {
				t.Fatal(err)
			}
			log := &spyLog{}
			for _, ring := range [][]keyring.Key{{k1, k2}, {k2, k1}} {
				cfg := config(t)
				cfg.Prefix, cfg.Audit, cfg.Ring = "", log, ringOf(t, ring...)
				g, err := first.call(t.Context(), newManager(t, cfg), st, req.Token, now)
				wantRefused(t, name+": "+first.name, g, err)
			}
			want := audit.TokenRefused{Purpose: "reset", Reason: audit.ReasonUnknown}
			if got := log.logged(); len(got) != 2 || got[0] != want || got[1] != want {
				t.Errorf("%s: %s logged %+v, want %+v for each call and nothing else", name, first.name, got, want)
			}
			g, err := one.Consume(t.Context(), st, req.Token, now)
			wantRefused(t, name+": Consume after "+first.name, g, err)
			for _, key := range []keyring.Key{k1, k2} {
				for _, v := range verifiers {
					g, err := v.call(t.Context(), bare(t, key), st, req.Token, now)
					wantRefused(t, name+": "+v.name+" with one key left, after the refusal", g, err)
				}
			}
		}
	}
}

func TestImport_HandsEveryKeysDigest(t *testing.T) {
	t.Parallel()
	keys := []keyring.Key{keyOf(t, "k1"), keyOf(t, "k2"), keyOf(t, "k3"), keyOf(t, "k4")}
	for n := 1; n <= len(keys); n++ {
		m, st := bare(t, keys[:n]...), newSpy()
		req := importRequest(printable(t, 43))
		if err := m.Import(t.Context(), st, req, now); err != nil {
			t.Fatal(err)
		}
		want, err := ringOf(t, keys[:n]...).Candidates("token.reset", []byte(req.Token.Reveal()))
		if err != nil {
			t.Fatal(err)
		}
		c := st.made()[0]
		if !slices.EqualFunc(c.digests, want, keyring.Digest.Equal) || !c.record.Digest.Equal(want[0]) || !c.now.Equal(now) {
			t.Errorf("%d keys: the store got %d digests and a record of another", n, len(c.digests))
		}
	}
}

func TestImport_RefusesBadRequest(t *testing.T) {
	t.Parallel()
	edits := map[string]func(*token.ImportRequest){
		"a binding of 1025 bytes":         func(r *token.ImportRequest) { r.Binding = make([]byte, 1025) },
		"no IssuedAt":                     func(r *token.ImportRequest) { r.IssuedAt = time.Time{} },
		"IssuedAt at ExpiresAt":           func(r *token.ImportRequest) { r.IssuedAt = r.ExpiresAt },
		"IssuedAt after ExpiresAt":        func(r *token.ImportRequest) { r.IssuedAt = r.ExpiresAt.Add(1) },
		"no ExpiresAt":                    func(r *token.ImportRequest) { r.ExpiresAt = time.Time{} },
		"ExpiresAt at now":                func(r *token.ImportRequest) { r.ExpiresAt = now },
		"ExpiresAt before now":            func(r *token.ImportRequest) { r.ExpiresAt = now.Add(-1) },
		"ExpiresAt 30 days and 1 ns away": func(r *token.ImportRequest) { r.ExpiresAt = now.Add(30*24*time.Hour + 1) },
	}
	for name, s := range malformed(t) {
		edits["a token: "+name] = func(r *token.ImportRequest) { r.Token = keyring.NewSecret(s) }
	}
	for name, s := range badSubjects() {
		edits["a subject: "+name] = func(r *token.ImportRequest) { r.Subject = s }
	}
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m, st := newManager(t, cfg), newSpy()
	for name, edit := range edits {
		req := importRequest("rst_" + printable(t, 43))
		edit(&req)
		err := m.Import(t.Context(), st, req, now)
		plainError(t, name, err)
		if s := req.Token.Reveal(); len(s) > 4 && strings.Contains(err.Error(), s) {
			t.Errorf("%s: the error repeats the token", name)
		}
	}
	if st.methods() != "" || len(log.logged()) != 0 {
		t.Errorf("a refused request reached the store (%s) or the log", st.methods())
	}
}

func TestImport_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	m := newManager(t, config(t))
	for name, edit := range map[string]func(*token.ImportRequest){
		"a token of 22 bytes":         func(r *token.ImportRequest) { r.Token = keyring.NewSecret("rst_" + printable(t, 18)) },
		"a token of 256 bytes":        func(r *token.ImportRequest) { r.Token = keyring.NewSecret("rst_" + printable(t, 252)) },
		"ExpiresAt 1 ns after now":    func(r *token.ImportRequest) { r.ExpiresAt = now.Add(1) },
		"ExpiresAt 30 days after now": func(r *token.ImportRequest) { r.ExpiresAt = now.Add(30 * 24 * time.Hour) },
		"IssuedAt 1 ns earlier":       func(r *token.ImportRequest) { r.IssuedAt = r.ExpiresAt.Add(-1) },
		"a subject of 255 bytes":      func(r *token.ImportRequest) { r.Subject = strings.Repeat("s", 255) },
		"a binding of 1024 bytes":     func(r *token.ImportRequest) { r.Binding = make([]byte, 1024) },
	} {
		st := newSpy()
		req := importRequest("rst_" + printable(t, 43))
		edit(&req)
		if err := m.Import(t.Context(), st, req, now); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g, err := m.Consume(t.Context(), st, req.Token, now); err != nil || g.Subject != req.Subject {
			t.Errorf("%s: Consume = %v", name, err)
		}
	}
}
