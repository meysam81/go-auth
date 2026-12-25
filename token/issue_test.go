package token_test

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

func TestIssue_TokenFormat(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"", "p", strings.Repeat("P", 32)} {
		cfg := config(t)
		cfg.Prefix = prefix
		got, err := newManager(t, cfg).Issue(t.Context(), newSpy(), token.IssueRequest{Subject: subject}, now)
		if err != nil {
			t.Fatal(err)
		}
		rest, ok := strings.CutPrefix(got.Token.Reveal(), prefix)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
		if !ok || len(rest) != 43 || err != nil || len(raw) != 32 {
			t.Errorf("prefix of %d: the token has %d characters behind it that decode to %d bytes (%v), want 43 and 32", len(prefix), len(rest), len(raw), err)
		}
		if want := now.Add(ttl); !got.ExpiresAt.Equal(want) {
			t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, want)
		}
		// A token in a log is a token (CWE-532).
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{fmt.Sprintf("%v", got), fmt.Sprintf("%+v", got), fmt.Sprintf("%#v", got), string(encoded)} {
			if strings.Contains(text, rest[:8]) || strings.Contains(text, hex.EncodeToString(raw[:4])) {
				t.Error("printing Issued shows the token")
			}
		}
	}
}

// The attack: guess a token from others (CWE-330).
func TestIssue_MintsDistinctTokens(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Older, cfg.Prefix = token.KeepOlder, ""
	m, st := newManager(t, cfg), newSpy()
	seen := make(map[string]bool)
	set, unset := make([]byte, 32), make([]byte, 32)
	for range 1000 {
		tok := issue(t, m, st, subject).Reveal()
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || seen[tok] {
			t.Fatalf("a token came twice or does not decode: %v", err)
		}
		seen[tok] = true
		for i, b := range raw {
			set[i] |= b
			unset[i] |= ^b
		}
	}
	if all := bytes.Repeat([]byte{0xff}, 32); !bytes.Equal(set, all) || !bytes.Equal(unset, all) {
		t.Errorf("some bit never changed: seen set %x, seen clear %x", set, unset)
	}
}

// leaks returns the spelling of tok that is found in what the store received.
func leaks(calls []call, prefix, tok string) string {
	rest := strings.TrimPrefix(tok, prefix)
	forms := map[string][]byte{"the token": []byte(tok), "the random part": []byte(rest)}
	if raw, err := base64.RawURLEncoding.DecodeString(rest); err == nil {
		forms["the random bytes"] = raw
	}
	for _, name := range []string{"the token", "the random part", "the random bytes"} {
		if form, ok := forms[name]; ok {
			sum := sha256.Sum256(form)
			forms["the SHA-256 of "+name] = sum[:]
		}
	}
	var got bytes.Buffer
	for i := range calls {
		c := &calls[i]
		parts := [][]byte{c.record.Digest, c.record.Binding, []byte(c.record.Subject), []byte(c.record.Purpose), []byte(c.purpose), []byte(c.subject)}
		for _, d := range c.digests {
			parts = append(parts, d)
		}
		for _, p := range parts {
			got.Write(p)
			got.WriteByte('\n')
		}
	}
	for name, form := range forms {
		for _, spelling := range []string{
			string(form), hex.EncodeToString(form), strings.ToUpper(hex.EncodeToString(form)),
			base64.RawURLEncoding.EncodeToString(form), base64.StdEncoding.EncodeToString(form),
		} {
			if bytes.Contains(got.Bytes(), []byte(spelling)) {
				return name
			}
		}
	}
	return ""
}

// The attack: read the token table, and use what is in it (F-05). A bare hash
// would still allow a precomputed table.
func TestToken_PlaintextNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	for _, older := range []token.Older{token.RevokeOlder, token.KeepOlder} {
		cfg := config(t)
		cfg.Older = older
		m, st := newManager(t, cfg), newSpy()
		tok := issue(t, m, st, subject)
		if _, err := m.Check(t.Context(), st, tok, now); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Consume(t.Context(), st, tok, now); err != nil {
			t.Fatal(err)
		}
		moved := cfg.Prefix + printable(t, 43)
		if err := m.Import(t.Context(), st, importRequest(moved), now); err != nil {
			t.Fatal(err)
		}
		calls := st.made()
		if len(calls) != 4 {
			t.Fatalf("the store received %d calls, want 4", len(calls))
		}
		for _, secret := range []string{tok.Reveal(), moved} {
			if found := leaks(calls, cfg.Prefix, secret); found != "" {
				t.Errorf("the store received %s", found)
			}
		}

		// The search finds what it looks for.
		sum := sha256.Sum256([]byte(tok.Reveal()))
		for name, planted := range map[string]call{
			"in a binding": {record: token.Record{Binding: []byte("x" + tok.Reveal())}},
			"in a digest":  {digests: []keyring.Digest{sum[:]}},
			"in a subject": {subject: hex.EncodeToString([]byte(tok.Reveal()))},
		} {
			if leaks([]call{planted}, cfg.Prefix, tok.Reveal()) == "" {
				t.Errorf("the search misses a copy %s", name)
			}
		}
	}
}

func TestIssue_RecordIsExact(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	m, st := newManager(t, cfg), newSpy()
	tok := issue(t, m, st, subject)
	calls := st.made()
	if len(calls) != 1 {
		t.Fatalf("the store received %d calls, want 1", len(calls))
	}
	digest, err := cfg.Ring.Digest("token.reset", []byte(tok.Reveal()))
	if err != nil {
		t.Fatal(err)
	}
	r := calls[0].record
	if !r.Digest.Equal(digest) || r.Purpose != "reset" || r.Subject != subject || !bytes.Equal(r.Binding, binding) {
		t.Errorf("record = %+v", r)
	}
	if !r.IssuedAt.Equal(now) || !r.ExpiresAt.Equal(now.Add(ttl)) || !r.UsedAt.IsZero() || !calls[0].now.Equal(now) {
		t.Errorf("issued %v, expires %v, used %v, now %v: want %v, one %v later, zero, and %v", r.IssuedAt, r.ExpiresAt, r.UsedAt, calls[0].now, now, ttl, now)
	}
}

// The persisted format, computed a second way: version, length and text of the
// key id, then HMAC-SHA-256 under a key that HKDF derives for this purpose, over
// the whole string, prefix included.
func TestIssue_DigestKnownAnswer(t *testing.T) {
	t.Parallel()
	master := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	}
	cfg := config(t)
	cfg.Ring = ringOf(t, keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(master))})
	m, st := newManager(t, cfg), newSpy()
	tok := issue(t, m, st, subject)

	subkey, err := hkdf.Key(sha256.New, master, nil, "go-auth/keyring/v1/mac/token.reset", 32)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, subkey)
	mac.Write([]byte(tok.Reveal()))
	want := mac.Sum([]byte{0x01, 0x02, 'k', '1'})
	if got := st.made()[0].record.Digest; !bytes.Equal(got, want) {
		t.Errorf("digest = %x, want %x", []byte(got), want)
	}
}

func TestIssue_OlderDecides(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		older  token.Older
		method string
		live   bool
	}{{token.RevokeOlder, "Replace", false}, {token.KeepOlder, "Insert", true}} {
		cfg := config(t)
		cfg.Older = tc.older
		m, st := newManager(t, cfg), newSpy()
		other, first, second := issue(t, m, st, "account-2"), issue(t, m, st, subject), issue(t, m, st, subject)
		if got, want := st.methods(), strings.Join(slices.Repeat([]string{tc.method}, 3), " "); got != want {
			t.Errorf("Older %d: the store received %s, want %s", tc.older, got, want)
		}
		g, err := m.Check(t.Context(), st, first, now)
		if tc.live {
			wantGrant(t, "the older token", subject, g, err)
		} else {
			wantRefused(t, "the older token", g, err)
		}
		g, err = m.Check(t.Context(), st, second, now)
		wantGrant(t, "the new token", subject, g, err)
		g, err = m.Check(t.Context(), st, other, now)
		wantGrant(t, "the token of another subject", "account-2", g, err)
	}
}

func TestIssue_RefusesBadRequest(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	reqs := map[string]token.IssueRequest{"a binding of 1025 bytes": {Subject: subject, Binding: make([]byte, 1025)}}
	for name, s := range badSubjects() {
		reqs["a subject: "+name] = token.IssueRequest{Subject: s}
	}
	for name, req := range reqs {
		st := newSpy()
		got, err := m.Issue(t.Context(), st, req, now)
		plainError(t, name, err)
		if !got.Token.IsZero() || !got.ExpiresAt.IsZero() || st.methods() != "" {
			t.Errorf("%s: a token came back or the store was called: %s", name, st.methods())
		}
		if req.Subject != "" && strings.Contains(err.Error(), req.Subject) {
			t.Errorf("%s: the error repeats the subject", name)
		}
	}
	if got := log.logged(); len(got) != 0 {
		t.Errorf("a refused request logged %v", got)
	}
}

func TestIssue_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	m := newManager(t, config(t))
	for name, req := range map[string]token.IssueRequest{
		"a subject of 1 byte":       {Subject: "s"},
		"a subject of 255 bytes":    {Subject: strings.Repeat("s", 255)},
		"a subject of 127 letters":  {Subject: strings.Repeat("é", 127) + "s"},
		"an empty binding":          {Subject: subject, Binding: []byte{}},
		"a binding of 1024 bytes":   {Subject: subject, Binding: bytes.Repeat([]byte{0xfe}, 1024)},
		"a binding that is no text": {Subject: subject, Binding: []byte{0xff, 0x00, 0xfe}},
	} {
		st := newSpy()
		got, err := m.Issue(t.Context(), st, req, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		g, err := m.Consume(t.Context(), st, got.Token, now)
		if err != nil || g.Subject != req.Subject || !bytes.Equal(g.Binding, req.Binding) {
			t.Errorf("%s: Consume = (%d byte subject, %d byte binding, %v)", name, len(g.Subject), len(g.Binding), err)
		}
		issued, err := m.Issue(t.Context(), st, req, now)
		if err != nil {
			t.Fatal(err)
		}
		if n, failed := m.Invalidate(t.Context(), st, req.Subject, now); failed != nil || n != 1 {
			t.Errorf("%s: Invalidate = (%d, %v), want 1", name, n, failed)
		}
		g, err = m.Check(t.Context(), st, issued.Token, now)
		wantRefused(t, name+" after Invalidate", g, err)
	}
}

// A caller's context reaches the store as it is.
func TestIssue_PassesTheContextToTheStore(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(time.Hour))
	defer cancel()
	m, st := newManager(t, config(t)), &ctxStore{}
	if _, err := m.Issue(ctx, st, token.IssueRequest{Subject: subject}, now); err != nil {
		t.Fatal(err)
	}
	if st.got != ctx {
		t.Error("Issue gave the store another context")
	}
}

// ctxStore keeps the context of its last Replace.
type ctxStore struct {
	token.Store
	got context.Context
}

func (s *ctxStore) Replace(ctx context.Context, _ token.Record, _ time.Time) error {
	s.got = ctx
	return nil
}
