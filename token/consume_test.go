package token_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

func TestConsume_ReturnsTheGrant(t *testing.T) {
	t.Parallel()
	for _, v := range verifiers {
		m, st := newManager(t, config(t)), newSpy()
		tok := issue(t, m, st, subject)
		g, err := v.call(t.Context(), m, st, tok, now)
		wantGrant(t, v.name, subject, g, err)
	}
	// A store may return the record as it was, or with the mark it wrote.
	for name, used := range map[string]time.Time{"zero": {}, "now": now} {
		m, st := newManager(t, config(t)), newSpy()
		tok := issue(t, m, st, subject)
		r := st.made()[0].record
		r.UsedAt = used
		st.answers["Consume"] = answer{record: &r}
		g, err := m.Consume(t.Context(), st, tok, now)
		wantGrant(t, "Consume of a record used at "+name, subject, g, err)
	}
}

// The attack: one link opened twice at once (CWE-367).
func TestConsume_SingleWinner(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)

	st := newSpy()
	tok := issue(t, m, st, subject)
	seam := mutant.NewSeam()
	outer := newSpy()
	outer.MemoryStore = st.MemoryStore
	// The competitor lands after the first data access of the Manager: a Consume
	// of two steps (look, then spend) would grant both.
	outer.between = seam.Between
	var errs [2]error
	ran, err := seam.Race(
		func() { _, errs[0] = m.Consume(t.Context(), outer, tok, now) },
		func() { _, errs[1] = m.Consume(t.Context(), st, tok, now) },
	)
	if err != nil || !ran {
		t.Fatalf("the second Consume did not run inside the first: %v", err)
	}
	mutant.OneWinner(t, "Consume inside a Consume", errs[:], token.ErrInvalidToken)

	raced := issue(t, m, st, subject)
	mutant.Concurrent(t, "Consume", 32, token.ErrInvalidToken, func(int) error {
		_, err := m.Consume(t.Context(), st, raced, now)
		return err
	})
	consumed := 0
	for _, e := range log.logged() {
		if e.Kind() == audit.KindTokenConsumed {
			consumed++
		}
	}
	if consumed != 2 {
		t.Errorf("%d token_consumed events for 2 tokens", consumed)
	}
}

// The attack: a verification link opened as a password reset (CWE-841).
func TestConsume_PurposeNeverCrosses(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	st := newSpy()
	managers := map[token.Purpose]*token.Manager{}
	for _, p := range []token.Purpose{"reset", "verify", "reset.x", "reset-x"} {
		own := cfg
		own.Purpose = p
		managers[p] = newManager(t, own)
	}
	for mine, m := range managers {
		tok := issue(t, m, st, subject)
		for other, n := range managers {
			if other == mine {
				continue
			}
			for _, v := range verifiers {
				g, err := v.call(t.Context(), n, st, tok, now)
				wantRefused(t, v.name+" of a "+string(mine)+" token as "+string(other), g, err)
			}
		}
		g, err := m.Consume(t.Context(), st, tok, now)
		wantGrant(t, "the right purpose after the wrong ones", subject, g, err)
	}
}

func TestConsume_PrefixNeverCrosses(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	old, st := newManager(t, cfg), newSpy()
	tok := issue(t, old, st, subject)
	cfg.Prefix = "new_"
	renamed := newManager(t, cfg)
	for _, v := range verifiers {
		before := len(st.made())
		g, err := v.call(t.Context(), renamed, st, tok, now)
		wantRefused(t, v.name+" with another prefix", g, err)
		if len(st.made()) != before {
			t.Errorf("%s with another prefix called the store", v.name)
		}
	}
	cfg.Prefix = "rst_"
	g, err := newManager(t, cfg).Consume(t.Context(), st, tok, now)
	wantGrant(t, "a second Manager with the old prefix", subject, g, err)
}

// A token lives until its expiry, not at it (CWE-613).
func TestConsume_ExpiryIsExclusive(t *testing.T) {
	t.Parallel()
	expires := now.Add(ttl)
	for _, v := range verifiers {
		for _, tc := range []struct {
			at   time.Time
			live bool
		}{{expires.Add(-time.Microsecond), true}, {expires, false}, {expires.Add(time.Microsecond), false}} {
			m, st := newManager(t, config(t)), newSpy()
			tok := issue(t, m, st, subject)
			g, err := v.call(t.Context(), m, st, tok, tc.at)
			if tc.live {
				wantGrant(t, v.name+" before expiry", subject, g, err)
			} else {
				wantRefused(t, v.name+" at or after expiry", g, err)
			}
		}
	}
}

// Two servers' clocks differ: what one refuses as expired the other may still
// spend, once.
func TestConsume_ClockStepsBack(t *testing.T) {
	t.Parallel()
	m, st := newManager(t, config(t)), newSpy()
	tok := issue(t, m, st, subject)
	g, err := m.Consume(t.Context(), st, tok, now.Add(2*ttl))
	wantRefused(t, "a clock that runs ahead", g, err)
	g, err = m.Consume(t.Context(), st, tok, now.Add(-time.Minute))
	wantGrant(t, "a clock before the issue", subject, g, err)
	g, err = m.Consume(t.Context(), st, tok, now)
	wantRefused(t, "the second spend", g, err)
}

// The attack: tell from the answer that a link existed (CWE-204).
func TestConsume_RefusalsAreOneAnswer(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Older = token.KeepOlder
	m := newManager(t, cfg)
	cfg.Purpose = "verify"
	other := newManager(t, cfg)
	for _, v := range verifiers {
		st := newSpy()
		used, gone, expired := issue(t, m, st, "used"), issue(t, m, st, "gone"), issue(t, m, st, "expired")
		if _, err := m.Consume(t.Context(), st, used, now); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Invalidate(t.Context(), st, "gone", now); err != nil {
			t.Fatal(err)
		}
		texts := map[string]bool{}
		for _, tc := range []struct {
			name string
			tok  keyring.Secret
			at   time.Time
		}{
			{"unknown", keyring.NewSecret("rst_" + printable(t, 43)), now},
			{"used", used, now},
			{"invalidated", gone, now},
			{"expired", expired, now.Add(ttl)},
			{"of another purpose", issue(t, other, st, subject), now},
		} {
			g, err := v.call(t.Context(), m, st, tc.tok, tc.at)
			wantRefused(t, v.name+" of a token that is "+tc.name, g, err)
			texts[err.Error()] = true
		}
		if len(texts) != 1 {
			t.Errorf("%s tells its refusals apart: %v", v.name, texts)
		}
		g, err := v.call(t.Context(), m, st, keyring.NewSecret("rst_"), now)
		wantRefused(t, v.name+" of a malformed token", g, err)
	}
}

// A store that hands out the wrong record must not become a bypass.
func TestConsume_StoreAnsweringAnotherRecordIsRefused(t *testing.T) {
	t.Parallel()
	for _, v := range verifiers {
		method := map[string]string{"Check": "Find", "Consume": "Consume"}[v.name]
		edits := map[string]func(*token.Record){
			"the digest of another secret": func(r *token.Record) { r.Digest = otherDigest(t) },
			"no digest":                    func(r *token.Record) { r.Digest = nil },
			"a truncated digest":           func(r *token.Record) { r.Digest = r.Digest[:len(r.Digest)-1] },
			"another purpose":              func(r *token.Record) { r.Purpose = "verify" },
			"no purpose":                   func(r *token.Record) { r.Purpose = "" },
			"no subject":                   func(r *token.Record) { r.Subject = "" },
			"no issue time":                func(r *token.Record) { r.IssuedAt = time.Time{} },
			"no expiry":                    func(r *token.Record) { r.ExpiresAt = time.Time{} },
			"an expiry at now":             func(r *token.Record) { r.ExpiresAt = now },
			"an expiry before now":         func(r *token.Record) { r.ExpiresAt = now.Add(-1) },
			"nothing at all":               func(r *token.Record) { *r = token.Record{} },
		}
		if v.name == "Check" {
			edits["a used mark"] = func(r *token.Record) { r.UsedAt = now.Add(-time.Minute) }
		}
		for name, edit := range edits {
			log := &spyLog{}
			cfg := config(t)
			cfg.Audit = log
			m, st := newManager(t, cfg), newSpy()
			tok := issue(t, m, st, subject)
			r := st.made()[0].record
			edit(&r)
			st.answers[method] = answer{record: &r}
			g, err := v.call(t.Context(), m, st, tok, now)
			plainError(t, v.name+" answered with "+name, err)
			if !isZeroGrant(g) {
				t.Errorf("%s answered with %s: grant %+v", v.name, name, g)
			}
			if got := log.logged(); len(got) != 1 {
				t.Errorf("%s answered with %s: events %v, want the issue alone", v.name, name, got)
			}
		}
	}
}

func otherDigest(tb testing.TB) keyring.Digest {
	tb.Helper()
	d, err := ringOf(tb, keyOf(tb, "k1")).Digest("token.reset", random(tb, 32))
	if err != nil {
		tb.Fatal(err)
	}
	return d
}

func TestConsume_HandsEveryKeysDigest(t *testing.T) {
	t.Parallel()
	keys := []keyring.Key{keyOf(t, "k1"), keyOf(t, "k2"), keyOf(t, "k3"), keyOf(t, "k4")}
	for n := 1; n <= len(keys); n++ {
		for _, v := range verifiers {
			cfg := config(t)
			cfg.Ring = ringOf(t, keys[:n]...)
			m, st := newManager(t, cfg), newSpy()
			tok := issue(t, m, st, subject)
			g, err := v.call(t.Context(), m, st, tok, now)
			wantGrant(t, v.name, subject, g, err)
			c := st.made()[1]
			want, err := cfg.Ring.Candidates("token.reset", []byte(tok.Reveal()))
			if err != nil {
				t.Fatal(err)
			}
			if len(want) != n || !slices.EqualFunc(c.digests, want, keyring.Digest.Equal) {
				t.Errorf("%s with %d keys handed over %d digests, want one of each key in the order of the ring", v.name, n, len(c.digests))
			}
			if id, _ := c.digests[0].KeyID(); id != "k1" {
				t.Errorf("%s: the first digest is of key %s, want the active one", v.name, id)
			}
			if c.purpose != "reset" || !c.now.Equal(now) {
				t.Errorf("%s asked for purpose %q at %v", v.name, c.purpose, c.now)
			}
		}
	}
}

// The attack: another spelling of a token gets past a check that compares
// strings and still verifies (CWE-436).
func TestConsume_OneSpelling(t *testing.T) {
	t.Parallel()
	m, st := newManager(t, config(t)), newSpy()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// A token whose spellings all differ from it.
	var tok keyring.Secret
	for tok.IsZero() || !strings.Contains(tok.Reveal()[4:], "-") || !strings.Contains(tok.Reveal()[4:], "_") {
		tok = issue(t, m, st, subject)
	}
	s := tok.Reveal()
	last := strings.IndexByte(alphabet, s[len(s)-1])
	spellings := map[string]string{
		"the unused bits set":     s[:len(s)-1] + string(alphabet[last|0x03]),
		"padding":                 s + "=",
		"the standard alphabet":   strings.NewReplacer("-", "+", "_", "/").Replace(s),
		"percent-encoded":         strings.ReplaceAll(url.QueryEscape(s), "-", "%2D"),
		"a space before":          " " + s,
		"a space after":           s + " ",
		"a newline before":        "\n" + s,
		"a newline after":         s + "\n",
		"encoded twice":           "rst_" + base64.RawURLEncoding.EncodeToString([]byte(s)),
		"in upper case":           "rst_" + strings.ToUpper(s[4:]),
		"in lower case":           strings.ToLower(s),
		"without the prefix":      s[4:],
		"with the prefix twice":   "rst_" + s,
		"a character more":        s + "A",
		"a character less":        s[:len(s)-1],
		"the last character next": s[:len(s)-1] + string(alphabet[(last+4)%64]),
	}
	for name, spelling := range spellings {
		if spelling == s {
			t.Fatalf("%s is the token itself", name)
		}
		for _, v := range verifiers {
			g, err := v.call(t.Context(), m, st, keyring.NewSecret(spelling), now)
			wantRefused(t, v.name+" of the token with "+name, g, err)
		}
	}
	g, err := m.Consume(t.Context(), st, tok, now)
	wantGrant(t, "the token itself", subject, g, err)
}

// malformed returns strings that no token of the prefix rst_ looks like.
func malformed(tb testing.TB) map[string]string {
	tb.Helper()
	rows := map[string]string{
		"empty":                     "",
		"21 bytes":                  "rst_" + printable(tb, 17),
		"257 bytes":                 "rst_" + printable(tb, 253),
		"8 MiB":                     "rst_" + strings.Repeat("a", 8<<20),
		"a missing prefix":          printable(tb, 43),
		"a partial prefix":          "rst" + strings.Repeat("a", 43),
		"a prefix in another case":  "RST_" + printable(tb, 43),
		"a prefix behind one space": " rst_" + printable(tb, 43),
	}
	for name, c := range map[string]string{"a space": " ", "0x1f": "\x1f", "0x7f": "\x7f", "a NUL": "\x00", "a newline": "\n", "0x80": "\x80"} {
		body := printable(tb, 43)
		rows[name+" first"] = c + "rst_" + body
		rows[name+" behind the prefix"] = "rst_" + c + body
		rows[name+" in the middle"] = "rst_" + body[:20] + c + body[21:]
		rows[name+" last"] = "rst_" + body[:42] + c
	}
	return rows
}

func TestPresented_OutOfBoundsNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m, st := newManager(t, cfg), newSpy()
	for name, s := range malformed(t) {
		for _, v := range verifiers {
			before := len(log.logged())
			g, err := v.call(t.Context(), m, st, keyring.NewSecret(s), now)
			wantRefused(t, v.name+" of "+name, g, err)
			events := log.logged()[before:]
			if len(events) != 1 || events[0] != audit.Event(audit.TokenRefused{Purpose: "reset", Reason: audit.ReasonMalformed}) {
				t.Errorf("%s of %s logged %v", v.name, name, events)
			}
		}
	}
	// Without a prefix the first byte is judged by the character rule alone.
	cfg.Prefix = ""
	bare := newManager(t, cfg)
	for _, c := range []string{" ", "\x1f", "\x7f", "\x00", "\x80"} {
		g, err := bare.Consume(t.Context(), st, keyring.NewSecret(c+printable(t, 42)), now)
		wantRefused(t, "a first byte outside the range", g, err)
	}
	if got := st.methods(); got != "" {
		t.Errorf("a malformed token reached the store: %s", got)
	}
}

// The attack: a token of many megabytes, copied or hashed on every request
// (CWE-770).
//
// It counts what the whole process allocates, so nothing may run beside it.
func TestPresented_HugeInputIsNotCopied(t *testing.T) { //nolint:paralleltest // it reads runtime.MemStats, which every test writes to
	m, st := newManager(t, config(t)), newSpy()
	huge := keyring.NewSecret("rst_" + strings.Repeat("a", 8<<20))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 1000 {
		if _, err := m.Consume(t.Context(), st, huge, now); !errors.Is(err, token.ErrInvalidToken) {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown >= 1<<20 {
		t.Errorf("1000 refusals of an 8 MiB string allocated %d bytes, want less than one copy of it", grown)
	}
}

func TestPresented_BoundsAreInclusive(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Prefix = ""
	m := newManager(t, cfg)
	rows := make([]string, 0, 10)
	rows = append(rows, strings.Repeat("!", 22), strings.Repeat("~", 256), printable(t, 22), printable(t, 256))
	for _, c := range []string{"!", "~"} {
		body := printable(t, 42)
		rows = append(rows, c+body, body[:20]+c+body[20:], body+c)
	}
	for _, s := range rows {
		for _, v := range verifiers {
			st := newSpy()
			g, err := v.call(t.Context(), m, st, keyring.NewSecret(s), now)
			wantRefused(t, v.name, g, err)
			if len(st.made()) != 1 {
				t.Errorf("%s of %d well-formed bytes did not reach the store", v.name, len(s))
			}
		}
	}
}

func TestCheck_NeverSpends(t *testing.T) {
	t.Parallel()
	m, st := newManager(t, config(t)), newSpy()
	tok := issue(t, m, st, subject)
	for range 100 {
		g, err := m.Check(t.Context(), st, tok, now)
		wantGrant(t, "Check", subject, g, err)
	}
	g, err := m.Consume(t.Context(), st, tok, now)
	wantGrant(t, "Consume after 100 checks", subject, g, err)
	g, err = m.Check(t.Context(), st, tok, now)
	wantRefused(t, "Check of a spent token", g, err)
}

func TestInvalidate_SpendsEveryLiveToken(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Older = token.KeepOlder
	m, st := newManager(t, cfg), newSpy()
	cfg.Purpose = "verify"
	verify := newManager(t, cfg)

	expired, err := m.Issue(t.Context(), st, token.IssueRequest{Subject: subject}, now.Add(-2*ttl))
	if err != nil {
		t.Fatal(err)
	}
	spent := make([]keyring.Secret, 0, 5)
	spent = append(spent, expired.Token, issue(t, m, st, subject))
	if _, err = m.Consume(t.Context(), st, spent[1], now); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		spent = append(spent, issue(t, m, st, subject))
	}
	others, otherPurpose := issue(t, m, st, "account-2"), issue(t, verify, st, subject)

	for i, want := range []int{3, 0} {
		if n, failed := m.Invalidate(t.Context(), st, subject, now); failed != nil || n != want {
			t.Fatalf("call %d: Invalidate = (%d, %v), want %d", i+1, n, failed, want)
		}
	}
	for _, tok := range spent {
		g, refused := m.Check(t.Context(), st, tok, now)
		wantRefused(t, "a token of the subject", g, refused)
	}
	g, err := m.Consume(t.Context(), st, others, now)
	wantGrant(t, "a token of another subject", "account-2", g, err)
	g, err = verify.Consume(t.Context(), st, otherPurpose, now)
	wantGrant(t, "a token of another purpose", subject, g, err)
}

// An invalidation of nobody must not report success.
func TestInvalidate_RefusesEmptySubject(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m, st := newManager(t, cfg), newSpy()
	for name, s := range badSubjects() {
		n, err := m.Invalidate(t.Context(), st, s, now)
		plainError(t, "Invalidate of a subject: "+name, err)
		if n != 0 {
			t.Errorf("Invalidate of a subject: %s: count %d", name, n)
		}
	}
	if st.methods() != "" || len(log.logged()) != 0 {
		t.Errorf("a refused subject reached the store (%s) or the log", st.methods())
	}
}

// A Manager is shared by every request.
func TestManager_ConcurrentUse(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Older = token.KeepOlder
	m, st := newManager(t, cfg), newSpy()
	errs := make([]error, 32)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			got, err := m.Issue(context.Background(), st, token.IssueRequest{Subject: subject}, now)
			if err == nil {
				_, err = m.Consume(context.Background(), st, got.Token, now)
			}
			errs[i] = err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Error(err)
	}
}
