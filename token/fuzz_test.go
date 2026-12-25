package token_test

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// longestSeed leaves the row of 8 MiB to the tests: as a seed, the fuzzer
// mutates that one input until its budget is spent.
const longestSeed = 1 << 10

var (
	presentable = regexp.MustCompile(`^[\x21-\x7e]{22,256}$`)
	aPrefix     = regexp.MustCompile(`^[a-zA-Z0-9_-]{0,32}$`)
)

// FuzzPresentedToken holds the rule for a presented string to a second spelling
// of it, and requires that nothing but the issued token is accepted.
func FuzzPresentedToken(f *testing.F) {
	for _, s := range malformed(f) {
		if len(s) <= longestSeed {
			f.Add(s, "rst_")
		}
	}
	f.Add(strings.Repeat("!", 22), "")
	f.Add(strings.Repeat("~", 256), "")
	f.Add(printable(f, 43), "")
	f.Add("rst_"+printable(f, 43), "rst_")
	cfg := config(f)
	f.Fuzz(func(t *testing.T, s, prefix string) {
		if !aPrefix.MatchString(prefix) {
			return
		}
		cfg := cfg
		cfg.Prefix = prefix
		m, st := newManager(t, cfg), newSpy()
		tok := issue(t, m, st, subject)
		wellFormed := presentable.MatchString(s) && strings.HasPrefix(s, prefix)
		for _, v := range verifiers {
			before := len(st.made())
			g, err := v.call(t.Context(), m, st, keyring.NewSecret(s), now)
			if s == tok.Reveal() {
				wantGrant(t, v.name, subject, g, err)
				continue
			}
			wantRefused(t, v.name, g, err)
			if asked := len(st.made()) > before; asked != wellFormed {
				t.Fatalf("%s of %d bytes with a prefix of %d called the store: %v, want %v", v.name, len(s), len(prefix), asked, wellFormed)
			}
		}
	})
}

// FuzzGrant_RecordMustMatch lets the store answer with any record, and requires
// a grant exactly when every rule for a record holds.
func FuzzGrant_RecordMustMatch(f *testing.F) {
	const sec = int64(time.Second)
	f.Add(-1, byte(0), "reset", subject, -sec, sec, false)
	f.Add(0, byte(1), "reset", subject, -sec, sec, false)
	f.Add(40, byte(0x80), "reset", subject, -sec, sec, false)
	f.Add(-1, byte(0), "verify", subject, -sec, sec, false)
	f.Add(-1, byte(0), "", "", int64(0), int64(0), true)
	f.Add(-1, byte(0), "reset", "", -sec, sec, false)
	f.Add(-1, byte(0), "reset", subject, -sec, int64(0), false)
	f.Add(-1, byte(0), "reset", subject, -sec, int64(1), true)
	m := newManager(f, config(f))
	f.Fuzz(func(t *testing.T, at int, flip byte, purpose, who string, issued, expires int64, used bool) {
		st := newSpy()
		tok := issue(t, m, st, subject)
		r := st.made()[0].record
		r.Digest = bytes.Clone(r.Digest)
		sameDigest := true
		if at >= 0 && at < len(r.Digest) {
			r.Digest[at] ^= flip
			sameDigest = flip == 0
		}
		r.Purpose, r.Subject = token.Purpose(purpose), who
		r.IssuedAt, r.ExpiresAt = now.Add(time.Duration(issued)), now.Add(time.Duration(expires))
		if used {
			r.UsedAt = now
		}
		st.answers["Consume"], st.answers["Find"] = answer{record: &r}, answer{record: &r}
		for _, v := range verifiers {
			want := sameDigest && purpose == "reset" && who != "" && expires > 0 && (!used || v.name == "Consume")
			g, err := v.call(t.Context(), m, st, tok, now)
			if !want {
				plainError(t, v.name, err)
				if !isZeroGrant(g) {
					t.Fatalf("%s granted %+v beside an error", v.name, g)
				}
				continue
			}
			if err != nil || g.Subject != who || !g.IssuedAt.Equal(r.IssuedAt) || !bytes.Equal(g.Binding, r.Binding) {
				t.Fatalf("%s = (%+v, %v), want the record", v.name, g, err)
			}
		}
	})
}

// FuzzImport_AgreesWithConsume: what Import takes, Consume accepts once; what it
// refuses for its form, Consume calls malformed.
func FuzzImport_AgreesWithConsume(f *testing.F) {
	for _, s := range malformed(f) {
		if len(s) <= longestSeed {
			f.Add(s)
		}
	}
	f.Add("rst_" + printable(f, 43))
	f.Add("rst_" + strings.Repeat("~", 252))
	m := newManager(f, config(f))
	f.Fuzz(func(t *testing.T, s string) {
		st := newSpy()
		err := m.Import(t.Context(), st, importRequest(s), now)
		moved := err == nil
		if !moved {
			plainError(t, "Import", err)
		}
		if reached := st.methods() == "Import"; reached != moved {
			t.Fatalf("Import of %d bytes: moved %v, but the store was called: %v", len(s), moved, reached)
		}
		g, err := m.Consume(t.Context(), st, keyring.NewSecret(s), now)
		if !moved {
			wantRefused(t, "Consume of what Import refused", g, err)
			if st.methods() != "" {
				t.Fatal("Consume asked the store for a string that Import refused")
			}
			return
		}
		if err != nil || g.Subject != subject {
			t.Fatalf("Consume of what Import took = (%+v, %v)", g, err)
		}
		g, err = m.Consume(t.Context(), st, keyring.NewSecret(s), now)
		wantRefused(t, "the second Consume", g, err)
	})
}

// modeled is what a token must be, whatever the library says.
type modeled struct {
	secret  keyring.Secret
	subject string
	expires time.Time
	dead    bool // spent, invalidated or replaced
	moved   bool // by Import
}

func (m *modeled) live(at time.Time) bool { return !m.dead && at.Before(m.expires) }

// FuzzLifecycle_NeverTwoGrants drives every method, a clock that steps both ways
// and a rotation that keeps the older keys, and holds each answer to a model: no
// token is granted twice, after an invalidation or at its expiry.
func FuzzLifecycle_NeverTwoGrants(f *testing.F) {
	f.Add([]byte{0, 0, 7, 1, 1, 2, 3})
	f.Add([]byte{1, 0, 0, 0, 3, 1, 8, 15, 2, 9})
	f.Add([]byte{0, 4, 6, 1, 4, 11, 1, 6, 4, 11, 1})
	f.Add([]byte{1, 0, 5, 1, 12, 1, 1, 19, 26, 33, 1})
	f.Add([]byte{0, 0, 6, 0, 6, 0, 6, 0, 6, 1, 8, 15, 22})
	keys := []keyring.Key{keyOf(f, "k1"), keyOf(f, "k2"), keyOf(f, "k3"), keyOf(f, "k4")}
	var managers [2][4]*token.Manager
	for i, older := range []token.Older{token.RevokeOlder, token.KeepOlder} {
		for newest := range keys {
			ring := make([]keyring.Key, 0, len(keys))
			for k := newest; k >= 0; k-- {
				ring = append(ring, keys[k])
			}
			cfg := config(f)
			cfg.Ring, cfg.Older = ringOf(f, ring...), older
			managers[i][newest] = newManager(f, cfg)
		}
	}
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) == 0 || len(ops) > 200 {
			return
		}
		revokes, ring, at, st := ops[0]%2 == 0, 0, now, newSpy()
		var tokens []*modeled
		end := func(who string) (live int) {
			for _, tok := range tokens {
				if tok.subject == who {
					if tok.live(at) {
						live++
					}
					tok.dead = true
				}
			}
			return live
		}
		for _, op := range ops[1:] {
			m := managers[ops[0]%2][ring]
			arg := int(op / 7)
			who := []string{"a", "b"}[arg%2]
			var picked *modeled
			if len(tokens) > 0 {
				picked = tokens[arg%len(tokens)]
			}
			switch op % 7 {
			case 0:
				got, err := m.Issue(t.Context(), st, token.IssueRequest{Subject: who}, at)
				if err != nil {
					t.Fatal(err)
				}
				if revokes {
					end(who)
				}
				tokens = append(tokens, &modeled{secret: got.Token, subject: who, expires: got.ExpiresAt})
			case 1, 2:
				if picked == nil {
					continue
				}
				v := verifiers[op%7-1]
				g, err := v.call(t.Context(), m, st, picked.secret, at)
				if !picked.live(at) {
					wantRefused(t, v.name, g, err)
					continue
				}
				if err != nil || g.Subject != picked.subject {
					t.Fatalf("%s of a live token = (%+v, %v)", v.name, g, err)
				}
				picked.dead = v.name == "Consume"
			case 3:
				if n, err := m.Invalidate(t.Context(), st, who, at); err != nil || n != end(who) {
					t.Fatalf("Invalidate = (%d, %v)", n, err)
				}
			case 4:
				again := picked != nil && picked.moved
				next := &modeled{secret: keyring.NewSecret("rst_" + printable(t, 43)), subject: who, expires: at.Add(ttl), moved: true}
				if again {
					next.secret = picked.secret
				}
				err := m.Import(t.Context(), st, token.ImportRequest{Token: next.secret, Subject: who, IssuedAt: at, ExpiresAt: next.expires}, at)
				switch {
				case again && !errors.Is(err, store.ErrDuplicate):
					t.Fatalf("a second Import: %v, want store.ErrDuplicate", err)
				case !again && err != nil:
					t.Fatal(err)
				case !again:
					tokens = append(tokens, next)
				}
			case 5:
				at = at.Add(time.Duration(arg-18) * ttl / 8)
			case 6:
				ring = min(ring+1, len(keys)-1)
			}
		}
	})
}
