package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"strings"
	"sync/atomic"
	"testing"
	"unicode"

	"github.com/meysam81/go-auth/v2/authtest/hashtest"
)

// passwordColumn drives the statements of this application in the suite of the library.
type passwordColumn struct{ w *world }

func (c passwordColumn) Add(ctx context.Context, subject string) error {
	return one(addUser(ctx, c.w.app.db, &user{ID: subject, Address: subject, Verified: true}))
}

func (c passwordColumn) Read(ctx context.Context, subject string) (string, uint64, error) {
	u, err := userByID(ctx, c.w.app.db, subject)
	return u.Encoded, u.Version, err
}

func (c passwordColumn) Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error) {
	return writePassword(ctx, c.w.app.db, subject, subject, version, encoded)
}

func (c passwordColumn) Swap(ctx context.Context, subject, old, encoded string) (bool, error) {
	return swapPassword(ctx, c.w.app.db, subject, old, encoded)
}

func TestPasswordStore_Suite(t *testing.T) {
	t.Parallel()
	hashtest.Suite(hashtest.Harness{
		New: func(t *testing.T) hashtest.Store {
			t.Helper()
			conns := 32
			if onServer() {
				conns = 12 // others use the server too
			}
			w := newWorld(t, func(o *options) { o.conns = conns })
			// The callers of a race must not come one after another.
			open := make([]*sql.Conn, conns)
			for i := range open {
				var err error
				if open[i], err = w.app.db.Conn(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			for _, c := range open {
				if err := c.Close(); err != nil { // it goes back to the pool
					t.Fatal(err)
				}
			}
			return passwordColumn{w}
		},
		NewSubject: func(*testing.T) string { return rand.Text() },
		Seam: func(t *testing.T, between func()) hashtest.Store {
			t.Helper()
			w := newWorld(t, func(o *options) { o.conns = 2 })
			var n atomic.Int64
			w.w.on(func(s *step) error {
				if s.phase == starting && !s.control() && n.Add(1)%2 == 0 {
					between()
				}
				return nil
			})
			return passwordColumn{w}
		},
		Atomic: []string{"Write", "Swap"},
	})(t)
}

func TestNormalize_TwoSpellingsAreOne(t *testing.T) {
	t.Parallel()
	for _, spelling := range [][2]string{{"a@example.test", "a@example.test"}, {" A@Example.Test\n", "a@example.test"}, {"ä@example.test", "ä@example.test"}, {"\u00c4\u03a9@Example.test", "\u00e4\u03c9@example.test"},
		{"a@example.test.", "a@example.test"}, {"a@EXAMPLE.test. ", "a@example.test"}, {"a.@b", "a.@b"}, {"a@XN--bcher-kva.test", "a@xn--bcher-kva.test"}} {
		given, want := spelling[0], spelling[1]
		if got, ok := normalize(given); !ok || got != want {
			t.Errorf("%q becomes %q, %t", given, got, ok)
		}
	}
	for _, given := range []string{
		"", " ", "a", "@", "a@", "@b", "a@b@c", "a b@c", "a\x00@b", "a\r\nBcc: x@b", "a:b@c", "a<b>@c", "\xff@b",
		"a\u009b2J@b", "a\u202e@b", "a\u200b@b", "\ufeffa@b", "a@b\u2066", "a\u00a0b@c", // CWE-150: it is printed to a terminal
		"\u212Aevin@b", "a@\u0130nbox", "\u2126@b", "\u212Bke@b", // CWE-178: the address of somebody else
		strings.Repeat("a", 254) + "@b",
		// One mailbox, or none, in the spellings of its domain (RFC 5890).
		"a@b\u00fccher.test", "a@\uff42.test", "a@b\u3002test", "a@b.test\u3002", "a@b.test..", "a@.", "a@.b", "a@b..test", "a@b_c.test", "a@b\u0663.test",
	} {
		if got, ok := normalize(given); ok {
			t.Errorf("%q is taken for the address %q", given, got)
		}
	}
}

// What is accepted is the one spelling: to normalize it again changes nothing, and neither do
// capitals nor the final dot of the domain.
func FuzzNormalize_OneSpelling(f *testing.F) {
	for _, seed := range []string{"a@example.test", " A@Example.Test.\n", "\u00e4@b.test", "a@b\u00fccher.test", "a@b..", "a.@b", "@", "a@b@c", "\u212Aevin@b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, given string) {
		got, ok := normalize(given)
		if !ok {
			return
		}
		_, domain, _ := strings.Cut(got, "@")
		if domain == "" || strings.HasSuffix(domain, ".") || strings.Trim(domain, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
			t.Fatalf("%q has the domain %q", given, domain)
		}
		for _, spelling := range []string{got, got + ".", "\t" + got} {
			if again, taken := normalize(spelling); again != got || !taken {
				t.Fatalf("%q becomes %q, and %q becomes %q, %t", given, got, spelling, again, taken)
			}
		}
	})
}

// Of all the characters that lowercase to one letter an address may hold one besides it.
func TestNormalize_NoTwoCharactersBecomeOne(t *testing.T) {
	t.Parallel()
	from := map[string]rune{}
	for r := range unicode.MaxRune + 1 {
		given := string(r) + "@example.test"
		got, ok := normalize(given)
		if !ok || got == given {
			continue
		}
		if other, taken := from[got]; taken {
			t.Errorf("%U and %U are both %q", other, r, got)
		}
		from[got] = r
	}
	if len(from) < 1000 {
		t.Errorf("only %d characters have a lowercase", len(from))
	}
}

func TestPasswordVersion_RemoveThenSetIsNewAndRehashKeepsIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := passwordColumn{w}
	id := rand.Text()
	if err := c.Add(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for i, encoded := range []string{"first", "", "second"} {
		if ok, err := c.Write(t.Context(), id, uint64(i), encoded); err != nil || !ok {
			t.Fatalf("write %d: %t, %v", i, ok, err)
		}
		if u := w.user(id); u.Version != uint64(i+1) || u.Encoded != encoded {
			t.Fatalf("after write %d the version is %d", i, u.Version)
		}
	}
	before := w.user(id)
	if ok, err := c.Swap(t.Context(), id, "second", "second again"); err != nil || !ok {
		t.Fatalf("swap: %t, %v", ok, err)
	}
	if u := w.user(id); u.Version != before.Version || u.Epoch != before.Epoch || u.Encoded != "second again" {
		t.Fatalf("a rehash moved the version to %d and the epoch to %d", u.Version, u.Epoch)
	}
}

// An address has at most 254 bytes (RFC 5321, section 4.5.3.1.3, less its brackets).
func TestNormalize_LengthBoundary(t *testing.T) {
	t.Parallel()
	const domain = "@example.test"
	for _, n := range []int{254, 255} {
		if _, ok := normalize(strings.Repeat("a", n-len(domain)) + domain); ok != (n <= 254) {
			t.Errorf("an address of %d bytes: accepted %t", n, ok)
		}
	}
}

// A write that had to find its row and found none is an error.
func TestOne_NoRowIsAnError(t *testing.T) {
	t.Parallel()
	if one(false, nil) == nil || one(true, nil) != nil {
		t.Fatal("a missing row passes, or a found one fails")
	}
}
