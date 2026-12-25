package challenge_test

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// CWE-330: every bit of a token and of an id is drawn, and none repeats.
func TestToken_Format(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	seen := map[string]bool{}
	set, unset := map[string][]byte{}, map[string][]byte{}
	note := func(kind, text string, n int) {
		t.Helper()
		raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(raw) != n || len(text) != base64.RawURLEncoding.EncodedLen(n) {
			t.Fatalf("a %s of %d characters decodes to %d bytes, %v", kind, len(text), len(raw), err)
		}
		if seen[text] {
			t.Fatalf("a %s came twice", kind)
		}
		seen[text] = true
		if set[kind] == nil {
			set[kind], unset[kind] = make([]byte, n), make([]byte, n)
		}
		for i, b := range raw {
			set[kind][i] |= b
			unset[kind][i] |= ^b
		}
	}
	var last challenge.Handoff
	for range 1000 {
		last = w.start(alice, challenge.SignIn)
		note("token", last.Token.Reveal(), 32)
		note("id", last.ID, 16)
	}
	for kind := range set {
		for i := range set[kind] {
			if set[kind][i] != 0xff || unset[kind][i] != 0xff {
				t.Errorf("byte %d of the %s has a bit that never changes", i, kind)
			}
		}
	}
	// CWE-532.
	inJSON, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{fmt.Sprintf("%v", last), fmt.Sprintf("%+v", last), fmt.Sprintf("%#v", last), string(inJSON)} {
		if strings.Contains(text, last.Token.Reveal()[:8]) {
			t.Error("a printed hand-off shows its token")
		}
	}
}

// The stored digest is a persisted format: a challenge in flight must survive a
// deployment.
func TestToken_DigestKnownAnswer(t *testing.T) {
	t.Parallel()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	w := newWorld(t, func(c *challenge.Config) {
		ring, err := keyring.New(keyring.Key{ID: "k0", Secret: keyring.NewSecret(string(seed)), State: keyring.Active})
		if err != nil {
			t.Fatal(err)
		}
		c.Ring = ring
	})
	subkey, err := hkdf.Key(sha256.New, seed, nil, "go-auth/keyring/v1/mac/challenge.token", 32)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(handle keyring.Secret) string {
		mac := hmac.New(sha256.New, subkey)
		mac.Write([]byte(handle.Reveal()))
		return string(mac.Sum([]byte{0x01, 2, 'k', '0'}))
	}
	h := w.start(alice, challenge.SignIn)
	if created := argument[challenge.Record](w, "Create"); string(created.Token) != digest(h.Token) {
		t.Errorf("Create stores the digest %x", created.Token)
	}
	next := w.advance(w.open(h.Token, challenge.ExpectSignIn()), challenge.Step{Stage: "one"})
	if step := argument[challenge.Advance](w, "Advance"); string(step.Next) != digest(next.Token) || string(step.Token) != digest(h.Token) {
		t.Errorf("Advance replaces %x by %x", step.Token, step.Next)
	}
}

// argument returns what the one call of method was given, and forgets the
// journal.
func argument[T any](w *world, method string) T {
	w.Helper()
	var found []T
	for _, c := range w.st.take() {
		if c.method != method {
			continue
		}
		arg, ok := c.arg.(T)
		if !ok {
			w.Fatalf("%s was given a %T", method, c.arg)
		}
		found = append(found, arg)
	}
	if len(found) != 1 {
		w.Fatalf("%d calls of %s, want one", len(found), method)
	}
	return found[0]
}

// spellings are the ways a token could show in a dump.
func spellings(handle string) []string {
	raw, err := base64.RawURLEncoding.DecodeString(handle)
	if err != nil {
		panic(err)
	}
	bare := sha256.Sum256([]byte(handle))
	bareRaw := sha256.Sum256(raw)
	out := make([]string, 0, 16)
	for _, b := range [][]byte{[]byte(handle), raw, bare[:], bareRaw[:]} {
		out = append(out, string(b), hex.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b))
	}
	return out
}

// dump writes v with every byte slice and string as raw text.
func dump(v any) string { return fmt.Sprintf("%s %q %x %v", v, v, v, v) }

func TestToken_PlaintextNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	var out strings.Builder
	var handles []string
	keep := func(h challenge.Handoff) challenge.Handoff {
		handles = append(handles, h.Token.Reveal())
		return h
	}
	note := func(err error) {
		if err != nil {
			fmt.Fprintln(&out, err)
		}
	}
	h := keep(w.start(alice, challenge.SignIn))
	_, err := w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	note(err)
	_, err = w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectStepUp(action, session), w.now)
	note(err)
	a := w.openRecovery(h.Token, challenge.ExpectSignIn())
	code := p.sheetCode()
	next := keep(w.advance(a, challenge.Step{Proven: &code, Stage: "mailed"}))
	_, err = w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now) // the dead one
	note(err)
	b := w.openRecovery(next.Token, challenge.ExpectSignIn().At("mailed"))
	note(w.m.Recheck(w.ctx, w.st, p.state(), b, w.now))
	otp := p.code()
	_, err = w.complete(b, &otp)
	note(err)
	_, err = w.complete(b, &otp)
	note(err)
	step := keep(w.start(bob, challenge.StepUp))
	for range stepUpBudget.PerChallenge + 1 {
		_, err = w.m.Open(w.ctx, w.st, step.Token, challenge.ExpectStepUp(action, session), w.now)
		note(err)
	}
	note(w.m.Discard(w.ctx, w.st, alice, w.now))
	calls := w.st.take()
	for _, c := range calls {
		out.WriteString(dump(c.arg))
	}
	for _, e := range w.log.take() {
		out.WriteString(dump(e))
	}
	for _, method := range []string{"Create", "Find", "Spend", "Advance", "Consume", "Discard"} {
		if !strings.Contains(names(calls), method) {
			t.Errorf("the walk never called %s", method)
		}
	}
	leaks := func(text string) (found int) {
		for _, handle := range handles {
			for _, s := range spellings(handle) {
				if strings.Contains(text, s) {
					found++
				}
			}
		}
		return found
	}
	if n := leaks(out.String()); n != 0 {
		t.Errorf("%d spellings of a token reached the store, an event or an error", n)
	}
	// The search itself finds each planted spelling.
	for _, s := range spellings(handles[0]) {
		if leaks(out.String()+dump(audit.ChallengeRefused{Subject: s})) == 0 {
			t.Error("a planted token is not found")
		}
	}
}
