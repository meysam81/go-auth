package session_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// framed is the canonical encoding, written a second time.
func framed(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p)))
		out = append(out, p...)
	}
	return out
}

// tagOf is the keyed digest of msg under secret, computed with the standard
// library alone.
func tagOf(t testing.TB, secret []byte, purpose string, msg []byte) []byte {
	t.Helper()
	key, err := hkdf.Key(sha256.New, secret, nil, "go-auth/keyring/v1/mac/"+purpose, 32)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// digestOf is the stored form of that digest under the key id.
func digestOf(t testing.TB, id string, secret []byte, purpose string, msg []byte) []byte {
	t.Helper()
	return append(append([]byte{1, byte(len(id))}, id...), tagOf(t, secret, purpose, msg)...)
}

func TestFingerprint_KnownAnswer(t *testing.T) {
	t.Parallel()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	ring := newRing(t, keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	w := newWorld(t, func(c *session.Config) { c.Ring = ring })
	state := amr.CredentialState{
		Epoch:    0x0102030405060708,
		Password: amr.Held([]byte{0, 0, 0, 0, 0, 0, 0, 3}),
		Passkeys: amr.Held([]byte("b"), []byte("a")).Suspend([]byte("c")),
		TOTP:     amr.Held([]byte("t")), Recovery: amr.Held([]byte("r")), Federated: amr.Held([]byte("f")), Other: amr.Held([]byte("o")),
	}
	w.creds.hold("user", state)
	msg := framed(
		[]byte("user"), []byte{1, 2, 3, 4, 5, 6, 7, 8},
		framed([]byte{1}, []byte{0, 0, 0, 0, 0, 0, 0, 3}),
		framed([]byte{2}, []byte("a"), []byte("b"), []byte("c")),
		framed([]byte{3}, []byte("t")),
		framed([]byte{4}, []byte("r")),
		framed([]byte{5}, []byte("f")),
		framed([]byte{6}, []byte("o")),
	)
	got, err := w.m.Fingerprint(w.ctx, w.creds, "user")
	if err != nil {
		t.Fatal(err)
	}
	stored := digestOf(t, "k1", secret, "session.fingerprint", msg)
	if want := base64.RawURLEncoding.EncodeToString(stored); string(got) != want {
		t.Fatalf("the fingerprint is not the documented construction")
	}
	// The tag, from a run of the construction above: a change of any persisted
	// constant shows here even when it is made on both sides.
	want := []byte{
		0xdb, 0x28, 0xb1, 0x6d, 0x6f, 0x85, 0x35, 0xae,
		0xc4, 0x26, 0xb6, 0x74, 0xbd, 0x58, 0x02, 0xbb,
		0x7f, 0x36, 0xf9, 0x81, 0x5b, 0xc5, 0x46, 0xe9,
		0x41, 0x85, 0x93, 0x6a, 0x0f, 0xcb, 0x0a, 0x53,
	}
	if !bytes.Equal(stored[4:], want) {
		t.Fatalf("tag = % x", stored[4:])
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(got))
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := keyring.Digest(raw).KeyID(); !ok || id != ring.ActiveID() {
		t.Errorf("the digest names key %q, %v", id, ok)
	}
}

// A kind with nothing held adds no part, not an empty one: the release that
// offers a new kind would otherwise sign everybody out.
func TestFingerprint_KindsWithNothingHeldAddNoPart(t *testing.T) {
	t.Parallel()
	secret := randomBytes(t, 32)
	w := newWorld(t, func(c *session.Config) {
		c.Ring = newRing(t, keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	})
	msg := framed([]byte(w.subject), []byte{0, 0, 0, 0, 0, 0, 0, 7}, framed([]byte{1}, w.pwd))
	want := base64.RawURLEncoding.EncodeToString(digestOf(t, "k1", secret, "session.fingerprint", msg))
	if got := w.since(); string(got) != want {
		t.Error("the fingerprint of a password alone holds more than the password")
	}
}

// The message is one-to-one on what can sign the subject in, and blind to
// everything else.
func TestFingerprint_MessageRules(t *testing.T) {
	t.Parallel()
	of := func(w *world, subject string, s amr.CredentialState) amr.Fingerprint {
		w.creds.hold(subject, s)
		f, err := w.m.Fingerprint(w.ctx, w.creds, subject)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	a, b, ab := []byte("a"), []byte("b"), []byte("ab")
	plain := passwordOnly([]byte("v"))
	with := func(edit func(*amr.CredentialState)) amr.CredentialState {
		s := plain
		edit(&s)
		return s
	}
	keys := func(in amr.Inputs) amr.CredentialState {
		return with(func(s *amr.CredentialState) { s.Passkeys = in })
	}
	for _, tc := range []struct {
		why    string
		x, y   amr.CredentialState
		equal  bool
		others string // the subject of y, when it is another one
	}{
		{"the epoch counts", plain, with(func(s *amr.CredentialState) { s.Epoch++ }), false, ""},
		{"a kind with nothing held equals one not offered", keys(amr.NoneHeld()), keys(amr.NotOffered()), true, ""},
		{"a suspended id counts as held", keys(amr.Held(a)), keys(amr.NoneHeld().Suspend(a)), true, ""},
		{"a suspended id is not absent", keys(amr.NoneHeld().Suspend(a)), keys(amr.NoneHeld()), false, ""},
		{"order and repetition do not matter", keys(amr.Held(a, b, a)), keys(amr.Held(b, a)), true, ""},
		{"an id moved to another kind", keys(amr.Held(a)), with(func(s *amr.CredentialState) { s.Recovery = amr.Held(a) }), false, ""},
		{"two ids joined into one", keys(amr.Held(a, b)), keys(amr.Held(ab)), false, ""},
		{"another subject", plain, plain, false, "another"},
	} {
		w := newWorld(t)
		other := "user"
		if tc.others != "" {
			other = tc.others
		}
		if got := of(w, "user", tc.x) == of(w, other, tc.y); got != tc.equal {
			t.Errorf("%s: equal %v, want %v", tc.why, got, tc.equal)
		}
	}
}

// incomplete returns states with one answer missing.
func incomplete(s amr.CredentialState) map[string]amr.CredentialState {
	edits := map[string]func(*amr.CredentialState){
		"epoch":     func(s *amr.CredentialState) { s.Epoch = 0 },
		"password":  func(s *amr.CredentialState) { s.Password = amr.Inputs{} },
		"passkeys":  func(s *amr.CredentialState) { s.Passkeys = amr.Inputs{} },
		"TOTP":      func(s *amr.CredentialState) { s.TOTP = amr.Inputs{} },
		"recovery":  func(s *amr.CredentialState) { s.Recovery = amr.Inputs{} },
		"federated": func(s *amr.CredentialState) { s.Federated = amr.Inputs{} },
		"other":     func(s *amr.CredentialState) { s.Other = amr.Inputs{} },
	}
	out := make(map[string]amr.CredentialState, len(edits))
	for name, edit := range edits {
		v := s
		edit(&v)
		out[name] = v
	}
	return out
}

// reading is one operation that reads the credentials, on a live session.
type reading struct {
	name  string
	reads int
	// prepare brings the session to where run starts and returns the operation.
	prepare func(w *world, i session.Issued) func() (session.Issued, error)
}

// readings are the operations that read the credential state.
var readings = []reading{
	{"Mint", 2, func(w *world, _ session.Issued) func() (session.Issued, error) {
		req := w.signIn(twoFactor)
		return func() (session.Issued, error) { return w.tryMint(req, base) }
	}},
	{"Verify", 1, func(w *world, i session.Issued) func() (session.Issued, error) {
		return func() (session.Issued, error) {
			s, err := w.verify(i.Token, base)
			return session.Issued{Session: s}, err
		}
	}},
	{"VerifyFamily", 1, func(w *world, i session.Issued) func() (session.Issued, error) {
		return func() (session.Issued, error) {
			s, err := w.verifyFamily(i.Session.Family, base)
			return session.Issued{Session: s}, err
		}
	}},
	{"Refresh", 2, func(w *world, i session.Issued) func() (session.Issued, error) {
		return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
	}},
	{"Replay", 1, func(w *world, i session.Issued) func() (session.Issued, error) {
		w.refresh(i.Token, base)
		return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
	}},
	{"Reauthenticate", 2, func(w *world, i session.Issued) func() (session.Issued, error) {
		req := w.stepUp(i.Session, base)
		return func() (session.Issued, error) { return w.reauth(req, base) }
	}},
	{"Restamp", 2, func(w *world, i session.Issued) func() (session.Issued, error) {
		req := w.addSheet(i.Session.Family)
		return func() (session.Issued, error) { return w.restamp(req, base) }
	}},
	{"ConfirmTicket", 1, func(w *world, i session.Issued) func() (session.Issued, error) {
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}}
		return func() (session.Issued, error) {
			_, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
			return session.Issued{}, err
		}
	}},
}

// addSheet generates a recovery sheet and returns the restamp that keeps the
// session.
func (w *world) addSheet(family string) session.RestampRequest {
	w.Helper()
	sheet := []byte("sheet")
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Recovery = amr.Held(sheet) })
	return session.RestampRequest{Family: family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}}}
}

// A reader that leaves a kind unanswered is at fault. Refusing for it would sign
// people out, and passing would drop their second factor.
func TestFingerprint_IncompleteStateIsInfra(t *testing.T) {
	t.Parallel()
	for name, bad := range incomplete(passwordOnly([]byte("v"))) {
		w := newWorld(t)
		w.creds.hold(w.subject, bad)
		got, err := w.m.Fingerprint(w.ctx, w.creds, w.subject)
		requireInfra(t, name, err)
		if got != "" {
			t.Errorf("%s: a fingerprint of an incomplete state", name)
		}
	}
	eachReading(t, func(t *testing.T, w *world, n int, run func() (session.Issued, error)) {
		for name := range incomplete(amr.CredentialState{}) {
			w.creds.n = 0
			w.creds.answer = func(i int, s amr.CredentialState) (amr.CredentialState, error) {
				if i == n {
					return incomplete(s)[name], nil
				}
				return s, nil
			}
			w.requireFault(t, name, n, run)
			if n > 1 {
				return // the family is revoked or its token moved: once is all there is
			}
		}
	})
}

// eachReading runs what for every reading of every operation, on a two-factor
// session.
func eachReading(t *testing.T, what func(t *testing.T, w *world, n int, run func() (session.Issued, error))) {
	t.Helper()
	for _, op := range readings {
		for n := 1; n <= op.reads; n++ {
			t.Run(op.name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				w.creds.change(w.subject, holdTOTP)
				i := w.mint(twoFactor)
				run := op.prepare(w, i)
				w.forget()
				what(t, w, n, run)
			})
		}
	}
}

// requireFault runs an operation whose n-th reading fails and requires an
// infrastructure failure: no grant, no refusal, and nothing written before the
// first write of the operation.
func (w *world) requireFault(t *testing.T, why string, n int, run func() (session.Issued, error)) {
	t.Helper()
	got, err := run()
	requireInfra(t, why, err)
	requireZero(t, why, got)
	if refused := count[audit.SessionRefused](w.log.take()); refused != 0 {
		t.Fatalf("%s: a fault of the reader was recorded as a refusal", why)
	}
	if n == 1 {
		w.requireNoWrite(why)
	}
	w.tape.reset()
}

// The attack: the credential store is down and the reader answers what it has,
// a password and no second factor, beside its error (CWE-636).
func TestReader_ErrorIsNeverNoFactors(t *testing.T) {
	t.Parallel()
	eachReading(t, func(t *testing.T, w *world, n int, run func() (session.Issued, error)) {
		w.creds.answer = func(i int, s amr.CredentialState) (amr.CredentialState, error) {
			if i == n {
				s.TOTP = amr.NoneHeld()
				return s, errors.New("replica unreachable")
			}
			return s, nil
		}
		w.requireFault(t, "the reader failed", n, run)
	})
}

// A changed credential is judged before the account and the floor, so a refresh
// that finds both refuses without ending the family.
func TestCheck_ChangedCredentialBeforeFloor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.signIn()
	w.creds.change(w.subject, holdTOTP) // changes the stamp and raises the floor
	w.admit.answer = admitWith(session.Admission{})
	_, err := w.tryMint(req, base)
	w.requireRefusal("all three", err, session.ErrRefused, audit.ReasonCredentialChanged, "")
	if len(w.admit.asked) != 0 {
		t.Error("Admit was asked although the credentials had changed")
	}
	_, err = w.tryMint(w.signIn(), base)
	w.requireRefusal("the account and the floor", err, session.ErrRefused, audit.ReasonNotAdmitted, "")
	w.admit.answer = nil
	_, err = w.tryMint(w.signIn(), base)
	w.requireRefusal("the floor", err, session.ErrRefused, audit.ReasonFactorRequired, "")
}

// What the application requires raises the floor and never lowers it, and the
// waiver lowers the floor and never what the application requires.
func TestCheck_RequireRaisesOnly(t *testing.T) {
	t.Parallel()
	passkey := func(r *session.MintRequest) {
		r.Methods = []amr.Method{amr.HWK, amr.MFA}
		r.Proofs = []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}
	}
	both := func(r *session.MintRequest) { federated(r); twoFactor(r) }
	signIns := map[string]struct {
		edit   func(*session.MintRequest)
		meets  amr.Requirement // the strongest it reaches
		waives bool            // a Federated method is present
	}{
		"password": {func(*session.MintRequest) {}, amr.AnyFactor, false}, "federated": {federated, amr.AnyFactor, true},
		"password and code": {twoFactor, amr.MultiFactor, false}, "federated and code": {both, amr.MultiFactor, true},
		"passkey": {passkey, amr.PhishingResistant, false},
	}
	for _, floor := range []amr.Requirement{amr.AnyFactor, amr.MultiFactor} {
		for name, in := range signIns {
			for _, require := range []amr.Requirement{0, amr.AnyFactor, amr.MultiFactor, amr.PhishingResistant, 17, amr.Unmeetable} {
				for _, waive := range []bool{true, false} {
					w := newWorld(t)
					w.creds.change(w.subject, holdLink)
					if name != "password" && name != "federated" || floor == amr.MultiFactor {
						w.creds.change(w.subject, func(s *amr.CredentialState) { holdTOTP(s); s.Passkeys = amr.Held(keyID) })
					}
					w.admit.answer = admitWith(session.Admission{Verdict: session.VerdictAdmit, Require: require, FederatedStandsIn: waive})
					least := w.creds.of(w.subject).Floor()
					if waive && in.waives {
						least = amr.AnyFactor
					}
					want := max(least, require)
					_, err := w.tryMint(w.signIn(in.edit), base)
					if got := err == nil; got != (in.meets >= want) {
						t.Errorf("%s, floor %d, require %d, waiver %v: minted %v, %v", name, floor, require, waive, got, err)
					}
				}
			}
		}
	}
}
