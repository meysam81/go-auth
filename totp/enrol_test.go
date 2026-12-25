package totp_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// scene is a Manager over a probed store and a recording logger.
type scene struct {
	m   *totp.Manager
	st  *probeStore
	log *recorder
	cfg totp.Config
}

func newScene(tb testing.TB, edits ...func(*totp.Config)) *scene {
	tb.Helper()
	s := &scene{st: newProbe(), log: &recorder{}, cfg: config(tb)}
	s.cfg.Audit = s.log
	for _, edit := range edits {
		edit(&s.cfg)
	}
	s.m = newManager(tb, s.cfg)
	return s
}

func (s *scene) enroll(tb testing.TB, subject string, at time.Time) totp.Enrolment {
	tb.Helper()
	e, err := s.m.Enrol(tb.Context(), s.st, subject, account, at)
	if err != nil {
		tb.Fatalf("Enrol at %v: %v", at, err)
	}
	return e
}

// enrolled gives the subject a confirmed secret whose last step is two before
// at, so that every code of the window at at is unused, and drops the calls and
// events that took.
func (s *scene) enrolled(tb testing.TB, subject string, at time.Time) keyring.Secret {
	tb.Helper()
	before := at.Add(-2 * period)
	e := s.enroll(tb, subject, before)
	if _, err := s.m.Confirm(tb.Context(), s.st, subject, codeAt(tb, e.Secret, before), before); err != nil {
		tb.Fatalf("Confirm: %v", err)
	}
	s.forget()
	return e.Secret
}

func (s *scene) forget() {
	s.st.forget()
	s.log.forget()
}

// failed counts n failures on the subject's current record, or on the pending
// one, behind the Manager's back.
func (s *scene) failed(tb testing.TB, subject string, pending bool, n int) {
	tb.Helper()
	find := s.currentOf
	if pending {
		find = s.pendingOf
	}
	r := find(tb, subject)
	for range n {
		if _, counted, err := s.st.MemoryStore.CountAttempt(tb.Context(), subject, r.ID, 100, r.CreatedAt); err != nil || !counted {
			tb.Fatalf("CountAttempt = (%v, %v)", counted, err)
		}
	}
}

// currentOf returns the stored current record, past the probe.
func (s *scene) currentOf(tb testing.TB, subject string) totp.Record {
	tb.Helper()
	r, err := s.st.MemoryStore.Current(tb.Context(), subject)
	if err != nil {
		tb.Fatalf("Current: %v", err)
	}
	return r
}

// pendingOf returns the stored pending record, expired or not.
func (s *scene) pendingOf(tb testing.TB, subject string) totp.Record {
	tb.Helper()
	r, err := s.st.MemoryStore.Pending(tb.Context(), subject, time.Unix(-1<<40, 0))
	if err != nil {
		tb.Fatalf("Pending: %v", err)
	}
	return r
}

// install stores a current record of the subject around a given key.
func (s *scene) install(tb testing.TB, subject string, key []byte, lastStep uint64) totp.Record {
	tb.Helper()
	r := totp.Record{
		Subject: subject, ID: "installed", State: totp.Enabled, LastStep: lastStep,
		CreatedAt: now, ConfirmedAt: now,
	}
	r.Secret = sealFor(tb, s.cfg.Ring, &r, totp.Enabled, key)
	s.replace(tb, r)
	return r
}

// replace makes r the only record of its subject.
func (s *scene) replace(tb testing.TB, r totp.Record) {
	tb.Helper()
	if err := s.st.MemoryStore.Delete(tb.Context(), r.Subject, now); err != nil {
		tb.Fatal(err)
	}
	write := s.st.MemoryStore.Insert
	if r.State == totp.Pending {
		write = s.st.MemoryStore.PutPending
	}
	if err := write(tb.Context(), r, now); err != nil {
		tb.Fatal(err)
	}
}

// sealFor seals a key for the subject and id of r, in the slot of state.
func sealFor(tb testing.TB, ring *keyring.Ring, r *totp.Record, state totp.State, key []byte) keyring.Sealed {
	tb.Helper()
	sealed, err := ring.Seal("totp.secret", keyring.Frame([]byte(r.Subject), []byte(r.ID), []byte{byte(state)}), key)
	if err != nil {
		tb.Fatal(err)
	}
	return sealed
}

// stepOf is the time step of an instant.
func stepOf(at time.Time) uint64 { return uint64(at.Unix()) / 30 }

// codeAt is what the app shows at an instant.
func codeAt(tb testing.TB, secret keyring.Secret, at time.Time) string {
	tb.Helper()
	code, err := totptest.Code(secret.Reveal(), at)
	if err != nil {
		tb.Fatal(err)
	}
	return code
}

// codeOf is codeAt for a goroutine that must not end the test.
func codeOf(e totp.Enrolment, at time.Time) (string, error) {
	return totptest.Code(e.Secret.Reveal(), at)
}

// wrongCode is no code of the steps around an instant, for this secret.
func wrongCode(tb testing.TB, secret keyring.Secret, at time.Time) string {
	tb.Helper()
	near := make([]string, 0, 9)
	for i := -4; i <= 4; i++ {
		near = append(near, codeAt(tb, secret, at.Add(time.Duration(i)*period)))
	}
	for i := range 10 {
		if code := fmt.Sprintf("%06d", i*111_111%1_000_000); !slices.Contains(near, code) {
			return code
		}
	}
	tb.Fatal("nine codes cannot hold ten")
	return ""
}

// spellings are the forms in which a secret could leak.
func spellings(secret keyring.Secret) []string {
	raw := unbase32(secret.Reveal())
	return []string{string(raw), secret.Reveal(), strings.ToLower(secret.Reveal()), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)}
}

func unbase32(s string) []byte {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil
	}
	return raw
}

// holding returns which of the secrets text holds, or "".
func holding(text string, secrets []string) string {
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			return s
		}
	}
	return ""
}

func TestEnrol_RecordIsExact(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	calls := s.st.made()
	if len(calls) != 1 || calls[0].method != "PutPending" {
		t.Fatalf("store calls: %q, want one PutPending", s.st.trace())
	}
	at := now.Truncate(time.Microsecond)
	r := calls[0].record
	if r.Subject != subject || r.State != totp.Pending || !r.CreatedAt.Equal(at) || !r.ExpiresAt.Equal(at.Add(ttl)) || !calls[0].now.Equal(at) {
		t.Errorf("record = %+v at %v, want a pending one of %s made at %v that expires %v later", r, calls[0].now, subject, at, ttl)
	}
	if r.LastStep != 0 || r.Failures != 0 || !r.ConfirmedAt.IsZero() || r.ID == "" || len(r.Secret) == 0 {
		t.Errorf("record = %+v, want an id, a secret and everything else zero", r)
	}
	if e.ID != r.ID || !e.ExpiresAt.Equal(r.ExpiresAt) {
		t.Errorf("Enrolment has id %q and expiry %v, the record %q and %v", e.ID, e.ExpiresAt, r.ID, r.ExpiresAt)
	}
}

// The attack: guess a secret, or the id that a session is bound to (CWE-330).
func TestEnrol_SecretAndIDAreRandom(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	seen := map[string]bool{}
	var ones, zeros [36]byte // the 20 bytes of the secret, then the 16 of the id
	for range 1000 {
		e := s.enroll(t, subject, now)
		if len(e.Secret.Reveal()) != 32 {
			t.Fatalf("a secret of %d characters, want 32", len(e.Secret.Reveal()))
		}
		id, err := base64.RawURLEncoding.DecodeString(e.ID)
		if err != nil || len(e.ID) != 22 || len(id) != 16 {
			t.Fatalf("id %q: %d bytes, %v; want 16 bytes in 22 characters of base64url", e.ID, len(id), err)
		}
		raw := unbase32(e.Secret.Reveal())
		if len(raw) != 20 {
			t.Fatalf("the secret decodes to %d bytes, want 20", len(raw))
		}
		if seen[string(raw)] || seen[e.ID] {
			t.Fatal("a secret or an id came twice")
		}
		seen[string(raw)], seen[e.ID] = true, true
		for i, b := range append(raw, id...) {
			ones[i] |= b
			zeros[i] |= ^b
		}
	}
	for i := range ones {
		if ones[i] != 0xff || zeros[i] != 0xff {
			t.Errorf("byte %d has a bit that never changes", i)
		}
	}
}

// A sealed secret opens for its subject, its record and its state only. The
// associated data is written out here, because a change of it loses every
// enrolment.
func TestEnrol_AssociatedDataIsPinned(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, "Ab", now)
	sealed := s.st.made()[0].record.Secret
	aad := func(state byte) []byte {
		out := []byte{0x00, 0x00, 0x00, 0x02, 'A', 'b', 0x00, 0x00, 0x00, 0x16}
		out = append(out, e.ID...)
		return append(out, 0x00, 0x00, 0x00, 0x01, state)
	}
	raw, err := s.cfg.Ring.Open("totp.secret", aad(1), sealed)
	if err != nil || !bytes.Equal(raw, unbase32(e.Secret.Reveal())) {
		t.Fatalf("the stored value does not open to the secret with the pinned associated data: %v", err)
	}
	for _, state := range []byte{0, 2, 3} {
		if _, err := s.cfg.Ring.Open("totp.secret", aad(state), sealed); !errors.Is(err, keyring.ErrOpen) {
			t.Errorf("the pending secret opens with the state byte %d", state)
		}
	}
	if _, err := s.cfg.Ring.Open("totp", aad(1), sealed); !errors.Is(err, keyring.ErrOpen) {
		t.Error("the secret opens under another purpose")
	}
}

// The attack (F-05): read the table and compute every user's codes (CWE-312).
func TestEnrol_SecretNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now); err != nil {
		t.Fatal(err)
	}
	if err := s.m.Reseal(t.Context(), s.st, subject, now); err != nil {
		t.Fatal(err)
	}
	moved := keyring.NewSecret(inBase32(random(t, 20)))
	if _, err := s.m.Import(t.Context(), s.st, "account-2", moved, 0, now); err != nil {
		t.Fatal(err)
	}
	secrets := append(spellings(e.Secret), spellings(moved)...)
	leaked := func(c *call) bool {
		fields := make([]string, 0, 5+len(c.sealed))
		fields = append(fields, c.subject, c.id, c.record.Subject, c.record.ID, string(c.record.Secret))
		for _, sealed := range c.sealed {
			fields = append(fields, string(sealed))
		}
		return slices.ContainsFunc(fields, func(text string) bool { return holding(text, secrets) != "" })
	}
	calls := s.st.made()
	if want := "PutPending Pending CountAttempt Enable Pending Current Reseal Insert"; s.st.trace() != want {
		t.Fatalf("store calls %q, want %q", s.st.trace(), want)
	}
	for i := range calls {
		if leaked(&calls[i]) {
			t.Errorf("%s was given the secret", calls[i].method)
		}
	}
	for _, planted := range secrets { // the search finds what it looks for
		if !leaked(&call{sealed: []keyring.Sealed{[]byte("x" + planted + "y")}}) {
			t.Error("a planted secret was not found")
		}
	}
}

func TestEnrol_URI(t *testing.T) {
	t.Parallel()
	s := newScene(t, func(c *totp.Config) { c.Issuer = "Example" })
	e, err := s.m.Enrol(t.Context(), s.st, subject, "ann", now)
	if err != nil {
		t.Fatal(err)
	}
	uri := e.URI.Reveal()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Example:ann" {
		t.Errorf("scheme %q, host %q, path %q", u.Scheme, u.Host, u.Path)
	}
	// Some apps read the parameters by position, so the order is part of the format.
	want := strings.Join([]string{"secret" + "=" + e.Secret.Reveal(), "issuer=Example", "algorithm=SHA1", "digits=6", "period=30"}, "&")
	if u.RawQuery != want {
		t.Error("the parameters are not secret, issuer, algorithm, digits and period, in this order and nothing else")
	}
}

// The attack: an account name that adds a parameter, so that the app takes
// another secret or issuer (CWE-74).
func TestEnrol_URIEscapesIssuerAndAccount(t *testing.T) {
	t.Parallel()
	hostile := "a &=+/?#%@é " + "&sec" + "ret=x"
	s := newScene(t, func(c *totp.Config) { c.Issuer = hostile })
	e, err := s.m.Enrol(t.Context(), s.st, subject, hostile+"!", now)
	if err != nil {
		t.Fatal(err)
	}
	uri := e.URI.Reveal()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if want := "/" + hostile + ":" + hostile + "!"; u.Path != want {
		t.Errorf("label %q, want %q", u.Path, want)
	}
	q := u.Query()
	if len(q) != 5 || len(q["secret"]) != 1 || q.Get("secret") != e.Secret.Reveal() || q.Get("issuer") != hostile {
		t.Errorf("%d parameters, %d secrets, issuer %q; want 5, 1 and %q", len(q), len(q["secret"]), q.Get("issuer"), hostile)
	}
	if strings.Contains(uri, "+") || !strings.Contains(uri, "%20") {
		t.Error("a space is not written as %20; apps show a + as it is")
	}
}

func TestEnrolLeavesCurrentSecretUsable(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.enroll(t, subject, now)
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("a code of the current secret beside a pending one: %v", err)
	}
	later := now.Add(ttl + time.Hour)
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, later), later); err != nil {
		t.Errorf("a code of the current secret after the pending one expired: %v", err)
	}
}

func TestEnrol_ReplacesThePending(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	first, second := s.enroll(t, subject, now), s.enroll(t, subject, now)
	got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, first.Secret, now), now)
	wantRefused(t, "the code of the replaced secret", err, totp.ErrInvalidCode)
	wantZero(t, "the code of the replaced secret", got)
	if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, second.Secret, now), now); err != nil {
		t.Errorf("the code of the second secret: %v", err)
	}
}

func TestEnrol_RefusesBadAccount(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	for name, bad := range map[string]string{
		"empty":                       "",
		"257 bytes":                   strings.Repeat("a", 257),
		"129 characters in 258 bytes": strings.Repeat("é", 129),
		"a colon first":               ":ab",
		"a colon in the middle":       "a:b",
		"a colon last":                "ab:",
	} {
		got, err := s.m.Enrol(t.Context(), s.st, subject, bad, now)
		wantPlain(t, name, err)
		wantZero(t, name, got)
	}
	if trace := s.st.trace(); trace != "" {
		t.Errorf("the store was called: %s", trace)
	}
	for _, good := range []string{"a", strings.Repeat("a", 256)} {
		if _, err := s.m.Enrol(t.Context(), s.st, subject, good, now); err != nil {
			t.Errorf("an account of %d bytes: %v", len(good), err)
		}
	}
}

// The attack: read secrets in a log that prints what a call returned (CWE-532).
func TestEnrol_PrintsNoSecret(t *testing.T) {
	t.Parallel()
	e := newScene(t).enroll(t, subject, now)
	secrets := append(spellings(e.Secret), e.URI.Reveal())
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(format, e); holding(text, secrets) != "" {
			t.Errorf("%s prints the secret", format)
		}
	}
	text, err := json.Marshal(e)
	if err != nil || holding(string(text), secrets) != "" {
		t.Errorf("the JSON holds the secret, or there is none: %v", err)
	}
}
