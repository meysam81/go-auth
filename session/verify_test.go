package session_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// refusedVerify requires a request to be refused with nothing written.
func (w *world) refusedVerify(why string, got session.Session, err error, reason audit.Reason, family string) {
	w.Helper()
	requireZero(w, why, session.Issued{Session: got})
	w.requireRefusal(why, err, session.ErrInvalidSession, reason, family)
	w.requireNoWrite(why)
	w.tape.reset()
}

// eachRequest runs what for the two per-request checks.
func eachRequest(w *world, i session.Issued, what func(name string, check func(now time.Time) (session.Session, error))) {
	w.Helper()
	what("Verify", func(now time.Time) (session.Session, error) { return w.verify(i.Token, now) })
	what("VerifyFamily", func(now time.Time) (session.Session, error) { return w.verifyFamily(i.Session.Family, now) })
}

func TestVerify_GrammarNoStoreCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := strings.Repeat("a", 43)
	bad := make([]string, 0, 34)
	bad = append(bad, "", strings.Repeat("a", 21), strings.Repeat("a", 129), strings.Repeat("a", 100_000))
	for _, c := range []string{"+", "/", "=", " ", "\x00", "\n", "\u00e9", "\xff", ".", ":"} {
		bad = append(bad, c+good, good[:20]+c+good[20:], good+c)
	}
	for _, token := range bad {
		got, err := w.verify(keyring.NewSecret(token), base)
		w.requireCalls("a token outside the grammar", log)
		w.refusedVerify("a token outside the grammar", got, err, audit.ReasonMalformed, "")
	}
	for _, n := range []int{22, 128} {
		got, err := w.verify(keyring.NewSecret(strings.Repeat("Az09-_", 22)[:n]), base)
		w.requireCalls("a token at the bounds of the grammar", "Lookup", log)
		w.refusedVerify("a token at the bounds of the grammar", got, err, audit.ReasonUnknown, "")
	}
}

// The attack: a store that matches loosely, or a joined row, hands one user the
// session of another (CWE-639).
func TestVerify_DigestOfAnotherFamily(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	mine, other := w.mint(), w.mint()
	otherRow, _ := w.row(other.Token)
	for name, doctor := range map[string]func(*session.Record, *session.TokenRow){
		"another token's row":            func(r *session.Record, row *session.TokenRow) { *r, *row = w.record(other.Session.Family), otherRow },
		"a family the row does not name": func(r *session.Record, _ *session.TokenRow) { *r = w.record(other.Session.Family) },
		"a row of another family":        func(_ *session.Record, row *session.TokenRow) { row.Family = other.Session.Family },
	} {
		w.st.doctor = doctor
		got, err := w.verify(mine.Token, base)
		w.refusedVerify(name, got, err, audit.ReasonUnknown, "")
	}
	w.st.doctor = nil
	if _, err := w.verify(mine.Token, base); err != nil {
		t.Fatal(err)
	}
}

func TestVerify_RotatedAndPendingRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	next := w.refresh(i.Token, base)
	got, err := w.verify(i.Token, base)
	w.refusedVerify("a rotated token", got, err, audit.ReasonUsed, i.Session.Family)
	w.requireState("after a rotated token was shown", i.Session.Family, session.StateActive)
	if _, err = w.verify(next.Token, base); err != nil {
		t.Errorf("the head after a rotated token was shown: %v", err)
	}
	w.st.doctor = func(_ *session.Record, row *session.TokenRow) { row.State = session.TokenPending }
	got, err = w.verify(next.Token, base)
	w.refusedVerify("a pending token", got, err, audit.ReasonNotActive, i.Session.Family)
}

func TestVerify_NotActive(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	for _, state := range []session.State{session.StatePending, session.StateRevoked} {
		w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.State = state }
		eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
			got, err := check(base)
			w.refusedVerify(name, got, err, audit.ReasonNotActive, i.Session.Family)
		})
	}
	w.st.doctor = nil
	w.endNow(i.Session.Family)
	got, err := w.verify(i.Token, base)
	w.refusedVerify("a revoked session", got, err, audit.ReasonNotActive, i.Session.Family)
}

// A session is valid until each limit, not at it (CWE-613).
func TestVerify_AtExpiryAndIdle(t *testing.T) {
	t.Parallel()
	w := newWorld(t, noTouch)
	i := w.mint()
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		s, err := check(exact.Add(idle - tick))
		if err != nil || !s.IdleAt.Equal(exact.Add(idle)) {
			t.Fatalf("%s one microsecond before the idle limit: %v, IdleAt %v", name, err, s.IdleAt)
		}
		s, err = check(exact.Add(idle))
		w.refusedVerify(name+" at the idle limit", s, err, audit.ReasonIdle, i.Session.Family)

		seen := exact.Add(lifetime - time.Hour)
		w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = seen }
		s, err = check(exact.Add(lifetime - tick))
		if err != nil || !s.IdleAt.Equal(exact.Add(lifetime)) {
			t.Fatalf("%s one microsecond before the expiry: %v, IdleAt %v", name, err, s.IdleAt)
		}
		s, err = check(exact.Add(lifetime))
		w.refusedVerify(name+" at the expiry", s, err, audit.ReasonExpired, i.Session.Family)
		w.st.doctor = nil
	})
}

// damage is one way a stored record can be malformed.
type damage struct {
	name string
	row  bool // it is in the token row, which VerifyFamily does not read
	edit func(r *session.Record, row *session.TokenRow)
}

var damages = []damage{
	{"no family", false, func(r *session.Record, _ *session.TokenRow) { r.Family = "" }},
	{"no subject", false, func(r *session.Record, _ *session.TokenRow) { r.Subject = "" }},
	{"no generation", false, func(r *session.Record, _ *session.TokenRow) { r.Generation = 0 }},
	{"no methods", false, func(r *session.Record, _ *session.TokenRow) { r.Methods = nil }},
	{"no proofs", false, func(r *session.Record, _ *session.TokenRow) { r.Proofs = nil }},
	{"a proof without a kind", false, func(r *session.Record, _ *session.TokenRow) { r.Proofs = []amr.Proof{{ID: []byte("a")}} }},
	{"a proof of the kind 7", false, func(r *session.Record, _ *session.TokenRow) {
		r.Proofs = []amr.Proof{{Kind: amr.OtherInput + 1, ID: []byte("a")}}
	}},
	{"a second proof of the kind 255", false, func(r *session.Record, _ *session.TokenRow) {
		r.Proofs = append(r.Proofs, amr.Proof{Kind: 255, ID: []byte("a")})
	}},
	{"a proof without an id", false, func(r *session.Record, _ *session.TokenRow) { r.Proofs = []amr.Proof{{Kind: amr.PasswordInput}} }},
	{"a second proof without an id", false, func(r *session.Record, _ *session.TokenRow) {
		r.Proofs = append(r.Proofs, amr.Proof{Kind: amr.PasswordInput})
	}},
	{"no fingerprint", false, func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = "" }},
	{"a fingerprint that is no digest", false, func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = "AAAA" }},
	{"a fingerprint in another encoding", false, func(r *session.Record, _ *session.TokenRow) { r.Fingerprint += "=" }},
	{"no AuthTime", false, func(r *session.Record, _ *session.TokenRow) { r.AuthTime = time.Time{} }},
	{"no CreatedAt", false, func(r *session.Record, _ *session.TokenRow) { r.CreatedAt = time.Time{} }},
	{"no LastSeenAt", false, func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = time.Time{} }},
	{"no ExpiresAt", false, func(r *session.Record, _ *session.TokenRow) { r.ExpiresAt = time.Time{} }},
	{"no state", false, func(r *session.Record, _ *session.TokenRow) { r.State = session.StateUnset }},
	{"an unknown state", false, func(r *session.Record, _ *session.TokenRow) { r.State = 9 }},

	{"no digest", true, func(_ *session.Record, row *session.TokenRow) { row.Digest = nil }},
	{"a digest that is none", true, func(_ *session.Record, row *session.TokenRow) { row.Digest = []byte("digest") }},
	{"a row without a family", true, func(_ *session.Record, row *session.TokenRow) { row.Family = "" }},
	{"a row without a generation", true, func(_ *session.Record, row *session.TokenRow) { row.Generation = 0 }},
	{"a row without CreatedAt", true, func(_ *session.Record, row *session.TokenRow) { row.CreatedAt = time.Time{} }},
	{"a rotated row without RotatedAt", true, func(_ *session.Record, row *session.TokenRow) {
		row.State, row.RotatedAt = session.TokenRotated, time.Time{}
	}},
	{"a row without a state", true, func(_ *session.Record, row *session.TokenRow) { row.State = session.TokenUnset }},
	{"a row in an unknown state", true, func(_ *session.Record, row *session.TokenRow) { row.State = 9 }},
}

// spoil makes every read return a damaged record.
func (w *world) spoil(d damage) {
	w.st.doctor = func(r *session.Record, row *session.TokenRow) {
		if row != nil || !d.row {
			d.edit(r, row)
		}
	}
}

// A record that a store damaged says nothing about the user: answering
// "expired" would sign out everybody whose row a migration broke. It is a fault,
// and never a pass.
func TestVerify_MalformedRecord(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	for _, d := range damages {
		eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
			if d.row && name == "VerifyFamily" {
				return
			}
			w.spoil(d)
			got, err := check(base)
			w.requireStoreFault(name+", "+d.name, err)
			requireZero(t, d.name, session.Issued{Session: got})
			w.st.doctor = nil
			if _, err = check(base); err != nil {
				t.Errorf("%s, %s: with the field put back: %v", name, d.name, err)
			}
			w.forget()
		})
	}
}

// requireStoreFault requires an infrastructure failure with no event, no write
// and the credentials never read.
func (w *world) requireStoreFault(why string, err error) {
	w.Helper()
	requireInfra(w, why, err)
	w.requireNoWrite(why)
	if n := len(w.log.take()); n != 0 {
		w.Fatalf("%s: a fault of the store was recorded as %d events", why, n)
	}
	if n := len(w.tape.of(read)); n != 0 {
		w.Fatalf("%s: the credentials were read for a damaged record", why)
	}
	w.tape.reset()
}

// The attack: a stamp that is empty, or was cut by a column too short, compared
// with one that is empty for another reason, matches (CWE-636).
func TestVerify_EmptyFingerprintRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	for _, stamp := range []amr.Fingerprint{"", "A", "not a digest", w.since()[:40]} {
		w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = stamp }
		eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
			_, err := check(base)
			w.requireStoreFault(name+" with the stamp "+string(stamp), err)
		})
	}
}

func TestVerify_UnknownKeyIsNotARefusal(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	stranger := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, newKey(t, "k2", keyring.Active)) })
	foreign := stranger.since()
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = foreign }
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		_, err := check(base)
		w.requireStoreFault(name+" with a stamp of an unknown key", err)
	})
}

// staleAfter requires that a session is refused once edit has been made to what
// the subject holds.
func staleAfter(t *testing.T, why string, edit func(w *world)) {
	t.Helper()
	w := newWorld(t)
	w.creds.change(w.subject, holdLink)
	i := w.mint()
	edit(w)
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		got, err := check(base)
		w.refusedVerify(name+" after "+why, got, err, audit.ReasonCredentialChanged, i.Session.Family)
	})
	w.requireState(why, i.Session.Family, session.StateActive)
}

func moveEpoch(by int) func(*world) {
	return func(w *world) {
		s := w.creds.of(w.subject)
		s.Epoch = uint64(int(s.Epoch) + by) //nolint:gosec // G115: a small constant
		w.creds.hold(w.subject, s)
	}
}

func TestVerify_LowerEpochRefused(t *testing.T) {
	t.Parallel()
	staleAfter(t, "an epoch that went back", moveEpoch(-1))
}

func TestVerify_RaisedEpochRefused(t *testing.T) {
	t.Parallel()
	staleAfter(t, "a change that moved no id", moveEpoch(1))
}

// The attack: a credential is added and removed again, so the ids are what they
// were, and the revoke of the change was lost.
func TestVerify_EnrolThenDisableStaysRefused(t *testing.T) {
	t.Parallel()
	staleAfter(t, "a second factor enrolled and disabled", func(w *world) {
		w.creds.change(w.subject, holdTOTP)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.TOTP = amr.NoneHeld() })
	})
}

func TestVerify_LinkThenUnlinkStaysRefused(t *testing.T) {
	t.Parallel()
	staleAfter(t, "an identity linked and unlinked", func(w *world) {
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Federated = amr.Held(linkID, []byte("link-2")) })
		w.creds.change(w.subject, holdLink)
	})
}

// A suspended credential keeps its id in the stamp. The proof check is what
// refuses, also when the application forgot to raise the epoch.
func TestVerify_SuspendedProof(t *testing.T) {
	t.Parallel()
	staleAfter(t, "a password suspended with the epoch held", func(w *world) {
		s := w.creds.of(w.subject)
		s.Password = amr.NoneHeld().Suspend(w.pwd)
		w.creds.hold(w.subject, s)
	})
}

// coreStore has no Touch.
type coreStore struct{ session.Store }

func TestVerify_MissingToucher(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	bare := coreStore{w.st}
	for _, now := range []time.Time{base, base.Add(visit)} {
		_, err := w.m.Verify(w.ctx, bare, w.creds, i.Token, now)
		requireInfra(t, "Verify", err)
		_, err = w.m.Verify(w.ctx, bare, w.creds, keyring.NewSecret("malformed"), now)
		requireInfra(t, "Verify of a malformed token", err)
		_, err = w.m.VerifyFamily(w.ctx, bare, w.creds, i.Session.Family, w.subject, now)
		requireInfra(t, "VerifyFamily", err)
	}
	w.requireCalls("a store without Touch")

	cfg := w.cfg
	noTouch(&cfg)
	w.m = w.manager(cfg)
	if _, err := w.m.Verify(w.ctx, bare, w.creds, i.Token, base.Add(visit)); err != nil {
		t.Errorf("Verify with NoTouch: %v", err)
	}
	if _, err := w.m.VerifyFamily(w.ctx, bare, w.creds, i.Session.Family, w.subject, base.Add(visit)); err != nil {
		t.Errorf("VerifyFamily with NoTouch: %v", err)
	}
	if _, err := w.verify(i.Token, base.Add(visit)); err != nil || len(w.tape.of("Touch")) != 0 {
		t.Errorf("NoTouch recorded a visit: %v", err)
	}
}

func TestVerify_TouchWhenDue(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		start := w.record(i.Session.Family).LastSeenAt
		w.tape.reset()
		s, err := check(start.Add(visit - tick))
		if err != nil || len(w.tape.of("Touch")) != 0 || !s.IdleAt.Equal(start.Add(idle)) {
			t.Fatalf("%s before a visit is due: %v, %v, IdleAt %v", name, err, w.tape.methods(), s.IdleAt)
		}
		now := start.Add(visit)
		w.tape.fail("Touch", 1, before)
		s, err = check(now)
		requireInfra(t, name+" with a failing Touch", err)
		requireZero(t, name+" with a failing Touch", session.Issued{Session: s})
		w.tape.reset()
		s, err = check(now)
		if err != nil || !s.IdleAt.Equal(now.Add(idle)) || !w.record(i.Session.Family).LastSeenAt.Equal(now) {
			t.Fatalf("%s when a visit is due: %v, IdleAt %v", name, err, s.IdleAt)
		}
		if _, err = check(now); err != nil || len(w.tape.of("Touch")) != 1 {
			t.Fatalf("%s recorded the visit %d times, %v", name, len(w.tape.of("Touch")), err)
		}
	})
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events for requests that passed", n)
	}
}

// A sink that is down changes no answer: the refusal stays one.
func TestVerify_RefusalSurvivesLogFailure(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.endNow(i.Session.Family)
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		w.tape.reset()
		w.tape.fail(log, 1, before)
		_, err := check(base)
		requireOnly(t, name, err, session.ErrInvalidSession, audit.ErrNotRecorded)
	})
	w.tape.reset()
	w.tape.fail(log, 1, before)
	_, err := w.verify(keyring.NewSecret("malformed"), base)
	requireOnly(t, "a malformed token", err, session.ErrInvalidSession, audit.ErrNotRecorded)
}

// The attack: whoever writes the database moves the sealed attributes of one
// session into another (CWE-345).
func TestVerify_AttrsOpenOrRefuse(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	attrs := func(v uint16) func(*session.MintRequest) {
		return func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: v, Data: []byte("mine")} }
	}
	i, other := w.mint(attrs(1)), w.mint(attrs(1))
	s, err := w.verify(i.Token, base)
	if err != nil || string(s.Attrs.Data) != "mine" || s.Attrs.Version != 1 {
		t.Fatalf("attributes = %+v, %v", s.Attrs, err)
	}
	moved := w.record(other.Session.Family).Attrs
	stranger := newWorld(t)
	foreign, err := stranger.ring.Seal("session.attrs", []byte("x"), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for name, doctor := range map[string]func(*session.Record, *session.TokenRow){
		"of another family":  func(r *session.Record, _ *session.TokenRow) { r.Attrs = moved },
		"of another version": func(r *session.Record, _ *session.TokenRow) { r.AttrsVersion++ },
		"no key opens":       func(r *session.Record, _ *session.TokenRow) { r.Attrs = foreign },
	} {
		w.forget()
		w.st.doctor = doctor
		// A visit is due, and a refused request records none.
		eachRequest(w, i, func(check string, run func(time.Time) (session.Session, error)) {
			got, err := run(base.Add(visit))
			w.refusedVerify(check+", attributes "+name, got, err, audit.ReasonMalformed, i.Session.Family)
		})
	}
}

// Another subject's family, one nobody has and an id no store can hold are one
// answer (CWE-204).
func TestVerifyFamily_SameChecks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	texts := make([]string, 0, 7)
	for _, tc := range []struct {
		why, family, subject string
		calls                []string
	}{
		{"another subject", i.Session.Family, "other", []string{"Get", log}},
		{"an unknown family", "unknown", w.subject, []string{"Get", log}},
		{"no family", "", w.subject, []string{log}},
		{"256 bytes", strings.Repeat("f", 256), w.subject, []string{log}},
		{"invalid UTF-8", "a\xff", w.subject, []string{log}},
		{"a NUL byte", "a\x00", w.subject, []string{log}},
		{"no subject", i.Session.Family, "", []string{log}},
	} {
		got, err := w.m.VerifyFamily(w.ctx, w.st, w.creds, tc.family, tc.subject, base)
		w.requireCalls(tc.why, tc.calls...)
		w.refusedVerify(tc.why, got, err, audit.ReasonUnknown, "")
		texts = append(texts, err.Error())
	}
	for _, text := range texts {
		if text != texts[0] {
			t.Errorf("two answers for a family the caller has no part in: %q and %q", text, texts[0])
		}
	}
	byToken, err := w.verify(i.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	byFamily, err := w.verifyFamily(i.Session.Family, base)
	if err != nil || !reflect.DeepEqual(byToken, byFamily) {
		t.Errorf("the two checks see two sessions: %v", err)
	}
}

// The floor moves only with the credentials, which the stamp covers, and an
// account that is blocked has its sessions revoked. So a request asks neither.
func TestVerify_NeitherAdmitNorFloor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.creds.change(w.subject, holdTOTP)
	stamp := w.since()
	w.admit.answer = admitWith(session.Admission{})
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = stamp }
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		if _, err := check(base); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	})
	if len(w.admit.asked) != 0 {
		t.Error("a request asked the account check")
	}
}

// Both revocation modes run the same check, and a session outlives neither.
func TestVerify_SameInBothRevocationModes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *session.Config) { c.Revocation = session.Stateless(15 * time.Minute) })
	i := w.mint()
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		if _, err := check(base); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		got, err := check(base.Add(idle))
		w.refusedVerify(name, got, err, audit.ReasonIdle, i.Session.Family)
	})
	w.endNow(i.Session.Family)
	eachRequest(w, i, func(name string, check func(time.Time) (session.Session, error)) {
		got, err := check(base)
		w.refusedVerify(name, got, err, audit.ReasonNotActive, i.Session.Family)
	})
}
