package session_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// The calls a mint makes, in order.
var mintCalls = []string{read, admit, "Create", read, admit, "Activate", log}

func TestMint_IncompleteRequestNoStoreCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, edit := range map[string]func(*session.MintRequest){
		"no subject":           func(r *session.MintRequest) { r.Subject = "" },
		"256 bytes of subject": func(r *session.MintRequest) { r.Subject = strings.Repeat("a", 256) },
		"invalid UTF-8":        func(r *session.MintRequest) { r.Subject = "a\xffb" },
		"a NUL byte":           func(r *session.MintRequest) { r.Subject = "a\x00b" },
		"no methods":           func(r *session.MintRequest) { r.Methods = nil },
		"no proofs":            func(r *session.MintRequest) { r.Proofs = nil },
		"no AuthTime":          func(r *session.MintRequest) { r.AuthTime = time.Time{} },
		"a later AuthTime":     func(r *session.MintRequest) { r.AuthTime = base.Add(tick) },
		"no phase":             func(r *session.MintRequest) { r.Phase = session.PhaseUnset },
		"phase refresh":        func(r *session.MintRequest) { r.Phase = session.PhaseRefresh },
		"phase re-auth":        func(r *session.MintRequest) { r.Phase = session.PhaseReauthentication },
		"an undefined phase":   func(r *session.MintRequest) { r.Phase = 9 },
		"4097 bytes of data":   func(r *session.MintRequest) { r.Attrs.Data = make([]byte, 4097) },
	} {
		got, err := w.tryMint(w.signIn(edit), base)
		requireInfra(t, name, err)
		requireZero(t, name, got)
	}
	w.requireCalls("incomplete requests")
	i := w.mint(func(r *session.MintRequest) { r.AuthTime, r.Attrs.Data = base, make([]byte, 4096) })
	if !i.Session.AuthTime.Equal(exact) || len(i.Session.Attrs.Data) != 4096 {
		t.Errorf("the bounds themselves: %v, %d bytes", i.Session.AuthTime, len(i.Session.Attrs.Data))
	}
	w.subject = strings.Repeat("a", 255)
	w.creds.hold(w.subject, passwordOnly(w.pwd))
	w.mint()
}

// The attack: Since is read after the credential, or not at all, and a password
// replaced meanwhile still signs in (CWE-613).
func TestMint_EmptySinceRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	_, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Since = "" }), base)
	requireInfra(t, "an empty Since", err)
	w.requireCalls("an empty Since")
	for _, since := range []amr.Fingerprint{"x", "not a digest", w.since() + "=", w.since()[1:]} {
		_, err = w.tryMint(w.signIn(func(r *session.MintRequest) { r.Since = since }), base)
		w.requireRefusal("a Since that is no fingerprint", err, session.ErrRefused, audit.ReasonCredentialChanged, "")
	}
	w.requireNoWrite("a Since that matches nothing")
}

func TestMint_ForeignReplacesIgnored(t *testing.T) {
	t.Parallel()
	replacing := func(family string) func(*session.MintRequest) {
		return func(r *session.MintRequest) { r.Replaces = family }
	}
	minted := func(w *world, family, want string, now time.Time) {
		w.Helper()
		w.forget()
		got, err := w.tryMint(w.signIn(replacing(family)), now)
		if err != nil {
			t.Fatal(err)
		}
		events := w.log.take()
		e, ok := events[len(events)-1].(audit.SessionMinted)
		if !ok || got.Replaced != want || e.Replaced != want {
			t.Fatalf("Replaced = %q, events %+v, want %q", got.Replaced, events, want)
		}
	}
	w := newWorld(t)
	own := w.subject
	w.subject = randomID(t, "other-")
	w.creds.hold(w.subject, passwordOnly(w.pwd))
	foreign := w.mint().Session.Family
	w.subject = own
	revoked, expired := w.mint().Session.Family, w.mint().Session.Family
	if err := w.m.Revoke(w.ctx, w.st, own, revoked, base); err != nil {
		t.Fatal(err)
	}
	wasRevoked := w.record(revoked)
	for _, family := range []string{foreign, "unknown", revoked, strings.Repeat("a", 256), "a\x00b"} {
		minted(w, family, "", base)
	}
	minted(w, expired, "", exact.Add(lifetime))
	w.requireState("another subject's family", foreign, session.StateActive)
	w.requireState("an expired family", expired, session.StateActive)
	if !reflect.DeepEqual(w.record(revoked), wasRevoked) {
		t.Error("an ended family was written again")
	}

	active := w.mint().Session.Family
	minted(w, active, active, exact.Add(lifetime-tick))
	w.requireState("the family replaced", active, session.StateRevoked)
	// A sign-in that never finished may be named as well.
	pending := w.pendingFamily()
	minted(w, pending, pending, base)
	w.requireState("the pending family replaced", pending, session.StateRevoked)
	// One that ends while the mint runs is not reported as ended by it.
	raced := w.mint().Session.Family
	w.tape.then("Activate", 1, func() { w.endNow(raced) })
	got, err := w.tryMint(w.signIn(replacing(raced)), base)
	if err != nil || got.Replaced != "" {
		t.Errorf("a family that ended meanwhile: Replaced = %q, %v", got.Replaced, err)
	}
}

// endNow revokes the family past the journal.
func (w *world) endNow(family string) {
	w.Helper()
	if ok, err := w.st.mem.Revoke(w.ctx, w.subject, family, exact); !ok || err != nil {
		w.Fatalf("revoke: %v, %v", ok, err)
	}
}

// pendingFamily leaves a mint behind whose store call was committed and whose
// answer was lost.
func (w *world) pendingFamily() string {
	w.Helper()
	w.forget()
	w.tape.fail("Create", 1, after)
	if _, err := w.tryMint(w.signIn(), base); err == nil {
		w.Fatal("the mint succeeded")
	}
	r, ok := w.tape.of("Create")[0].args[0].(session.Record)
	if !ok {
		w.Fatal("Create was given no record")
	}
	w.forget()
	return r.Family
}

// refusedMint requires a mint to be refused before anything is written.
func (w *world) refusedMint(why string, req session.MintRequest, reason audit.Reason) {
	w.Helper()
	got, err := w.tryMint(req, base)
	requireZero(w, why, got)
	w.requireRefusal(why, err, session.ErrRefused, reason, "")
	w.requireNoWrite(why)
	w.forget()
}

// The attack: the owner resets the password while an attacker's sign-in with the
// old one is under way (CWE-367).
func TestMint_PasswordChangedAfterSince(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.signIn()
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Password = amr.Held(amr.PasswordVersion(4)) })
	w.refusedMint("a password changed after Since", req, audit.ReasonCredentialChanged)
	// The proof of the new password does not help a Since read before it.
	req.Proofs[0].ID = amr.PasswordVersion(4)
	w.refusedMint("a Since read before the change", req, audit.ReasonCredentialChanged)
}

// A discoverable sign-in reads Since after the assertion, so a passkey removed
// in between leaves the stamp in order. Only the proof tells.
func TestMint_RemovedPasskeyAfterAssertion(t *testing.T) {
	t.Parallel()
	for name, remove := range map[string]func(*amr.CredentialState){
		"removed":   func(s *amr.CredentialState) { s.Passkeys = amr.NoneHeld() },
		"suspended": func(s *amr.CredentialState) { s.Passkeys = amr.NoneHeld().Suspend(keyID) },
	} {
		w := newWorld(t)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		w.creds.change(w.subject, remove)
		req := w.signIn(func(r *session.MintRequest) {
			r.Methods, r.Proofs = []amr.Method{amr.HWK, amr.MFA}, []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}
		})
		w.refusedMint("a passkey "+name+" after the assertion", req, audit.ReasonCredentialChanged)
	}
}

func TestMint_UnbackedMethod(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdTOTP)
	for name, edit := range map[string]func(*session.MintRequest){
		"a method without a proof": func(r *session.MintRequest) { r.Methods = append(r.Methods, amr.OTP) },
		"a method nobody defined":  func(r *session.MintRequest) { r.Methods = append(r.Methods, "sms") },
		"mfa without a passkey":    func(r *session.MintRequest) { r.Methods = append(r.Methods, amr.MFA) },
		"a proof of another kind":  func(r *session.MintRequest) { r.Proofs[0].Kind = amr.RecoveryInput },
		"a proof without an id":    func(r *session.MintRequest) { r.Proofs[0].ID = nil },
	} {
		w.refusedMint(name, w.signIn(edit), audit.ReasonCredentialChanged)
	}
}

func TestMint_ZeroAdmissionRefuses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, a := range map[string]session.Admission{
		"a zero one": {}, "an undefined verdict": {Verdict: 9}, "a waiver without a verdict": {FederatedStandsIn: true, Require: amr.AnyFactor},
		"a refusal with a code": {Code: "blocked"},
	} {
		w.admit.answer = admitWith(a)
		_, err := w.tryMint(w.signIn(), base)
		var refused *session.RefusedError
		if !errors.As(err, &refused) || refused.Code != a.Code {
			t.Errorf("%s: %v, want the code %q", name, err, a.Code)
		}
		w.requireRefusal(name, err, session.ErrRefused, audit.ReasonNotAdmitted, "")
		w.requireNoWrite(name)
	}
	w.admit.answer = func(int, session.AdmitRequest) (session.Admission, error) {
		return session.Admission{Verdict: session.VerdictAdmit}, errors.New("account store down")
	}
	got, err := w.tryMint(w.signIn(), base)
	requireInfra(t, "an answer beside an error", err)
	requireZero(t, "an answer beside an error", got)
	w.requireNoWrite("an answer beside an error")
}

// The attack: a password alone, against an account with a second factor. A
// factor in doubt still counts (CWE-308).
func TestMint_PasswordOnlyAgainstHeldTOTP(t *testing.T) {
	t.Parallel()
	for name, enroll := range map[string]func(*amr.CredentialState){
		"held": holdTOTP, "suspended": func(s *amr.CredentialState) { s.TOTP = amr.NoneHeld().Suspend(totpID) },
	} {
		w := newWorld(t)
		w.creds.change(w.subject, enroll)
		w.admit.answer = admitWith(session.Admission{Verdict: session.VerdictAdmit, Code: "second_step"})
		_, err := w.tryMint(w.signIn(), base)
		var refused *session.RefusedError
		if !errors.As(err, &refused) || refused.Code != "second_step" {
			t.Errorf("the code of the admission is lost: %v", err)
		}
		w.requireRefusal(name, err, session.ErrRefused, audit.ReasonFactorRequired, "")
		w.requireNoWrite(name)
	}
}

func TestMint_PurgedSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := w.m.Purge(w.ctx, w.st, w.subject, base); err != nil {
		t.Fatal(err)
	}
	w.forget()
	got, err := w.tryMint(w.signIn(), base)
	requireZero(t, "a purged subject", got)
	w.requireRefusal("a purged subject", err, session.ErrRefused, audit.ReasonNotAdmitted, "")
	w.requireCalls("a purged subject", read, admit, "Create", log)
}

// createArgs returns what the last mint wrote.
func (w *world) createArgs() (session.Record, session.TokenRow) {
	w.Helper()
	calls := w.tape.of("Create")
	if len(calls) != 1 {
		w.Fatalf("Create was called %d times", len(calls))
	}
	r, isRecord := calls[0].args[0].(session.Record)
	row, isRow := calls[0].args[1].(session.TokenRow)
	if !isRecord || !isRow {
		w.Fatal("Create was given something else")
	}
	return r, row
}

func TestMint_ActivateByIsNowPlusDeadline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.signIn(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 2, Data: []byte("private")} })
	got, err := w.tryMint(req, base)
	if err != nil {
		t.Fatal(err)
	}
	w.requireCalls("a mint", mintCalls...)
	r, row := w.createArgs()
	want := session.Record{
		Family: got.Session.Family, Subject: w.subject, State: session.StatePending, Generation: 1,
		Methods: req.Methods, Proofs: req.Proofs, Fingerprint: r.Fingerprint, AuthTime: req.AuthTime.Truncate(tick),
		CreatedAt: exact, ActivateBy: exact.Add(deadline), LastSeenAt: exact, ExpiresAt: exact.Add(lifetime),
		Attrs: r.Attrs, AttrsVersion: 2, AttrsRev: r.AttrsRev,
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("the family written:\n got %+v\nwant %+v", r, want)
	}
	wantRow := session.TokenRow{Digest: row.Digest, Family: r.Family, Generation: 1, State: session.TokenPending, CreatedAt: exact}
	if !reflect.DeepEqual(row, wantRow) {
		t.Errorf("the token written:\n got %+v\nwant %+v", row, wantRow)
	}
	for _, c := range w.tape.of("Create") {
		text := fmt.Sprintf("%+v %q", c.args, c.args)
		if strings.Contains(text, got.Token.Reveal()) || strings.Contains(text, "private") {
			t.Error("the store was given a plaintext")
		}
	}
	if got.Session.Subject != w.subject || !got.Session.IdleAt.Equal(exact.Add(idle)) || !got.Session.ExpiresAt.Equal(exact.Add(lifetime)) ||
		string(got.Session.Attrs.Data) != "private" || got.Session.Generation != 1 || got.Session.Attrs.Rev != r.AttrsRev {
		t.Errorf("the session returned: %+v", got.Session)
	}
	verified, err := w.verify(got.Token, base)
	if err != nil || !reflect.DeepEqual(verified, got.Session) {
		t.Errorf("a request sees another session than the mint returned:\n got %+v, %v\nwant %+v", verified, err, got.Session)
	}
}

// revokedMint requires that the mint was undone: its one family has ended and
// nothing was handed out.
func (w *world) revokedMint(why string, got session.Issued) string {
	w.Helper()
	requireZero(w, why, got)
	r, _ := w.createArgs()
	w.requireState(why, r.Family, session.StateRevoked)
	return r.Family
}

// The attack: a second factor is enrolled, or the account blocked, after the
// first reading and before the session is active (CWE-367).
func TestMint_TOTPEnrolledBetweenReadings(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.tape.then("Create", 1, func() { w.creds.change(w.subject, holdTOTP) })
	got, err := w.tryMint(w.signIn(), base)
	family := w.revokedMint("an enrolment between the readings", got)
	w.requireRefusal("an enrolment between the readings", err, session.ErrRefused, audit.ReasonCredentialChanged, family)
	w.requireCalls("an enrolment between the readings", read, admit, "Create", read, "Revoke", log)

	t.Run("AccountWithdrawn", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.admit.answer = func(n int, _ session.AdmitRequest) (session.Admission, error) {
			if n == 2 {
				return session.Admission{Code: "blocked"}, nil
			}
			return session.Admission{Verdict: session.VerdictAdmit}, nil
		}
		got, err := w.tryMint(w.signIn(), base)
		family := w.revokedMint("an account blocked between the readings", got)
		var refused *session.RefusedError
		if !errors.As(err, &refused) || refused.Code != "blocked" {
			t.Errorf("the code is lost: %v", err)
		}
		w.requireRefusal("an account blocked between the readings", err, session.ErrRefused, audit.ReasonNotAdmitted, family)
	})
}

func TestMint_RevokedBeforeActivate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.tape.on("Activate", 1, func() {
		if n, err := w.st.mem.RevokeSubject(w.ctx, w.subject, "", exact); n != 1 || err != nil {
			t.Errorf("RevokeSubject = %d, %v", n, err)
		}
	})
	got, err := w.tryMint(w.signIn(), base)
	family := w.revokedMint("a revoke before the activation", got)
	w.requireRefusal("a revoke before the activation", err, session.ErrRefused, audit.ReasonMintRaced, family)
}

// An account check that ignores its context must not stretch the deadline: a
// family older than it could be activated behind a revoke that read the clock.
func TestMint_SlowAdmitPastDeadlineDoesNotActivate(t *testing.T) {
	t.Parallel()
	for _, slept := range []time.Duration{deadline - time.Millisecond, deadline} {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t)
			w.admit.answer = func(n int, _ session.AdmitRequest) (session.Admission, error) {
				if n == 2 {
					time.Sleep(slept)
				}
				return session.Admission{Verdict: session.VerdictAdmit}, nil
			}
			got, err := w.tryMint(w.signIn(), base)
			if slept < deadline {
				if err != nil {
					t.Fatalf("just inside the deadline: %v", err)
				}
				if at := w.tape.of("Activate")[0].now; !at.Equal(base.Add(slept).Truncate(tick)) {
					t.Errorf("Activate got %v, want now plus %v", at, slept)
				}
				return
			}
			requireInfra(t, "at the deadline", err)
			if n := len(w.tape.of("Activate")); n != 0 {
				t.Error("Activate was called at the deadline")
			}
			w.revokedMint("at the deadline", got)
		})
	}
}

// The last step has the deadline too: past it the token is not handed out.
func TestMint_PastDeadlineAtTheEndRevokes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		w.tape.on(log, 1, func() { time.Sleep(deadline) })
		got, err := w.tryMint(w.signIn(), base)
		requireInfra(t, "a logger that took the deadline", err)
		w.revokedMint("a logger that took the deadline", got)
	})
}

func TestMint_FailedLogKeepsReplaced(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	old := w.mint()
	w.tape.fail(log, 1, before)
	got, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family }), base)
	requireOnly(t, "a failed log", err, audit.ErrNotRecorded)
	w.revokedMint("a failed log", got)
	if _, err = w.verify(old.Token, base); err != nil {
		t.Errorf("the replaced session was ended for a sign-in that failed: %v", err)
	}
}

func TestMint_FailedReplaceRevokesNew(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	old := w.mint()
	w.tape.fail("Revoke", 1, before)
	got, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family }), base)
	requireInfra(t, "a failed revoke of the replaced family", err)
	w.revokedMint("a failed revoke of the replaced family", got)
}

// A client that hangs up leaves no half-made family behind.
func TestMint_CancelledContextStillRevokes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.tape.then("Create", 1, w.tape.cancel)
	got, err := w.tryMint(w.signIn(), base)
	requireInfra(t, "a caller that hung up", err)
	w.revokedMint("a caller that hung up", got)
	w.requireLiveRevoke("a caller that hung up")
}

// requireLiveRevoke requires one revoke, on a context the caller's cancellation
// did not reach, with a new deadline and the caller's values.
func (w *world) requireLiveRevoke(why string) {
	w.Helper()
	calls := w.tape.of("Revoke")
	if len(calls) != 1 {
		w.Fatalf("%s: %d revokes, want 1", why, len(calls))
	}
	if c := calls[0]; c.ctxErr != nil || c.value != "caller" || c.deadline <= deadline-time.Second || c.deadline > deadline || !c.now.Equal(exact) {
		w.Fatalf("%s: the revoke ran with %v, value %v, deadline %v, instant %v", why, c.ctxErr, c.value, c.deadline, c.now)
	}
}

func TestMint_TokenOnlyAfterActivate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.tape.then("Create", 1, func() {
		r, row := w.createArgs()
		stored := w.record(r.Family)
		if stored.State != session.StatePending || row.State != session.TokenPending {
			t.Errorf("before the activation the family is %d and the token %d", stored.State, row.State)
		}
		// Whoever learned the token by then could not use it.
		if s, err := w.quiet().VerifyFamily(w.ctx, w.st.mem, w.reader(), r.Family, w.subject, base); err == nil {
			t.Errorf("a pending family verifies: %+v", s)
		}
	})
	got, err := w.tryMint(w.signIn(), base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.verify(got.Token, base); err != nil {
		t.Errorf("the token returned does not verify: %v", err)
	}
	r, _ := w.createArgs()
	if row, ok := w.row(got.Token); !ok || row.Family != r.Family || row.State != session.TokenCurrent {
		t.Errorf("the token returned is not the one written: %+v", row)
	}
}

// quiet returns the manager without the journaled logger, and reader the
// credentials without the journal.
func (w *world) quiet() *session.Manager {
	w.Helper()
	cfg := w.cfg
	cfg.Audit = audit.Discard()
	return w.manager(cfg)
}

func (w *world) reader() *creds {
	return &creds{tape: &tape{}, state: map[string]amr.CredentialState{w.subject: w.creds.of(w.subject)}}
}

// A store bound to a transaction refuses Create, and the mint grants nothing.
func TestMint_BoundStoreRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.tape.err = errors.New("this handle is bound to a transaction")
	w.tape.fail("Create", 1, before)
	got, err := w.tryMint(w.signIn(), base)
	requireInfra(t, "a bound store", err)
	requireZero(t, "a bound store", got)
	w.requireCalls("a bound store", read, admit, "Create")
}

func TestFormat_TokenAndFamily(t *testing.T) {
	t.Parallel()
	secret := randomBytes(t, 32)
	w := newWorld(t, func(c *session.Config) {
		c.Ring = newRing(t, keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	})
	seen := make(map[string]bool)
	for range 1000 {
		got, err := w.tryMint(w.signIn(), base)
		if err != nil {
			t.Fatal(err)
		}
		r, row := w.createArgs()
		token := got.Token.Reveal()
		if len(token) != 43 || len(r.Family) != 22 || !urlSafe(token) || !urlSafe(r.Family) || seen[token] || seen[r.Family] {
			t.Fatalf("token of %d and family of %d characters", len(token), len(r.Family))
		}
		seen[token], seen[r.Family] = true, true
		if !bytes.Equal(row.Digest, digestOf(t, "k1", secret, "session.token", []byte(token))) {
			t.Fatal("the stored digest is not the documented construction")
		}
		w.forget()
	}
}

func urlSafe(s string) bool {
	return !slices.ContainsFunc([]byte(s), func(c byte) bool {
		return (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_'
	})
}

// Where a revoke of the subject lands decides whether it ends a sign-in under
// way. Once the family is written it does. Before that it finds none, and alone it
// stops this sign-in no more than one that starts after it (a residual, CWE-613):
// what stops both is the credential change or the block it goes with, which the
// second reading sees.
func TestMint_RevokeOfTheSubjectMeanwhile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		at    string
		also  func(w *world)
		ended int
		goes  bool // the sign-in goes on
	}{
		"before Create": {at: "Create", goes: true},
		"after Create":  {at: "Activate", ended: 1},
		"before Create, with a credential change": {at: "Create", also: func(w *world) {
			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Epoch++ })
		}},
		"before Create, with a block": {at: "Create", also: func(w *world) { w.admit.answer = admitWith(session.Admission{}) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			ran := false
			w.tape.on(tc.at, 1, func() {
				ran = true
				if tc.also != nil {
					tc.also(w)
				}
				if n, err := w.st.mem.RevokeSubject(w.ctx, w.subject, "", exact); n != tc.ended || err != nil {
					t.Errorf("RevokeSubject = %d, %v, want %d", n, err, tc.ended)
				}
			})
			got, err := w.tryMint(w.signIn(), base)
			if !ran {
				t.Fatalf("%s was not called", tc.at)
			}
			if !tc.goes {
				requireOnly(t, name, err, session.ErrRefused)
				requireZero(t, name, got)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.verify(got.Token, base); err != nil {
				t.Errorf("the session of a sign-in that a lone revoke did not stop: %v", err)
			}
		})
	}
}
