package session_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// The calls a rotation makes, in order.
var refreshCalls = []string{"Lookup", read, admit, "Rotate", read, admit, log, "Activate"}

func admitted() session.Admission { return session.Admission{Verdict: session.VerdictAdmit} }

// refusedRefresh requires a refresh to be refused with nothing written.
func (w *world) refusedRefresh(why string, got session.Issued, err error, reason audit.Reason, family string) {
	w.Helper()
	requireZero(w, why, got)
	w.requireRefusal(why, err, session.ErrInvalidSession, reason, family)
	w.requireNoWrite(why)
	w.tape.reset()
}

func TestRefresh_NoRotationIsAnError(t *testing.T) {
	t.Parallel()
	w := newWorld(t, noRotation)
	i := w.mint()
	_, err := w.tryRefresh(i.Token, base)
	requireInfra(t, "Refresh", err)
	_, err = w.m.Sweep(w.ctx, w.st, base)
	requireInfra(t, "Sweep", err)
	w.requireCalls("a manager without rotation")
	if _, err = w.verify(i.Token, base); err != nil {
		t.Errorf("the long-lived token: %v", err)
	}
}

func TestRefresh_IssuedSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdLink)
	w.admit.answer = admitWith(waiver)
	first := w.mint(federated, func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 3, Data: []byte("kept")} })
	now := exact.Add(time.Hour)
	got, err := w.tryRefresh(first.Token, now)
	if err != nil {
		t.Fatal(err)
	}
	w.requireCalls("a refresh", refreshCalls...)
	if got.Token.Reveal() == first.Token.Reveal() || len(got.Token.Reveal()) != 43 || got.Replaced != "" {
		t.Error("the token returned is no new one")
	}
	want := first.Session
	want.Generation = 2
	want.IdleAt = got.Session.IdleAt
	if !reflect.DeepEqual(got.Session, want) {
		t.Errorf("the session after a refresh:\n got %+v\nwant %+v", got.Session, want)
	}
	at := w.tape.of("Activate")[0].now
	if !got.Session.IdleAt.Equal(at.Add(idle)) {
		t.Errorf("IdleAt %v, want the activation %v plus %v", got.Session.IdleAt, at, idle)
	}
	if s, err := w.verify(got.Token, now); err != nil || !reflect.DeepEqual(s, got.Session) {
		t.Errorf("a request sees another session than the refresh returned: %+v, %v", s, err)
	}
	if r := w.record(want.Family); !r.ExpiresAt.Equal(exact.Add(lifetime)) || r.Generation != 2 {
		t.Errorf("the expiry moved to %v, or the generation is %d", r.ExpiresAt, r.Generation)
	}
	rotation, ok := w.tape.of("Rotate")[0].args[0].(session.Rotation)
	row, _ := w.row(first.Token)
	if !ok || rotation.Family != want.Family || !rotation.Presented.Equal(row.Digest) || rotation.Next.Generation != 2 ||
		rotation.Next.State != session.TokenPending || rotation.Next.Family != want.Family || !rotation.Next.CreatedAt.Equal(now) ||
		rotation.Grace != grace || rotation.Skew != skew || rotation.PendingFor != deadline {
		t.Errorf("the rotation asked for: %+v", rotation)
	}
}

func TestRefresh_RecordChecks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	family := i.Session.Family
	for _, token := range []string{"", strings.Repeat("a", 21), strings.Repeat("a", 42) + "+"} {
		got, err := w.tryRefresh(keyring.NewSecret(token), base)
		w.requireCalls("a token outside the grammar", log)
		w.refusedRefresh("a token outside the grammar", got, err, audit.ReasonMalformed, "")
	}
	got, err := w.tryRefresh(keyring.NewSecret(strings.Repeat("a", 43)), base)
	w.refusedRefresh("an unknown token", got, err, audit.ReasonUnknown, "")
	got, err = w.tryRefresh(i.Token, exact.Add(idle))
	w.refusedRefresh("at the idle limit", got, err, audit.ReasonIdle, family)
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = exact.Add(lifetime) }
	got, err = w.tryRefresh(i.Token, exact.Add(lifetime))
	w.refusedRefresh("at the expiry", got, err, audit.ReasonExpired, family)
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Attrs = []byte("unopenable") }
	got, err = w.tryRefresh(i.Token, base)
	w.refusedRefresh("attributes no key opens", got, err, audit.ReasonMalformed, family)
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Generation = 0 }
	got, err = w.tryRefresh(i.Token, base)
	requireZero(t, "a malformed record", got)
	w.requireStoreFault("a malformed record", err)
	w.st.doctor = nil
	w.requireState("after every refusal", family, session.StateActive)
	w.endNow(family)
	got, err = w.tryRefresh(i.Token, base)
	w.refusedRefresh("a revoked session", got, err, audit.ReasonNotActive, family)
}

func TestRefresh_PendingTokenRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.st.doctor = func(_ *session.Record, row *session.TokenRow) { row.State = session.TokenPending }
	got, err := w.tryRefresh(i.Token, base)
	w.refusedRefresh("a pending token", got, err, audit.ReasonNotActive, i.Session.Family)
}

func TestRefresh_UnknownFingerprintKeyNeverRotates(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	foreign := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, newKey(t, "k2", keyring.Active)) }).since()
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = foreign }
	got, err := w.tryRefresh(i.Token, base)
	requireZero(t, "a stamp of an unknown key", got)
	w.requireStoreFault("a stamp of an unknown key", err)
}

// Whoever rotates in a loop loses the session instead of keeping it.
func TestRefresh_AtRotationCapRevokes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *session.Config) { c.Rotation = session.Rotating(grace, skew, 1) })
	i := w.mint()
	next, err := w.tryRefresh(i.Token, base)
	if err != nil {
		t.Fatalf("the one rotation the cap allows: %v", err)
	}
	w.forget()
	got, err := w.tryRefresh(next.Token, base)
	requireZero(t, "past the cap", got)
	requireOnly(t, "past the cap", err, session.ErrInvalidSession)
	requireReason(t, "past the cap", err, audit.ReasonExpired)
	want := []audit.Event{
		audit.SessionRevoked{Subject: w.subject, Family: i.Session.Family},
		audit.SessionRefused{Family: i.Session.Family, Reason: audit.ReasonExpired},
	}
	if events := w.log.take(); !reflect.DeepEqual(events, want) {
		t.Errorf("events %+v, want %+v", events, want)
	}
	w.requireState("past the cap", i.Session.Family, session.StateRevoked)
	w.requireLiveRevoke("past the cap")
}

// rotatePassword is a credential change the application's revoke missed.
func rotatePassword(s *amr.CredentialState) { s.Password = amr.Held(amr.PasswordVersion(9)) }

func TestRefresh_ChangedCredentialWritesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.creds.change(w.subject, rotatePassword)
	got, err := w.tryRefresh(i.Token, base)
	w.refusedRefresh("a changed password", got, err, audit.ReasonCredentialChanged, i.Session.Family)
	w.requireState("a changed password", i.Session.Family, session.StateActive)
}

// The change is found before the floor it raised, or the acting tab would lose
// its session a moment before it is kept by a re-authentication.
func TestRefresh_ChangeAndRaisedFloorDoesNotRevoke(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.creds.change(w.subject, holdTOTP)
	w.admit.answer = admitWith(session.Admission{})
	got, err := w.tryRefresh(i.Token, base)
	w.refusedRefresh("an enrolment", got, err, audit.ReasonCredentialChanged, i.Session.Family)
	w.requireState("an enrolment", i.Session.Family, session.StateActive)
}

// refusedAt returns an account check that answers a at the n-th question and
// admits before.
func refusedAt(n int, a session.Admission) func(int, session.AdmitRequest) (session.Admission, error) {
	return func(asked int, _ session.AdmitRequest) (session.Admission, error) {
		if asked >= n {
			return a, nil
		}
		return admitted(), nil
	}
}

// refusals are the answers of the account check that end a family.
var refusals = map[audit.Reason]session.Admission{
	audit.ReasonNotAdmitted:    {Code: "blocked"},
	audit.ReasonFactorRequired: {Verdict: session.VerdictAdmit, Require: amr.MultiFactor},
}

func TestRefresh_AdmitRefusalRevokes(t *testing.T) {
	t.Parallel()
	for reason, answer := range refusals {
		for n := 1; n <= 2; n++ {
			w := newWorld(t)
			i := w.mint()
			w.admit.answer = refusedAt(n, answer)
			got, err := w.tryRefresh(i.Token, base)
			requireZero(t, string(reason), got)
			w.requireRefusal(string(reason), err, session.ErrInvalidSession, reason, i.Session.Family)
			w.requireState(string(reason), i.Session.Family, session.StateRevoked)
			w.requireLiveRevoke(string(reason))
			if n := len(w.tape.of("Activate")); n != 0 {
				t.Error("the refused rotation was activated")
			}
		}
	}
}

func TestRefresh_AdmitErrorWritesNothing(t *testing.T) {
	t.Parallel()
	for n := 1; n <= 2; n++ {
		w := newWorld(t)
		i := w.mint()
		w.tape.fail(admit, n, before)
		got, err := w.tryRefresh(i.Token, base)
		requireInfra(t, "an account check that failed", err)
		requireZero(t, "an account check that failed", got)
		w.requireState("an account check that failed", i.Session.Family, session.StateActive)
		if n == 1 {
			w.requireNoWrite("an account check that failed")
		}
		w.forget()
		if _, err = w.tryRefresh(i.Token, exact.Add(deadline)); err != nil {
			t.Errorf("the old token afterwards: %v", err)
		}
	}
}

// The attack: a client learns that it is blocked, or at the end of its session,
// and hangs up so that the revoke is canceled with its request. The stores
// answer a canceled context with its error, as a database does.
func TestRefresh_CancelledContextStillRevokes(t *testing.T) {
	t.Parallel()
	hangUpAt := func(w *world, n int, a session.Admission) {
		answer := refusedAt(n, a)
		w.admit.answer = func(asked int, r session.AdmitRequest) (session.Admission, error) {
			if asked == n {
				w.tape.cancel()
			}
			return answer(asked, r)
		}
	}
	for _, tc := range []struct {
		name    string
		reason  audit.Reason
		replay  bool
		prepare func(w *world)
	}{
		{"RotationCap", audit.ReasonExpired, false, func(w *world) {
			w.cfg.Rotation = session.Rotating(grace, skew, 1)
			w.m = w.manager(w.cfg)
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Generation = 2 }
			w.tape.then("Lookup", 1, w.tape.cancel)
		}},
		{"FirstAdmitRefuses", audit.ReasonNotAdmitted, false, func(w *world) { hangUpAt(w, 1, refusals[audit.ReasonNotAdmitted]) }},
		{"FirstRequireUnmet", audit.ReasonFactorRequired, false, func(w *world) { hangUpAt(w, 1, refusals[audit.ReasonFactorRequired]) }},
		{"SecondAdmitRefuses", audit.ReasonNotAdmitted, false, func(w *world) { hangUpAt(w, 2, refusals[audit.ReasonNotAdmitted]) }},
		{"SecondRequireUnmet", audit.ReasonFactorRequired, false, func(w *world) { hangUpAt(w, 2, refusals[audit.ReasonFactorRequired]) }},
		{"ReplayAdmitRefuses", audit.ReasonNotAdmitted, true, func(w *world) { hangUpAt(w, 1, refusals[audit.ReasonNotAdmitted]) }},
		{"ReplayRequireUnmet", audit.ReasonFactorRequired, true, func(w *world) { hangUpAt(w, 1, refusals[audit.ReasonFactorRequired]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			i := w.mint()
			tokens := []keyring.Secret{i.Token}
			if tc.replay {
				tokens = append(tokens, w.refresh(i.Token, base).Token)
			}
			tc.prepare(w)
			got, err := w.tryRefresh(i.Token, base)
			requireZero(t, tc.name, got)
			w.requireRefusalOf(tc.name, err, tc.reason)
			w.requireLiveRevoke(tc.name)
			w.requireState(tc.name, i.Session.Family, session.StateRevoked)
			w.st.doctor = nil
			for _, call := range w.tape.of("Rotate") {
				if r, ok := call.args[0].(session.Rotation); ok && !tc.replay {
					if row, err := w.st.mem.Activate(t.Context(), session.Activation{Family: r.Family, Digest: r.Next.Digest}, exact); row || err != nil {
						t.Errorf("the successor activates behind the revoke: %v, %v", row, err)
					}
				}
			}
			for _, token := range tokens {
				if _, err := w.m.Verify(t.Context(), w.st.mem, w.reader(), token, base); !errors.Is(err, session.ErrInvalidSession) {
					t.Errorf("a token of the ended family: %v", err)
				}
			}
		})
	}
}

// requireRefusalOf is requireRefusal where the last event is the refusal and
// earlier ones may stand before it.
func (w *world) requireRefusalOf(why string, err error, reason audit.Reason) {
	w.Helper()
	requireOnly(w, why, err, session.ErrInvalidSession)
	requireReason(w, why, err, reason)
	if n := count[audit.SessionRefused](w.log.take()); n != 1 {
		w.Fatalf("%s: %d refusals recorded, want 1", why, n)
	}
}

// Two tabs refresh at once: the second waits and keeps its credential.
func TestRefresh_PendingSuccessorIsRetry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	var second error
	w.tape.then("Rotate", 1, func() {
		_, second = w.m.Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, base)
	})
	got, err := w.tryRefresh(i.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	requireOnly(t, "the second refresh", second, session.ErrRetry)
	if n := count[audit.SessionRefused](w.log.take()); n != 0 {
		t.Error("a retry was recorded as a refusal")
	}
	if _, err = w.verify(got.Token, base); err != nil {
		t.Errorf("the first refresh: %v", err)
	}
}

// The process dies between the two steps. The client still holds a token that
// works, and the successor nobody received never does.
func TestRefresh_CrashAfterRotateOldTokenStillRefreshes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.tape.fail(read, 2, before)
	if _, err := w.tryRefresh(i.Token, base); err == nil {
		t.Fatal("the refresh finished")
	}
	abandoned, ok := w.tape.of("Rotate")[0].args[0].(session.Rotation)
	if !ok {
		t.Fatal("no rotation")
	}
	w.forget()
	if _, err := w.verify(i.Token, base); err != nil {
		t.Fatalf("the old token on a request: %v", err)
	}
	_, err := w.tryRefresh(i.Token, exact.Add(deadline-tick))
	requireOnly(t, "one microsecond before the deadline", err, session.ErrRetry)
	next, err := w.tryRefresh(i.Token, exact.Add(deadline))
	if err != nil {
		t.Fatalf("at the deadline: %v", err)
	}
	if ok, failed := w.st.mem.Activate(w.ctx, session.Activation{Family: i.Session.Family, Digest: abandoned.Next.Digest}, exact.Add(deadline)); ok || failed != nil {
		t.Errorf("the abandoned successor activates: %v, %v", ok, failed)
	}
	if _, err = w.verify(next.Token, exact.Add(deadline)); err != nil {
		t.Errorf("the token returned: %v", err)
	}
}

func TestRefresh_CredentialChangeBetweenReadingsKeepsOldStamp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	stamp := w.record(i.Session.Family).Fingerprint
	w.tape.then("Rotate", 1, func() { w.creds.change(w.subject, rotatePassword) })
	got, err := w.tryRefresh(i.Token, base)
	requireZero(t, "a change between the readings", got)
	w.requireRefusal("a change between the readings", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, i.Session.Family)
	r := w.record(i.Session.Family)
	row, _ := w.row(i.Token)
	if r.State != session.StateActive || r.Fingerprint != stamp || r.Generation != 1 || row.State != session.TokenCurrent {
		t.Errorf("the family moved: state %d, generation %d, token %d", r.State, r.Generation, row.State)
	}
	_, err = w.verify(i.Token, base)
	w.requireRefusal("the old token meanwhile", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, i.Session.Family)
	req := w.stepUp(i.Session, base)
	req.Proofs[0].ID = amr.PasswordVersion(9)
	if _, err = w.reauth(req, base); err != nil {
		t.Errorf("a re-authentication with the new password: %v", err)
	}
}

// A short outage of the sink must not sign out every session that refreshed
// during it.
func TestRefresh_FailedLogDoesNotActivate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.tape.fail(log, 1, before)
	got, err := w.tryRefresh(i.Token, base)
	requireOnly(t, "a failed log", err, audit.ErrNotRecorded)
	requireZero(t, "a failed log", got)
	if n := len(w.tape.of("Activate")) + len(w.tape.of("Revoke")); n != 0 {
		t.Error("the rotation was activated or the family revoked")
	}
	w.forget()
	if _, err = w.tryRefresh(i.Token, exact.Add(deadline)); err != nil {
		t.Errorf("the old token after the deadline: %v", err)
	}
}

func TestRefresh_SlowAdmitPastDeadlineDoesNotActivate(t *testing.T) {
	t.Parallel()
	for _, slept := range []time.Duration{deadline - time.Millisecond, deadline} {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t)
			i := w.mint()
			w.admit.answer = func(n int, _ session.AdmitRequest) (session.Admission, error) {
				if n == 2 {
					time.Sleep(slept)
				}
				return admitted(), nil
			}
			got, err := w.tryRefresh(i.Token, base)
			if slept < deadline {
				if err != nil {
					t.Fatalf("just inside the deadline: %v", err)
				}
				at := base.Add(slept).Truncate(tick)
				if now := w.tape.of("Activate")[0].now; !now.Equal(at) || !got.Session.IdleAt.Equal(at.Add(idle)) {
					t.Errorf("Activate got %v and IdleAt is %v, want them from %v", now, got.Session.IdleAt, at)
				}
				return
			}
			requireInfra(t, "at the deadline", err)
			requireZero(t, "at the deadline", got)
			if n := len(w.tape.of("Activate")) + len(w.tape.of("Revoke")); n != 0 {
				t.Error("the rotation was activated, or the family revoked, at the deadline")
			}
			w.forget()
			w.admit.answer = nil
			if _, err = w.tryRefresh(i.Token, base.Add(slept)); err != nil {
				t.Errorf("the old token afterwards: %v", err)
			}
		})
	}
}

// Past the deadline no token is returned, also when the activation came through:
// the client keeps its token and gets the same successor for it.
func TestRefresh_PastDeadlineAtTheEndReplays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		i := w.mint()
		w.tape.then("Activate", 1, func() { time.Sleep(deadline) })
		got, err := w.tryRefresh(i.Token, base)
		requireInfra(t, "a store that took the deadline", err)
		requireZero(t, "a store that took the deadline", got)
		w.forget()
		if _, err = w.tryRefresh(i.Token, base.Add(deadline)); err != nil {
			t.Errorf("the old token afterwards: %v", err)
		}
		if n := len(w.tape.of("Activate")); n != 0 {
			t.Error("it was rotated again and not replayed")
		}
	})
}

// The window runs from the activation, not from the arrival of the request. A
// sibling that started before a slow one finished still gets the successor.
func TestRefresh_SiblingStartedBeforeActivationReplays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const slow = 3 * time.Second
		w := newWorld(t, func(c *session.Config) { c.Rotation = session.Rotating(time.Second, 0, 1000) })
		i := w.mint()
		w.admit.answer = func(n int, _ session.AdmitRequest) (session.Admission, error) {
			if n == 2 {
				time.Sleep(slow)
			}
			return admitted(), nil
		}
		first, err := w.tryRefresh(i.Token, base)
		if err != nil {
			t.Fatal(err)
		}
		w.admit.answer = nil
		activated := exact.Add(slow)
		for why, now := range map[string]time.Time{
			"a sibling that started first": base, "one microsecond before the window closes": activated.Add(time.Second - tick),
		} {
			got, failed := w.tryRefresh(i.Token, now)
			if failed != nil || got.Token.Reveal() != first.Token.Reveal() {
				t.Errorf("%s: %v, want the same successor", why, failed)
			}
		}
		_, err = w.tryRefresh(i.Token, activated.Add(time.Second))
		w.requireRefusal("when the window closes", err, session.ErrInvalidSession, audit.ReasonUsed, i.Session.Family)
	})
}

func TestRefresh_ActivateFalse(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	// The pending successor is replaced by another refresh before it activates.
	w.tape.on("Activate", 1, func() {
		if _, err := w.quiet().Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, exact.Add(deadline)); err != nil {
			t.Error(err)
		}
	})
	got, err := w.tryRefresh(i.Token, base)
	requireOnly(t, "a successor that was replaced", err, session.ErrRetry)
	requireZero(t, "a successor that was replaced", got)

	for why, end := range map[string]func(w *world, family string){
		"revoked": func(w *world, family string) { w.endNow(family) },
		"purged": func(w *world, _ string) {
			if failed := w.st.mem.Purge(w.ctx, w.subject, exact); failed != nil {
				t.Error(failed)
			}
		},
	} {
		v := newWorld(t)
		j := v.mint()
		v.tape.on("Activate", 1, func() { end(v, j.Session.Family) })
		none, failed := v.tryRefresh(j.Token, base)
		requireZero(t, why, none)
		v.requireRefusal(why+" before the activation", failed, session.ErrInvalidSession, audit.ReasonNotActive, j.Session.Family)
	}
	w = newWorld(t)
	i = w.mint()
	w.tape.on("Activate", 1, func() { w.endNow(i.Session.Family) })
	w.tape.fail("Get", 1, before)
	got, err = w.tryRefresh(i.Token, base)
	requireInfra(t, "a store that fails afterwards", err)
	requireZero(t, "a store that fails afterwards", got)
}

// Between the lookup and the rotation another request rotated the token. It
// continues as one that was presented again.
func TestRefresh_LostToAnotherRotation(t *testing.T) {
	t.Parallel()
	open := func(edits ...func(*session.Config)) (*world, session.Issued, *session.Issued) {
		w := newWorld(t, edits...)
		i, other := w.mint(), new(session.Issued)
		w.tape.on("Rotate", 1, func() {
			var err error
			if *other, err = w.quiet().Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, base); err != nil {
				t.Error(err)
			}
		})
		return w, i, other
	}
	w, i, other := open()
	got, err := w.tryRefresh(i.Token, base)
	if err != nil || got.Token.Reveal() != other.Token.Reveal() || got.Session.Generation != 2 {
		t.Errorf("inside the window: %v, generation %d, want the successor of the other request", err, got.Session.Generation)
	}
	w, i, _ = open(noGrace)
	_, err = w.tryRefresh(i.Token, base)
	w.requireRefusal("without a window", err, session.ErrInvalidSession, audit.ReasonUsed, i.Session.Family)
	w.requireState("without a window", i.Session.Family, session.StateRevoked)

	w, i, _ = open()
	w.tape.hooks[0].run = func() { w.endNow(i.Session.Family) }
	_, err = w.tryRefresh(i.Token, base)
	w.requireRefusal("a family that ended", err, session.ErrInvalidSession, audit.ReasonNotActive, i.Session.Family)
}

func TestRefresh_RestampsUnderActiveKey(t *testing.T) {
	t.Parallel()
	old, next := newKey(t, "k1", keyring.Active), newKey(t, "k2", keyring.Active)
	w := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, old) })
	i := w.mint()
	old.State = keyring.VerifyOnly
	w.cfg.Ring = newRing(t, next, old)
	w.m = w.manager(w.cfg)
	w.refresh(i.Token, base)
	if stamp := w.record(i.Session.Family).Fingerprint; keyIDOf(t, stamp) != "k2" {
		t.Errorf("the stamp after a refresh names key %q", keyIDOf(t, stamp))
	}
}

// The attack: a store of another release, or a broken one, answers a number that
// is no outcome. It is no answer about the token, so nobody is signed out for it
// and nothing is issued (CWE-754).
func TestRefresh_UndefinedOutcomeIsAStoreFault(t *testing.T) {
	t.Parallel()
	for _, outcome := range []session.RotateOutcome{session.RotateRefused + 1, 9, 255} {
		for _, rotated := range []bool{false, true} {
			w := newWorld(t)
			i := w.mint()
			if rotated {
				w.refresh(i.Token, base)
			}
			w.log.take()
			w.st.outcome = &outcome
			got, err := w.tryRefresh(i.Token, base)
			why := fmt.Sprintf("outcome %d, the token was rotated: %v", outcome, rotated)
			requireZero(t, why, got)
			requireInfra(t, why, err)
			if events := w.log.take(); len(events) != 0 {
				t.Errorf("%s: events %+v", why, events)
			}
			w.requireState(why, i.Session.Family, session.StateActive)
		}
	}
}

// The zero outcome refuses.
func TestRefresh_UnknownOutcomeRefuses(t *testing.T) {
	t.Parallel()
	for _, outcome := range []session.RotateOutcome{session.RotateUnknown, session.RotateRefused} {
		w := newWorld(t)
		i := w.mint()
		w.st.outcome = &outcome
		reason := audit.ReasonUnknown
		if outcome == session.RotateRefused {
			reason = audit.ReasonNotActive
		}
		got, err := w.tryRefresh(i.Token, base)
		requireZero(t, "an unknown outcome", got)
		w.requireRefusal("an unknown outcome", err, session.ErrInvalidSession, reason, i.Session.Family)
		w.requireState("an unknown outcome", i.Session.Family, session.StateActive)
	}
	// A token found rotated can neither be rotated nor be told to wait.
	for _, outcome := range []session.RotateOutcome{session.RotateRotated, session.RotateRetry} {
		w := newWorld(t)
		i := w.mint()
		w.refresh(i.Token, base)
		w.st.outcome = &outcome
		got, err := w.tryRefresh(i.Token, base)
		requireZero(t, "an outcome for a current token", got)
		w.requireRefusal("an outcome for a current token", err, session.ErrInvalidSession, audit.ReasonUnknown, i.Session.Family)
	}
}

// The log never says that a session ended when the revoke ended nothing.
func TestRefresh_AtRotationCapAlreadyEndedRecordsNoRevoke(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *session.Config) { c.Rotation = session.Rotating(grace, skew, 1) })
	i := w.mint()
	next := w.refresh(i.Token, base)
	w.tape.then("Lookup", 1, func() { w.endNow(i.Session.Family) })
	_, err := w.tryRefresh(next.Token, base)
	requireReason(t, "a refresh at the cap", err, audit.ReasonExpired)
	if n := count[audit.SessionRevoked](w.log.take()); n != 0 {
		t.Errorf("%d session_revoked events for a revoke that ended nothing", n)
	}
}
