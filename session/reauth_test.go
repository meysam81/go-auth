package session_test

import (
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// The calls a re-authentication and a restamp make, in order.
var rekeyCalls = []string{"Get", read, admit, "Rekey", read, admit, log}

func TestReauth_IncompleteRequestNoStoreCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	bare := w.stepUp(i.Session, base)
	byToken := w.confirm(i, []byte("ticket"))
	try := func(name string, req session.ReauthRequest, edit func(*session.ReauthRequest)) {
		t.Helper()
		edit(&req)
		got, err := w.reauth(req, base)
		requireInfra(t, name, err)
		requireZero(t, name, got)
	}
	edits := map[string]func(*session.ReauthRequest){
		"no family":  func(r *session.ReauthRequest) { r.Family = "" },
		"no subject": func(r *session.ReauthRequest) { r.Subject = "" },
		"no methods": func(r *session.ReauthRequest) { r.Methods = nil },
		"no proofs":  func(r *session.ReauthRequest) { r.Proofs = nil },
	}
	for name, edit := range edits {
		try(name, bare, edit)
		try(name+", by token", byToken, edit)
	}
	try("no Since", bare, func(r *session.ReauthRequest) { r.Since = "" })
	try("no AuthTime", bare, func(r *session.ReauthRequest) { r.AuthTime = time.Time{} })
	try("a later AuthTime", bare, func(r *session.ReauthRequest) { r.AuthTime = base.Add(tick) })
	w.requireCalls("incomplete requests")
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events", n)
	}
	got, err := w.reauth(bare, base) // its AuthTime is now
	if err != nil || !got.Session.AuthTime.Equal(exact) {
		t.Errorf("AuthTime equal to now: %v, %v", err, got.Session.AuthTime)
	}
}

func TestReauth_NotOwnOrEnded(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		now     time.Time
		matched bool // the family is the subject's own
		edit    func(w *world, i session.Issued, r *session.ReauthRequest)
	}{
		"another subject's": {base, false, func(w *world, _ session.Issued, r *session.ReauthRequest) {
			r.Subject = "other"
			w.creds.hold("other", w.creds.of(w.subject))
		}},
		"unknown":    {base, false, func(_ *world, _ session.Issued, r *session.ReauthRequest) { r.Family = "unknown" }},
		"unstorable": {base, false, func(_ *world, _ session.Issued, r *session.ReauthRequest) { r.Family = "a\x00" }},
		"pending": {base, true, func(w *world, _ session.Issued, _ *session.ReauthRequest) {
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.State = session.StatePending }
		}},
		"revoked": {base, true, func(w *world, i session.Issued, _ *session.ReauthRequest) { w.endNow(i.Session.Family) }},
		"idle":    {exact.Add(idle), true, func(*world, session.Issued, *session.ReauthRequest) {}},
		"expired": {exact.Add(lifetime), true, func(w *world, _ session.Issued, _ *session.ReauthRequest) {
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = exact.Add(lifetime) }
		}},
		"its attributes do not open": {base, true, func(w *world, _ session.Issued, _ *session.ReauthRequest) {
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Attrs = []byte("unopenable") }
		}},
	} {
		w := newWorld(t)
		i := w.mint()
		req := w.stepUp(i.Session, base)
		tc.edit(w, i, &req)
		family := ""
		if tc.matched {
			family = i.Session.Family
		}
		got, err := w.reauth(req, tc.now)
		requireZero(t, name, got)
		w.requireRefusal(name, err, session.ErrRefused, audit.ReasonNotActive, family)
		w.requireNoWrite(name)
	}
}

func TestReauth_RefusalWritesNothing(t *testing.T) {
	t.Parallel()
	for reason, edit := range map[audit.Reason]func(w *world, r *session.ReauthRequest){
		audit.ReasonCredentialChanged: func(w *world, _ *session.ReauthRequest) { w.creds.change(w.subject, rotatePassword) },
		audit.ReasonNotAdmitted: func(w *world, _ *session.ReauthRequest) {
			w.admit.answer = admitWith(session.Admission{Code: "blocked"})
		},
		audit.ReasonFactorRequired: func(w *world, r *session.ReauthRequest) {
			w.creds.change(w.subject, holdTOTP)
			r.Since = w.since()
		},
	} {
		w := newWorld(t)
		i := w.mint()
		req := w.stepUp(i.Session, base)
		edit(w, &req)
		got, err := w.reauth(req, base)
		requireZero(t, string(reason), got)
		var refused *session.RefusedError
		if reason == audit.ReasonNotAdmitted && (!errors.As(err, &refused) || refused.Code != "blocked") {
			t.Errorf("the code is lost: %v", err)
		}
		w.requireRefusal(string(reason), err, session.ErrRefused, reason, i.Session.Family)
		w.requireNoWrite(string(reason))
	}
}

func TestReauth_RekeyLostIsRetry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req := w.stepUp(i.Session, base)
	w.tape.on("Rekey", 1, func() {
		if _, err := w.quiet().Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, base); err != nil {
			t.Error(err)
		}
	})
	got, err := w.reauth(req, base)
	requireOnly(t, "a refresh that won", err, session.ErrRetry)
	requireZero(t, "a refresh that won", got)
	if len(w.tape.of("Revoke")) != 0 || len(w.log.take()) != 0 {
		t.Error("a retry revoked or recorded something")
	}
	if got, err = w.reauth(req, base); err != nil || got.Session.Generation != 3 {
		t.Errorf("the same request again: %v, generation %d", err, got.Session.Generation)
	}
	for why, end := range map[string]func(w *world, family string){
		"ended": func(w *world, family string) { w.endNow(family) },
		"purged": func(w *world, _ string) {
			if failed := w.st.mem.Purge(w.ctx, w.subject, exact); failed != nil {
				t.Error(failed)
			}
		},
	} {
		v := newWorld(t)
		j := v.mint()
		v.tape.on("Rekey", 1, func() { end(v, j.Session.Family) })
		_, failed := v.reauth(v.stepUp(j.Session, base), base)
		v.requireRefusal("a family "+why+" meanwhile", failed, session.ErrRefused, audit.ReasonNotActive, j.Session.Family)
	}
	w = newWorld(t)
	i = w.mint()
	w.tape.on("Rekey", 1, func() { w.endNow(i.Session.Family) })
	w.tape.fail("Get", 2, before)
	_, err = w.reauth(w.stepUp(i.Session, base), base)
	requireInfra(t, "a store that fails afterwards", err)
}

// rekeyed is one of the two operations that replace the head token of a live
// session.
type rekeyed struct {
	name    string
	prepare func(w *world, i session.Issued) func(now time.Time) (session.Issued, error)
}

var rekeys = []rekeyed{
	{"Reauthenticate", func(w *world, i session.Issued) func(time.Time) (session.Issued, error) {
		req := w.stepUp(i.Session, base)
		return func(now time.Time) (session.Issued, error) { return w.reauth(req, now) }
	}},
	{"Restamp", func(w *world, i session.Issued) func(time.Time) (session.Issued, error) {
		req := w.addSheet(i.Session.Family)
		return func(now time.Time) (session.Issued, error) { return w.restamp(req, now) }
	}},
}

// endedAfterRekey requires that a failure behind the re-key ended the family:
// the old token is gone and nobody holds the new one.
func endedAfterRekey(t *testing.T, name string, op rekeyed, inject func(w *world), judge func(w *world, family string, err error)) {
	t.Helper()
	w := newWorld(t)
	i := w.mint()
	run := op.prepare(w, i)
	w.forget()
	inject(w)
	got, err := run(base)
	requireZero(t, op.name+", "+name, got)
	w.requireState(op.name+", "+name, i.Session.Family, session.StateRevoked)
	w.requireLiveRevoke(op.name + ", " + name)
	judge(w, i.Session.Family, err)
}

func secondReadingFails(t *testing.T, op rekeyed) {
	t.Helper()
	for reason, inject := range map[audit.Reason]func(w *world){
		audit.ReasonCredentialChanged: func(w *world) {
			w.tape.then("Rekey", 1, func() { w.creds.change(w.subject, rotatePassword) })
		},
		audit.ReasonNotAdmitted:    func(w *world) { w.admit.answer = refusedAt(2, refusals[audit.ReasonNotAdmitted]) },
		audit.ReasonFactorRequired: func(w *world) { w.admit.answer = refusedAt(2, refusals[audit.ReasonFactorRequired]) },
	} {
		endedAfterRekey(t, string(reason), op, inject, func(w *world, family string, err error) {
			w.requireRefusal(op.name, err, session.ErrRefused, reason, family)
		})
	}
}

func readerFailsAfterRekey(t *testing.T, op rekeyed) {
	t.Helper()
	for _, method := range []string{read, admit} {
		endedAfterRekey(t, method+" failed", op, func(w *world) { w.tape.fail(method, 2, before) }, func(_ *world, _ string, err error) {
			requireInfra(t, op.name, err)
		})
	}
	endedAfterRekey(t, "the caller hung up", op, func(w *world) { w.tape.then("Rekey", 1, w.tape.cancel) }, func(_ *world, _ string, err error) {
		requireInfra(t, op.name, err)
	})
}

func logFailsAfterRekey(t *testing.T, op rekeyed) {
	t.Helper()
	endedAfterRekey(t, "the log failed", op, func(w *world) { w.tape.fail(log, 1, before) }, func(_ *world, _ string, err error) {
		requireOnly(t, op.name, err, audit.ErrNotRecorded)
	})
}

func deadlineAfterRekey(t *testing.T, op rekeyed) {
	t.Helper()
	for _, method := range []string{admit, log} {
		synctest.Test(t, func(t *testing.T) {
			n := map[string]int{admit: 2, log: 1}[method]
			endedAfterRekey(t, method+" was slow", op, func(w *world) {
				w.tape.on(method, n, func() { time.Sleep(deadline) })
			}, func(_ *world, _ string, err error) { requireInfra(t, op.name, err) })
			// Just inside the deadline the token is returned.
			w := newWorld(t)
			run := op.prepare(w, w.mint())
			w.forget()
			w.tape.on(method, n, func() { time.Sleep(deadline - time.Millisecond) })
			if _, err := run(base); err != nil {
				t.Errorf("%s just inside the deadline: %v", op.name, err)
			}
		})
	}
}

func TestReauth_SecondReadingFailureRevokes(t *testing.T) {
	t.Parallel()
	secondReadingFails(t, rekeys[0])
}

func TestReauth_ReaderErrorAtStep4Revokes(t *testing.T) {
	t.Parallel()
	readerFailsAfterRekey(t, rekeys[0])
}

func TestReauth_FailedLogRevokes(t *testing.T) {
	t.Parallel()
	logFailsAfterRekey(t, rekeys[0])
}

func TestReauth_PastDeadlineRevokes(t *testing.T) {
	t.Parallel()
	deadlineAfterRekey(t, rekeys[0])
}

// A session keeps its identity across a step-up (OWASP ASVS 7.2.4), and a slow
// tab does not end the session it was just stepped up on.
func TestReauth_KeepsFamilyAndLimits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdLink)
	w.admit.answer = admitWith(waiver)
	first := w.mint(federated)
	second := w.refresh(first.Token, exact.Add(time.Minute))
	head := w.refresh(second.Token, exact.Add(2*time.Minute))
	held := w.record(first.Session.Family)
	rotated, _ := w.row(second.Token)

	now := rotated.RotatedAt.Add(grace)
	req := w.stepUp(head.Session, now)
	req.Methods = []amr.Method{amr.FED, amr.PWD}
	req.Proofs = []amr.Proof{linkedBy, {Kind: amr.PasswordInput, ID: w.pwd}}
	got, err := w.reauth(req, now)
	if err != nil {
		t.Fatal(err)
	}
	w.requireCalls("a step-up", rekeyCalls...)
	r := w.record(held.Family)
	want := held
	want.Methods, want.Proofs, want.AuthTime, want.LastSeenAt, want.Generation, want.Fingerprint = req.Methods, req.Proofs, now, now, 4, r.Fingerprint
	if !reflect.DeepEqual(r, want) {
		t.Errorf("the family after a step-up:\n got %+v\nwant %+v", r, want)
	}
	if s, failed := w.verify(got.Token, now); failed != nil || !reflect.DeepEqual(s, got.Session) {
		t.Errorf("a request sees another session than the step-up returned:\n got %+v, %v\nwant %+v", s, failed, got.Session)
	}
	k, ok := w.tape.of("Rekey")[0].args[0].(session.Rekey)
	if !ok || !k.DropRotatedSince.Equal(now.Add(-grace-skew)) || k.Next.State != session.TokenCurrent || !k.Next.CreatedAt.Equal(now) || k.Next.Family != held.Family {
		t.Errorf("the re-key asked for: %+v", k)
	}
	// The old head, and the token rotated inside the window, are unknown and end
	// nothing.
	for why, token := range map[string]keyring.Secret{"the old head": head.Token, "a token rotated inside the window": second.Token} {
		w.forget()
		_, err = w.tryRefresh(token, now)
		w.requireRefusal(why, err, session.ErrInvalidSession, audit.ReasonUnknown, "")
	}
	w.requireState("after late tabs", held.Family, session.StateActive)
	w.requireReuse("a token rotated before the window", first.Token, now, held.Family, got.Token)
}

func TestReauth_DropsNothingItShouldKeepWithoutRotation(t *testing.T) {
	t.Parallel()
	w := newWorld(t, noRotation)
	i := w.mint()
	if _, err := w.reauth(w.stepUp(i.Session, base), base); err != nil {
		t.Fatal(err)
	}
	k, ok := w.tape.of("Rekey")[0].args[0].(session.Rekey)
	if !ok || !k.DropRotatedSince.Equal(exact) {
		t.Errorf("DropRotatedSince = %v, want now: there is no window", k.DropRotatedSince)
	}
	_, err := w.verify(i.Token, base)
	w.requireRefusalOf("the old token", err, audit.ReasonUnknown)
}
