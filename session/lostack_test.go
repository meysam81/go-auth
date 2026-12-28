package session_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// A store write that answers an error may have been committed. The call then
// fails and hands out nothing. A re-key ends the family with it, because nobody can
// tell which token is live; a mint and a refresh revoke no session somebody holds.
// These tests pin what every token gets next, for a write that was not committed,
// one that was, and one that is committed later.

// history is a family with every kind of token a re-key can meet.
type history struct {
	i                session.Issued // the first token and session
	head             session.Issued
	pending          session.Rotation // in flight, written by a crashed refresh
	inside, at, old  keyring.Secret   // rotated a microsecond inside the window, at its edge, and before it
	now              time.Time        // of the re-key
	id               string           // of the family
	windowed, rotate bool
}

// policies are the rotation policies a re-key meets.
var policies = map[string]func(*session.Config){
	"Window": func(*session.Config) {}, "NoGrace": noGrace, "NoRotation": noRotation,
}

// lived returns a session with the history the policy allows.
func (w *world) lived(policy string) *history {
	w.Helper()
	h := &history{i: w.mint(), windowed: policy == "Window", rotate: policy != "NoRotation"}
	h.head, h.id, h.now = h.i, h.i.Session.Family, exact.Add(time.Hour)
	if !h.rotate {
		return h
	}
	back := skew
	if h.windowed {
		back += grace
	}
	edge := h.now.Add(-back) // DropRotatedSince
	rotateAt := func(at time.Time) keyring.Secret {
		old := h.head.Token
		h.head = w.refresh(old, at) // inside a bubble no time passes, so it activates at at
		return old
	}
	first := rotateAt(edge.Add(-2 * tick))
	h.old = rotateAt(edge.Add(-tick))
	h.at = rotateAt(edge)
	h.inside = rotateAt(edge.Add(tick))
	if row, _ := w.row(h.at); !row.RotatedAt.Equal(edge) || h.i.Token.Reveal() != first.Reveal() {
		w.Fatalf("the fixture rotated at %v, want %v", row.RotatedAt, edge)
	}
	w.tape.fail(read, 2, before)
	if _, err := w.tryRefresh(h.head.Token, h.now); err == nil {
		w.Fatal("the refresh that must crash finished")
	}
	r, ok := w.tape.of("Rotate")[0].args[0].(session.Rotation)
	if !ok {
		w.Fatal("no rotation")
	}
	h.pending = r
	w.forget()
	return h
}

// tokens returns every token the history knows, by what it is.
func (h *history) tokens() map[string]keyring.Secret {
	out := map[string]keyring.Secret{"the presented token": h.head.Token}
	if h.rotate {
		out["the first token"], out["a token rotated before the window"] = h.i.Token, h.old
		out["a token rotated at its edge"], out["a token rotated inside the window"] = h.at, h.inside
	}
	return out
}

// requireEnded requires that nothing of the family works any more, whether the new
// token was written or not: it is revoked, no token of it opens a request or gets a
// successor, the refresh that was in flight activates nothing, and an access token
// that names the family is refused.
func (w *world) requireEnded(why string, h *history) {
	w.Helper()
	w.requireState(why, h.id, session.StateRevoked)
	for name, token := range h.tokens() {
		w.forget()
		if got, err := w.verify(token, h.now); !errors.Is(err, session.ErrInvalidSession) || got.Family != "" {
			w.Fatalf("%s: %s on a request: %+v, %v", why, name, got, err)
		}
		if h.rotate {
			got, err := w.tryRefresh(token, h.now)
			requireOnly(w, why+": "+name+" at a refresh", err, session.ErrInvalidSession)
			requireZero(w, why+": "+name+" at a refresh", got)
		}
	}
	if h.rotate {
		a := session.Activation{Family: h.id, Digest: h.pending.Next.Digest}
		if ok, err := w.st.mem.Activate(w.ctx, a, h.now); ok || err != nil {
			w.Fatalf("%s: the rotation in flight activates: %v, %v", why, ok, err)
		}
	}
	w.forget()
	_, err := w.verifyFamily(h.id, h.now)
	w.requireRefusal(why+": a request by family", err, session.ErrInvalidSession, audit.ReasonNotActive, h.id)
	w.forget()
}

// pastTheDeadline waits until the context of a call that has just begun is over.
func pastTheDeadline() { time.Sleep(deadline + tick) }

const mayBeLive = "the family may still be live"

// revokedOnce requires one revoke, of this family, that has the values of the caller's
// context, none of its cancellation and all of the configured deadline.
func (w *world) revokedOnce(why, family string) {
	w.Helper()
	calls := w.tape.of("Revoke")
	if len(calls) != 1 {
		w.Fatalf("%s: %d revokes, want 1", why, len(calls))
	}
	c := calls[0]
	if c.ctxErr != nil || c.value != "caller" || c.deadline != deadline || c.args[0] != w.subject || c.args[1] != family {
		w.Fatalf("%s: the revoke of %v ran with %v, value %v, deadline %v", why, c.args, c.ctxErr, c.value, c.deadline)
	}
}

// rekeyFails runs a step-up whose Rekey answers an error in mode m and requires
// that error alone, no value, the end of the family, and no event.
func (w *world) rekeyFails(why string, h *history, m mode) session.ReauthRequest {
	w.Helper()
	req := w.stepUp(h.head.Session, h.now)
	w.tape.fail("Rekey", 1, m)
	got, err := w.reauth(req, h.now)
	requireInfra(w, why, err)
	requireZero(w, why, got)
	if !errors.Is(err, errInjected) || strings.Contains(err.Error(), mayBeLive) {
		w.Fatalf("%s: %v, want the error of the store alone", why, err)
	}
	w.revokedOnce(why, h.id)
	w.requireState(why, h.id, session.StateRevoked)
	if n := len(w.log.take()); n != 0 {
		w.Fatalf("%s: %d events for a call whose outcome nobody knows", why, n)
	}
	w.tape.calls = nil
	return req
}

// refusedAgain requires that the same request made again is refused: it is not to be
// repeated.
func (w *world) refusedAgain(why string, h *history, req session.ReauthRequest) {
	w.Helper()
	w.forget()
	got, err := w.reauth(req, h.now)
	requireZero(w, why, got)
	w.requireRefusal(why+": the same request again", err, session.ErrRefused, audit.ReasonNotActive, h.id)
	w.requireNoWrite(why + ": the same request again")
}

func TestReauth_RekeyErrorNotCommitted(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			held := w.record(h.id)
			req := w.rekeyFails(name, h, before)
			if got := w.record(h.id); got.Generation != held.Generation || got.Fingerprint != held.Fingerprint {
				t.Errorf("%s: a write that was not committed moved the family", name)
			}
			w.requireEnded(name, h)
			w.refusedAgain(name, h, req)
		})
	}
}

func TestReauth_RekeyErrorCommitted(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			held := w.record(h.id)
			req := w.rekeyFails(name, h, after)
			if got := w.record(h.id); got.Generation != held.Generation+1 {
				t.Errorf("%s: the write that was committed left generation %d, want %d", name, got.Generation, held.Generation+1)
			}
			w.requireEnded(name, h)
			w.refusedAgain(name, h, req)
		})
	}
}

// The write lands after its answer was given up. It is a compare-and-set on an
// active family, so behind the revoke it changes nothing.
func TestReauth_RekeyErrorCommitsLate(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			w.rekeyFails(name, h, late)
			held := w.record(h.id)
			w.tape.applyLate()
			if !reflect.DeepEqual(w.record(h.id), held) {
				t.Errorf("%s: the late write moved a family that has ended", name)
			}
			w.requireEnded(name+", after the commit", h)
		})
	}
}

// A credential change made the session stale, and the answer of the re-key that
// should carry it over is lost. The record may hold the new stamp by then, which an
// access token that names the family would pass by: the revoke is what keeps it
// refused.
func TestReauth_RekeyErrorRevivesNoStaleFamily_CWE613(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		for _, m := range []mode{before, after} {
			synctest.Test(t, func(t *testing.T) {
				why := name + ", " + m.String()
				w := newWorld(t, policy)
				h := w.lived(name)
				w.creds.change(w.subject, holdLink)
				_, err := w.verifyFamily(h.id, h.now)
				w.requireRefusal(why+": a request by family before the call", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, h.id)
				w.rekeyFails(why, h, m)
				w.requireEnded(why, h)
			})
		}
	}
}

type (
	rekeyFault  struct{ error }
	revokeFault struct{ error }
)

// rekeysOf are the calls that write a new token for a session they were given.
var rekeysOf = append([]rekeyed{
	{"Reauthenticate with a ticket", func(w *world, i session.Issued) func(time.Time) (session.Issued, error) {
		req := w.confirm(i, w.firstPasskey(i))
		return func(now time.Time) (session.Issued, error) { return w.reauth(req, now) }
	}},
}, rekeys...)

// eachRekey runs what for every such call, with and without rotation.
func eachRekey(t *testing.T, what func(w *world, why, family string, run func() (session.Issued, error))) {
	t.Helper()
	for _, op := range rekeysOf {
		for name, policy := range policies {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t, policy)
				i := w.mint()
				run := op.prepare(w, i)
				w.forget()
				what(w, op.name+", "+name, i.Session.Family, func() (session.Issued, error) { return run(base) })
			})
		}
	}
}

// endsWithRevoke requires that the family is as the calls so far left it, and that
// the application can still end it.
func (w *world) endsWithRevoke(why, family string, left session.State) {
	w.Helper()
	w.requireState(why, family, left)
	w.forget()
	if err := w.m.Revoke(w.ctx, w.st, w.subject, family, base); err != nil {
		w.Fatalf("%s: a revoke by the application: %v", why, err)
	}
	w.requireState(why+", after a revoke by the application", family, session.StateRevoked)
}

// Both writes are lost. The error says what nobody can know, and carries both causes.
func TestReauth_RekeyErrorAndTheRevokeFails(t *testing.T) {
	t.Parallel()
	for _, m := range []mode{before, after} {
		for _, r := range []mode{before, after} {
			eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
				why = fmt.Sprintf("%s: Rekey %v, Revoke %v", why, m, r)
				first, second := errors.New("the store is gone"), errors.New("and still is")
				w.tape.fail("Rekey", 1, m).err = rekeyFault{first}
				w.tape.fail("Revoke", 1, r).err = revokeFault{second}
				got, err := run()
				requireZero(w, why, got)
				requireInfra(w, why, err)
				if !strings.Contains(err.Error(), mayBeLive) || !strings.Contains(err.Error(), first.Error()) || !strings.Contains(err.Error(), second.Error()) {
					w.Errorf("%s: %q does not say that %s, and why", why, err, mayBeLive)
				}
				if cause, ok := errors.AsType[rekeyFault](err); !ok || cause.error != first || !errors.Is(err, rekeyFault{first}) { //nolint:errorlint // the value itself
					w.Errorf("%s: the cause of the re-key is not reachable in %v", why, err)
				}
				if cause, ok := errors.AsType[revokeFault](err); !ok || cause.error != second || !errors.Is(err, revokeFault{second}) { //nolint:errorlint // the value itself
					w.Errorf("%s: the cause of the revoke is not reachable in %v", why, err)
				}
				if n := len(w.log.take()); n != 0 {
					w.Errorf("%s: %d events", why, n)
				}
				left := session.StateActive
				if r == after {
					left = session.StateRevoked
				}
				w.endsWithRevoke(why, family, left)
			})
		}
	}
}

// Behind the write that was answered, a failed revoke is reported as what it is, and
// the family is then live under a token nobody holds.
func TestReauth_FailureAfterTheWriteAndTheRevokeFails(t *testing.T) {
	t.Parallel()
	lost := errors.New("lost")
	for name, tc := range map[string]struct {
		inject func(w *world)
		cause  error // nil for a refusal, which the error does not mention
		match  []error
		events int
	}{
		"the second reading is refused": {inject: func(w *world) { w.admit.answer = refusedAt(2, refusals[audit.ReasonNotAdmitted]) }},
		"the reader fails":              {inject: func(w *world) { w.tape.fail(read, 1, before).err = errInjected }, cause: errInjected},
		"the admission fails":           {inject: func(w *world) { w.tape.fail(admit, 1, before).err = errInjected }, cause: errInjected},
		"the record fails":              {inject: func(w *world) { w.tape.fail(log, 1, before) }, cause: audit.ErrNotRecorded, match: []error{audit.ErrNotRecorded}},
		"the deadline passes":           {inject: func(w *world) { w.tape.on(admit, 1, pastTheDeadline) }, cause: context.DeadlineExceeded},
		"it passes during the record":   {inject: func(w *world) { w.tape.on(log, 1, pastTheDeadline) }, cause: context.DeadlineExceeded, events: 1},
	} {
		eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
			why += ", " + name
			held := w.record(family)
			if tc.cause == nil {
				tc.inject(w) // counts the readings of the whole call
			} else {
				w.tape.then("Rekey", 1, func() { tc.inject(w) })
			}
			w.tape.fail("Revoke", 1, before).err = lost
			got, err := run()
			requireZero(w, why, got)
			requireOnly(w, why, err, tc.match...)
			if !errors.Is(err, lost) || tc.cause != nil && !errors.Is(err, tc.cause) {
				w.Errorf("%s: %v does not carry its causes", why, err)
			}
			if strings.Contains(err.Error(), mayBeLive) {
				w.Errorf("%s: %q says more than the documentation does", why, err)
			}
			if n := len(w.log.take()); n != tc.events {
				w.Errorf("%s: %d events, want %d", why, n, tc.events)
			}
			if got := w.record(family); got.Generation != held.Generation+1 {
				w.Errorf("%s: generation %d, want %d", why, got.Generation, held.Generation+1)
			}
			w.endsWithRevoke(why, family, session.StateActive)
		})
	}
}

// A cause that carries a sentinel is kept as text in either place, and the other one
// stays reachable.
func TestReauth_RekeyErrorCausesWithASentinelAreText(t *testing.T) {
	t.Parallel()
	for _, sentinel := range []error{session.ErrRefused, audit.ErrNotRecorded} {
		for carrier, other := range map[string]string{"Rekey": "Revoke", "Revoke": "Rekey"} {
			eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
				why = fmt.Sprintf("%s: %s carries %v", why, carrier, sentinel)
				lost := errors.New("lost")
				w.tape.fail(carrier, 1, before).err = fmt.Errorf("wrapped: %w", sentinel)
				w.tape.fail(other, 1, before).err = lost
				got, err := run()
				requireZero(w, why, got)
				requireInfra(w, why, err)
				if !errors.Is(err, lost) || !strings.Contains(err.Error(), sentinel.Error()) || !strings.Contains(err.Error(), mayBeLive) {
					w.Errorf("%s: %v", why, err)
				}
				w.endsWithRevoke(why, family, session.StateActive)
			})
		}
	}
}

// A client that hangs up at the right moment keeps no session: the revoke does not
// end with its request.
func TestReauth_RekeyErrorAndTheCallerIsGone_CWE613(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		inject func(w *world)
		cause  error
	}{
		"inside the re-key":                {func(w *world) { w.tape.fail("Rekey", 1, hangUp) }, context.Canceled},
		"between its error and the revoke": {func(w *world) { w.tape.then("Rekey", 1, w.tape.cancel); w.tape.fail("Rekey", 1, after) }, errInjected},
		"inside the revoke":                {func(w *world) { w.tape.on("Revoke", 1, w.tape.cancel); w.tape.fail("Rekey", 1, before) }, errInjected},
	} {
		eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
			why += ", " + name
			tc.inject(w)
			got, err := run()
			requireZero(w, why, got)
			requireInfra(w, why, err)
			if !errors.Is(err, tc.cause) || strings.Contains(err.Error(), mayBeLive) || w.ctx.Err() == nil {
				w.Errorf("%s: %v, want %v alone, for a caller that is gone (%v)", why, err, tc.cause, w.ctx.Err())
			}
			w.revokedOnce(why, family)
			w.requireState(why, family, session.StateRevoked)
		})
	}
}

// A re-key that used up the time of the call leaves the revoke a deadline of its own.
func TestReauth_RekeyErrorAtTheDeadline(t *testing.T) {
	t.Parallel()
	eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
		w.tape.on("Rekey", 1, pastTheDeadline)
		got, err := run()
		requireZero(w, why, got)
		requireInfra(w, why, err)
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), mayBeLive) {
			w.Errorf("%s: %v", why, err)
		}
		w.revokedOnce(why, family)
		w.requireState(why, family, session.StateRevoked)
	})
}

// Somebody else ended the family first. Then there is nothing to add to the error.
func TestReauth_RekeyErrorAndTheFamilyHadEnded(t *testing.T) {
	t.Parallel()
	for _, m := range []mode{before, after} {
		eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
			w.tape.on("Rekey", 1, func() {
				if ok, err := w.st.mem.Revoke(w.ctx, w.subject, family, exact); !ok || err != nil {
					w.Errorf("%s: the first revoke: %v, %v", why, ok, err)
				}
			})
			w.tape.fail("Rekey", 1, m)
			got, err := run()
			requireZero(w, why, got)
			requireInfra(w, why, err)
			if !errors.Is(err, errInjected) || strings.Contains(err.Error(), mayBeLive) {
				w.Errorf("%s: %v, want the error of the re-key alone", why, err)
			}
			w.revokedOnce(why, family)
			w.requireState(why, family, session.StateRevoked)
		})
	}
}

// A second re-key gets in between and is answered. The first cannot tell which token
// is live, so it ends that one as well.
func TestReauth_RekeyErrorAndASecondCallWins(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		for _, m := range []mode{before, after} {
			synctest.Test(t, func(t *testing.T) {
				why := name + ", " + m.String()
				w := newWorld(t, policy)
				i := w.mint()
				req := w.stepUp(i.Session, base)
				var second session.Issued
				w.tape.fail("Rekey", 1, m)
				w.tape.on("Revoke", 1, func() {
					var err error
					if second, err = w.reauth(req, base); err != nil {
						t.Errorf("%s: the second call: %v", why, err)
						return
					}
					if _, err = w.verify(second.Token, base); err != nil {
						t.Errorf("%s: the token of the second call: %v", why, err)
					}
				})
				got, err := w.reauth(req, base)
				requireInfra(t, why, err)
				requireZero(t, why, got)
				w.revokedOnce(why, i.Session.Family)
				w.forget()
				_, err = w.verify(second.Token, base)
				w.requireRefusal(why+": the token of the second call, afterwards", err, session.ErrInvalidSession, audit.ReasonNotActive, i.Session.Family)
			})
		}
	}
}

// eachOrder runs what for a write that was not committed and for one that was.
func eachOrder(t *testing.T, what func(t *testing.T, w *world, m mode)) {
	t.Helper()
	for _, m := range []mode{before, after} {
		t.Run(m.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { what(t, newWorld(t), m) })
		})
	}
}

func TestReauth_ByTokenRekeyErrorBothOrders(t *testing.T) {
	t.Parallel()
	eachOrder(t, func(t *testing.T, w *world, m mode) {
		i := w.mint()
		req := w.confirm(i, w.firstPasskey(i))
		w.forget()
		w.tape.fail("Rekey", 1, m)
		got, err := w.reauth(req, base)
		requireInfra(t, "the confirming request", err)
		requireZero(t, "the confirming request", got)
		w.revokedOnce("the confirming request", i.Session.Family)
		w.requireState("the confirming request", i.Session.Family, session.StateRevoked)
		w.forget()
		got, err = w.reauth(req, base)
		requireZero(t, "the same request again", got)
		w.requireRefusal("the same request again", err, session.ErrRefused, audit.ReasonNotActive, i.Session.Family)
		w.requireNoWrite("the same request again")
	})
}

func TestRestamp_RekeyErrorBothOrders(t *testing.T) {
	t.Parallel()
	eachOrder(t, func(t *testing.T, w *world, m mode) {
		i := w.mint()
		req := w.addSheet(i.Session.Family)
		w.forget()
		w.tape.fail("Rekey", 1, m)
		got, err := w.restamp(req, base)
		requireInfra(t, "the restamp", err)
		requireZero(t, "the restamp", got)
		w.revokedOnce("the restamp", i.Session.Family)
		w.requireState("the restamp", i.Session.Family, session.StateRevoked)
		w.forget()
		if _, err = w.verify(i.Token, base); !errors.Is(err, session.ErrInvalidSession) {
			t.Errorf("the old token: %v", err)
		}
		w.forget()
		got, err = w.restamp(req, base)
		requireZero(t, "the same request again", got)
		w.requireRefusal("the same request again", err, session.ErrRefused, audit.ReasonNotActive, i.Session.Family)
		w.requireNoWrite("the same request again")
	})
}

func TestRefresh_RotateErrorBothOrders(t *testing.T) {
	t.Parallel()
	eachOrder(t, func(t *testing.T, w *world, m mode) {
		i := w.mint()
		w.tape.fail("Rotate", 1, m)
		got, err := w.tryRefresh(i.Token, base)
		requireInfra(t, "the refresh", err)
		requireZero(t, "the refresh", got)
		r, ok := w.tape.of("Rotate")[0].args[0].(session.Rotation)
		if !ok {
			t.Fatal("no rotation")
		}
		w.forget()
		if _, err = w.verify(i.Token, base); err != nil {
			t.Fatalf("the presented token on a request: %v", err)
		}
		now := exact
		if m == after {
			_, err = w.tryRefresh(i.Token, exact.Add(deadline-tick))
			requireOnly(t, "one microsecond before the deadline", err, session.ErrRetry)
			now = exact.Add(deadline)
		}
		if _, err = w.tryRefresh(i.Token, now); err != nil {
			t.Fatalf("the presented token at a refresh: %v", err)
		}
		if ok, err := w.st.mem.Activate(w.ctx, session.Activation{Family: r.Family, Digest: r.Next.Digest}, now); ok || err != nil {
			t.Errorf("the lost successor activates: %v, %v", ok, err)
		}
	})
}

func TestRefresh_ActivateErrorNotCommitted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		i := w.mint()
		held := w.record(i.Session.Family)
		w.tape.fail("Activate", 1, before)
		got, err := w.tryRefresh(i.Token, base)
		requireInfra(t, "the refresh", err)
		requireZero(t, "the refresh", got)
		if len(w.tape.of("Revoke")) != 0 || !reflect.DeepEqual(w.record(i.Session.Family), held) {
			t.Error("the family changed")
		}
		w.forget()
		if _, err = w.verify(i.Token, base); err != nil {
			t.Errorf("the presented token on a request: %v", err)
		}
		_, err = w.tryRefresh(i.Token, exact.Add(deadline-tick))
		requireOnly(t, "one microsecond before the deadline", err, session.ErrRetry)
		if _, err = w.tryRefresh(i.Token, exact.Add(deadline)); err != nil {
			t.Errorf("at the deadline: %v", err)
		}
	})
}

func TestRefresh_ActivateErrorCommitted(t *testing.T) {
	t.Parallel()
	for name, policy := range map[string]func(*session.Config){"Window": func(*session.Config) {}, "NoGrace": noGrace} {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			i := w.mint()
			w.tape.fail("Activate", 1, after)
			got, err := w.tryRefresh(i.Token, base)
			requireInfra(t, name, err)
			requireZero(t, name, got)
			if len(w.tape.of("Revoke")) != 0 {
				t.Errorf("%s: the family was revoked", name)
			}
			w.forget()
			_, err = w.verify(i.Token, base)
			w.requireRefusal(name+": the presented token on a request", err, session.ErrInvalidSession, audit.ReasonUsed, i.Session.Family)
			if name == "NoGrace" {
				w.requireReuse(name, i.Token, base, i.Session.Family)
				return
			}
			var successor string
			for _, after := range []time.Duration{0, time.Second, grace + skew - tick} {
				got, err = w.tryRefresh(i.Token, exact.Add(after))
				if err != nil {
					t.Fatalf("%v after the activation: %v", after, err)
				}
				if token := got.Token.Reveal(); successor != "" && successor != token {
					t.Error("two successors")
				} else {
					successor = token
				}
			}
			if _, err = w.verify(got.Token, base); err != nil {
				t.Errorf("the successor: %v", err)
			}
			w.requireReuse("at the end of the window", i.Token, exact.Add(grace+skew), i.Session.Family, got.Token)
		})
	}
}

func TestMint_CreateErrorBothOrders(t *testing.T) {
	t.Parallel()
	eachOrder(t, func(t *testing.T, w *world, m mode) {
		old := w.mint()
		w.tape.fail("Create", 1, m)
		got, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family }), base)
		requireInfra(t, "the mint", err)
		requireZero(t, "the mint", got)
		w.requireCalls("the mint", "Get", read, admit, "Create")
		written, _ := w.createArgs()
		w.forget()
		if _, err = w.verify(old.Token, base); err != nil {
			t.Errorf("the session it was to replace: %v", err)
		}
		if m == after {
			w.requireState("the family of the mint", written.Family, session.StatePending)
		}
		infos, err := w.m.List(w.ctx, w.st, w.subject, base)
		if err != nil || len(infos) != 1 || infos[0].Family != old.Session.Family {
			t.Errorf("the device list: %+v, %v", infos, err)
		}
		if _, err = w.verifyFamily(written.Family, base); !errors.Is(err, session.ErrInvalidSession) {
			t.Errorf("the family of the mint on a request: %v", err)
		}
	})
}

func TestMint_ActivateErrorBothOrders(t *testing.T) {
	t.Parallel()
	eachOrder(t, func(t *testing.T, w *world, m mode) {
		old := w.mint()
		w.tape.fail("Activate", 1, m)
		got, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family }), base)
		requireInfra(t, "the mint", err)
		w.revokedMint("the mint", got)
		w.requireLiveRevoke("the mint")
		if events := w.log.take(); len(events) != 0 {
			t.Errorf("events %+v", events)
		}
		if _, err = w.verify(old.Token, base); err != nil {
			t.Errorf("the session it was to replace: %v", err)
		}
	})
}
