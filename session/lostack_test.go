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

// A store write that answers an error may have been committed. The call then
// fails, hands out nothing, and revokes no session somebody holds. These tests
// pin what every token gets next, for a write that was not committed, one that
// was, and one that is committed later.

// history is a family with every kind of token a re-key can meet.
type history struct {
	i                session.Issued // the first token and session
	head             session.Issued
	pending          session.Rotation // in flight, written by a crashed refresh
	inside, at, old  keyring.Secret   // rotated a microsecond inside the window, at its edge, and before it
	now              time.Time        // of the re-key
	family           string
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
	h.head, h.family, h.now = h.i, h.i.Session.Family, exact.Add(time.Hour)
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

func (w *world) requireUnknownToken(why string, token keyring.Secret, now time.Time) {
	w.Helper()
	w.forget()
	_, err := w.verify(token, now)
	w.requireRefusal(why+", on a request", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
	if w.cfg.Rotation != session.NoRotation() {
		_, err = w.tryRefresh(token, now)
		w.requireRefusal(why+", at a refresh", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
	}
}

// sameTokens requires that every token of the history is what it was before the
// call: the head works on a request, the pending one never left the process, and
// the rotated ones are used.
func (w *world) sameTokens(why string, h *history) {
	w.Helper()
	if _, err := w.verify(h.head.Token, h.now); err != nil {
		w.Fatalf("%s: the presented token: %v", why, err)
	}
	if !h.rotate {
		return
	}
	for _, token := range []keyring.Secret{h.i.Token, h.old, h.at, h.inside} {
		w.forget()
		_, err := w.verify(token, h.now)
		w.requireRefusal(why+": a rotated token", err, session.ErrInvalidSession, audit.ReasonUsed, h.family)
	}
	if _, row, err := w.st.mem.Lookup(w.ctx, []keyring.Digest{h.pending.Next.Digest}); err != nil || row.State != session.TokenPending {
		w.Fatalf("%s: the pending successor: %v, %v", why, row.State, err)
	}
	w.forget()
}

// lostTokens requires what a committed re-key leaves although nobody got its
// token: the old head and what was rotated inside the window are unknown at any
// clock and end nothing, and older ones are still found out as reuse.
func (w *world) lostTokens(why string, h *history) {
	w.Helper()
	gone := map[string]keyring.Secret{"the old head": h.head.Token}
	if h.rotate {
		gone["a token rotated inside the window"] = h.inside
		gone["a token rotated at its edge"] = h.at
	}
	// At the commit, just before the window of the old head would have closed, and
	// after it.
	for _, after := range []time.Duration{0, grace + skew - tick, grace + skew, time.Minute} {
		for name, token := range gone {
			w.requireUnknownToken(why+": "+name, token, h.now.Add(after))
		}
	}
	if h.rotate {
		a := session.Activation{Family: h.family, Digest: h.pending.Next.Digest}
		if ok, err := w.st.mem.Activate(w.ctx, a, h.now); ok || err != nil {
			w.Fatalf("%s: the rotation in flight activates: %v, %v", why, ok, err)
		}
	}
	w.forget()
	if err := w.end(h.head.Token, h.now); err != nil || len(w.log.take()) != 0 {
		w.Fatalf("%s: a logout with the old head: %v", why, err)
	}
	w.requireState(why, h.family, session.StateActive)
}

// rekeyFails runs a step-up whose Rekey answers an error in mode m and requires
// an infrastructure failure that hands out and revokes nothing.
func (w *world) rekeyFails(why string, h *history, m mode) session.ReauthRequest {
	w.Helper()
	req := w.stepUp(h.head.Session, h.now)
	w.tape.fail("Rekey", 1, m)
	got, err := w.reauth(req, h.now)
	requireInfra(w, why, err)
	requireZero(w, why, got)
	if n := len(w.tape.of("Revoke")); n != 0 {
		w.Fatalf("%s: the family was revoked", why)
	}
	if n := len(w.log.take()); n != 0 {
		w.Fatalf("%s: %d events for a call whose outcome nobody knows", why, n)
	}
	w.tape.calls = nil
	return req
}

func TestReauth_RekeyErrorNotCommitted(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			held := w.record(h.family)
			req := w.rekeyFails(name, h, before)
			if !reflect.DeepEqual(w.record(h.family), held) {
				t.Errorf("%s: the family changed", name)
			}
			w.sameTokens(name, h)
			got, err := w.reauth(req, h.now)
			if err != nil {
				t.Fatalf("%s: the same request again: %v", name, err)
			}
			if _, err = w.verify(got.Token, h.now); err != nil {
				t.Errorf("%s: its token: %v", name, err)
			}

			// After a credential change the old token waits for the application to ask
			// again, and nothing is written for it meanwhile.
			w = newWorld(t, policy)
			h = w.lived(name)
			w.creds.change(w.subject, holdLink)
			w.rekeyFails(name, h, before)
			_, err = w.verify(h.head.Token, h.now)
			w.requireRefusal(name+" after a change", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, h.family)
			w.requireNoWrite(name + " after a change")
		})
	}
}

func TestReauth_RekeyErrorCommitted(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			w.rekeyFails(name, h, after)
			w.lostTokens(name, h)
			// An access token issued before the call still names the family, until the
			// credentials change.
			w.forget()
			if _, err := w.verifyFamily(h.family, h.now); err != nil {
				t.Errorf("%s: a request by family: %v", name, err)
			}
			w.creds.change(w.subject, holdLink)
			_, err := w.verifyFamily(h.family, h.now)
			w.requireRefusal(name+": a request by family after a change", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, h.family)

			if h.rotate {
				for why, token := range map[string]func(*history) keyring.Secret{
					"the token before the window": func(h *history) keyring.Secret { return h.old },
					"the first token":             func(h *history) keyring.Secret { return h.i.Token },
				} {
					v := newWorld(t, policy)
					g := v.lived(name)
					v.rekeyFails(name, g, after)
					v.requireReuse(name+": "+why, token(g), g.now, g.family)
				}
			}

			// The same request made again finds the family at its new generation.
			w = newWorld(t, policy)
			h = w.lived(name)
			req := w.rekeyFails(name, h, after)
			got, err := w.reauth(req, h.now)
			if err != nil {
				t.Fatalf("%s: the same request again: %v", name, err)
			}
			if _, err = w.verify(got.Token, h.now); err != nil {
				t.Errorf("%s: its token: %v", name, err)
			}
			w.lostTokens(name+", after the second call", h)
		})
	}
}

// A credential change made the session stale, and the re-key that should carry it
// over is written while its answer is lost. The record then holds the new stamp,
// so an access token that names the family, refused before the call, passes again
// although the call failed and recorded nothing. The documentation of
// Reauthenticate says so. The next change and a revoke both end it.
func TestReauth_RekeyErrorCommittedCarriesAStaleFamilyOver(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		for _, m := range []mode{before, after} {
			synctest.Test(t, func(t *testing.T) {
				why := name + ", " + m.String()
				w := newWorld(t, policy)
				h := w.lived(name)
				w.creds.change(w.subject, holdLink)
				stale := func(when string) {
					t.Helper()
					w.forget()
					_, err := w.verifyFamily(h.family, h.now)
					w.requireRefusal(why+": "+when, err, session.ErrInvalidSession, audit.ReasonCredentialChanged, h.family)
				}
				stale("a request by family before the call")
				w.rekeyFails(why, h, m) // requires that no event was recorded
				if m == before {
					stale("a request by family after a call that wrote nothing")
					return
				}
				if _, err := w.verifyFamily(h.family, h.now); err != nil {
					t.Errorf("%s: a request by family after the call: %v", why, err)
				}
				w.lostTokens(why, h)
				w.creds.change(w.subject, func(*amr.CredentialState) {})
				stale("a request by family after another change")
				if err := w.m.Revoke(w.ctx, w.st, w.subject, h.family, h.now); err != nil {
					t.Fatal(err)
				}
				w.requireState(why, h.family, session.StateRevoked)
			})
		}
	}
}

// The write lands after its answer was given up, whatever the client did in
// between. It is a compare-and-set, so it moves the family only where nothing
// else has.
func TestReauth_RekeyErrorCommitsLate(t *testing.T) {
	t.Parallel()
	for name, policy := range policies {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t, policy)
			h := w.lived(name)
			w.rekeyFails(name, h, late)
			w.sameTokens(name+", before the commit", h)
			// forget clears what is late, so it is taken along.
			w = newWorld(t, policy)
			h = w.lived(name)
			w.rekeyFails(name, h, late)
			if _, err := w.verify(h.head.Token, h.now); err != nil {
				t.Fatalf("%s: before the commit: %v", name, err)
			}
			w.tape.applyLate()
			w.lostTokens(name+", after the commit", h)

			w = newWorld(t, policy)
			h = w.lived(name)
			req := w.rekeyFails(name, h, late)
			second, err := w.reauth(req, h.now)
			if err != nil {
				t.Fatal(err)
			}
			w.lateChangesNothing(name+", after a second call", h, second.Token)
			if !h.rotate {
				return
			}
			w = newWorld(t, policy)
			h = w.lived(name)
			w.rekeyFails(name, h, late)
			next, err := w.tryRefresh(h.head.Token, h.now.Add(deadline))
			if err != nil {
				t.Fatal(err)
			}
			w.lateChangesNothing(name+", after a rotation", h, next.Token)
		})
	}
}

// lateChangesNothing applies a late re-key behind a later one and requires that
// head is still the one token of the family that works.
func (w *world) lateChangesNothing(why string, h *history, head keyring.Secret) {
	w.Helper()
	held := w.record(h.family)
	w.tape.applyLate()
	if !reflect.DeepEqual(w.record(h.family), held) {
		w.Errorf("%s: the late write moved the family", why)
	}
	if _, err := w.verify(head, h.now); err != nil {
		w.Errorf("%s: the head: %v", why, err)
	}
	if _, err := w.verify(h.head.Token, h.now); err == nil {
		w.Errorf("%s: a second token of the family verifies", why)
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
		if len(w.tape.of("Revoke")) != 0 {
			t.Error("the family was revoked")
		}
		w.forget()
		got, err = w.reauth(req, base)
		if m == before {
			if err != nil {
				t.Errorf("the same request again: %v", err)
			}
			return
		}
		requireZero(t, "the same request again", got)
		w.requireRefusal("the same request again", err, session.ErrRefused, audit.ReasonUnknown, i.Session.Family)
		w.requireNoWrite("the same request again")
		w.requireState("the same request again", i.Session.Family, session.StateActive)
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
		if len(w.tape.of("Revoke")) != 0 {
			t.Error("the family was revoked")
		}
		w.forget()
		_, err = w.verify(i.Token, base)
		if m == before {
			w.requireRefusal("the old token", err, session.ErrInvalidSession, audit.ReasonCredentialChanged, i.Session.Family)
			if _, err = w.restamp(req, base); err != nil {
				t.Errorf("the same request again: %v", err)
			}
			return
		}
		w.requireRefusal("the old token", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
		got, err = w.restamp(req, base)
		requireZero(t, "the same request again", got)
		w.requireRefusal("the same request again", err, session.ErrRefused, audit.ReasonCredentialChanged, i.Session.Family)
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
