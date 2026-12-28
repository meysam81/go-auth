package session_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// operation is one method of the manager on a prepared session.
type operation struct {
	// prepare returns the call and what must hold after it failed.
	prepare func(w *world) (run func() (session.Issued, error), judge func(failed string, m mode, err error))
	config  func(*session.Config)
}

// injected are the errors a dependency may answer: every sentinel of the
// package and the mark of a lost event, which must not turn a fault into an
// answer.
var injected = []error{
	errInjected,
	fmt.Errorf("wrapped: %w", session.ErrInvalidSession), fmt.Errorf("wrapped: %w", session.ErrRefused),
	fmt.Errorf("wrapped: %w", session.ErrRetry), fmt.Errorf("wrapped: %w", session.ErrConflict),
	fmt.Errorf("wrapped: %w", session.ErrPurged), &session.RefusedError{Reason: audit.ReasonNotAdmitted},
	fmt.Errorf("wrapped: %w", audit.ErrNotRecorded),
}

// everyCallFails runs op once to learn its calls. Then, for each of them, it
// makes that call fail before its work and after it, with every error, or has
// the caller hang up inside it.
func everyCallFails(t *testing.T, op operation) {
	t.Helper()
	open := func() (*world, func() (session.Issued, error), func(string, mode, error)) {
		w := newWorld(t, func(c *session.Config) {
			if op.config != nil {
				op.config(c)
			}
		})
		run, judge := op.prepare(w)
		w.forget()
		return w, run, judge
	}
	w, run, _ := open()
	if _, err := run(); err != nil && !errors.Is(err, session.ErrInvalidSession) {
		t.Fatalf("without a fault: %v", err)
	}
	calls := w.tape.methods()
	if len(calls) < 2 {
		t.Fatalf("the operation makes the calls %v", calls)
	}
	for k, method := range calls {
		for _, m := range []mode{before, after, hangUp} {
			for _, cause := range injected {
				if method == "Create" && errors.Is(cause, session.ErrPurged) {
					continue // there it is an answer of the store
				}
				w, run, judge := open()
				w.tape.err = cause
				f := w.tape.fail("", k+1, m)
				got, err := run()
				if !f.fired {
					t.Fatalf("call %d (%s) was not made again", k+1, method)
				}
				why := fmt.Sprintf("call %d (%s) %s with %v", k+1, method, m, cause)
				// The caller comes back with a new request.
				w.ctx = context.WithValue(context.Background(), ctxKey{}, "caller")
				w.TB = named{t, why}
				if err != nil {
					requireZero(w, why, got)
				} else if m != hangUp {
					t.Fatalf("%s: the call passed", why)
				}
				switch refused := errors.Is(err, session.ErrInvalidSession) || errors.Is(err, session.ErrRefused); {
				case err == nil:
				case refused && method != log && m != hangUp:
					t.Fatalf("%s: a fault was answered as a refusal: %v", why, err)
				case refused:
				case method == log && m != hangUp:
					requireOnly(t, why, err, audit.ErrNotRecorded)
				default:
					requireInfra(t, why, err)
				}
				judge(method, m, err)
				if m == hangUp {
					break // it answers no injected error
				}
			}
		}
	}
}

// named says in every failure which fault was injected.
type named struct {
	testing.TB
	why string
}

func (n named) Fatalf(format string, args ...any) {
	n.Helper()
	n.TB.Fatalf(n.why+": "+format, args...)
}

func (n named) Fatal(args ...any) {
	n.Helper()
	n.TB.Fatal(append([]any{n.why}, args...)...)
}

// live returns the families of the subject that are active.
func (w *world) live() map[string]bool {
	w.Helper()
	records, err := w.st.mem.List(context.Background(), w.subject, exact)
	if err != nil {
		w.Fatal(err)
	}
	out := make(map[string]bool)
	for i := range records {
		out[records[i].Family] = true
	}
	return out
}

func TestFault_EveryCallOfMint(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		old := w.mint()
		req := w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family })
		return func() (session.Issued, error) { return w.tryMint(req, base) }, func(failed string, m mode, err error) {
			live := w.live()
			replaced := !live[old.Session.Family]
			delete(live, old.Session.Family)
			if err != nil && len(live) != 0 {
				w.Fatalf("%d new sessions are active", len(live))
			}
			if want := err == nil || failed == "Revoke" && m == after; replaced != want {
				w.Fatalf("the replaced session has ended: %v, want %v", replaced, want)
			}
		}
	}})
}

// The one thing that can leave a new family behind is the revoke that undoes it.
// Then the caller was given nothing.
func TestFault_FailedUndoHandsOutNothing(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(w *world){
		"after a fault":   func(w *world) { w.tape.fail(read, 2, before) },
		"after a refusal": func(w *world) { w.admit.answer = refusedAt(2, session.Admission{}) },
		"after a log":     func(w *world) { w.tape.fail(log, 1, before) },
	} {
		w := newWorld(t)
		edit(w)
		w.tape.fail("Revoke", 1, before)
		got, err := w.tryMint(w.signIn(), base)
		requireZero(t, name, got)
		if errors.Is(err, session.ErrRefused) || err == nil || !strings.Contains(err.Error(), "revoke the family") {
			t.Errorf("a mint %s, not undone: %v, want an infrastructure failure that says so", name, err)
		}
		for _, op := range rekeys {
			w := newWorld(t)
			run := op.prepare(w, w.mint())
			w.forget()
			edit(w)
			w.tape.fail("Revoke", 1, before)
			got, err := run(base)
			requireZero(t, name, got)
			if errors.Is(err, session.ErrRefused) || err == nil || !strings.Contains(err.Error(), "revoke the family") {
				t.Errorf("a %s %s, not undone: %v, want an infrastructure failure that says so", op.name, name, err)
			}
		}
	}
	// A refresh that should have ended the family says so.
	w := newWorld(t)
	i := w.mint()
	w.admit.answer = admitWith(session.Admission{})
	w.tape.fail("Revoke", 1, before)
	_, err := w.tryRefresh(i.Token, base)
	requireInfra(t, "a refusal whose revoke failed", err)
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events for a family that is still active", n)
	}
}

func TestFault_EveryCallOfRefresh(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }, func(failed string, m mode, err error) {
			if err == nil {
				return
			}
			w.forget()
			w.requireState("after the fault", i.Session.Family, session.StateActive)
			committed := failed == "Activate" && m == after
			first, err := w.tryRefresh(i.Token, exact.Add(deadline))
			if err != nil {
				w.Fatalf("the presented token at the deadline: %v", err)
			}
			if replayed := len(w.tape.of("Activate")) == 0; replayed != committed {
				w.Fatalf("the successor was replayed: %v, want %v", replayed, committed)
			}
			if again, err := w.tryRefresh(i.Token, exact.Add(deadline)); err != nil || again.Token.Reveal() != first.Token.Reveal() {
				w.Fatalf("another successor the next time: %v", err)
			}
		}
	}})
}

func TestFault_EveryCallOfReplay(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		next := w.refresh(i.Token, base)
		held := w.record(i.Session.Family)
		return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }, func(string, mode, error) {
			if !reflect.DeepEqual(w.record(i.Session.Family), held) {
				w.Fatalf("the family changed")
			}
			w.forget()
			if got, err := w.tryRefresh(i.Token, base); err != nil || got.Token.Reveal() != next.Token.Reveal() {
				w.Fatalf("a replay afterwards: %v", err)
			}
		}
	}})
}

func TestFault_EveryCallOfVerify(t *testing.T) {
	t.Parallel()
	for _, byFamily := range []bool{false, true} {
		everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
			i := w.mint()
			held := w.record(i.Session.Family)
			now := exact.Add(visit)
			check := func() (session.Issued, error) {
				var s session.Session
				var err error
				if byFamily {
					s, err = w.verifyFamily(i.Session.Family, now)
				} else {
					s, err = w.verify(i.Token, now)
				}
				return session.Issued{Session: s}, err
			}
			return check, func(string, mode, error) {
				r := w.record(i.Session.Family)
				r.LastSeenAt = held.LastSeenAt
				if !reflect.DeepEqual(r, held) {
					w.Fatalf("more than the visit changed")
				}
				if _, err := check(); err != nil {
					w.Fatalf("the next request: %v", err)
				}
			}
		}})
	}
}

// aroundRekey judges a failed re-authentication or restamp by where it failed.
func aroundRekey(w *world, i session.Issued, again func() error) func(string, mode, error) {
	calls := 0
	return func(failed string, m mode, err error) {
		if err == nil {
			return
		}
		calls = len(w.tape.of("Rekey"))
		revokes := len(w.tape.of("Revoke"))
		w.forget()
		switch {
		case calls == 0:
			if revokes != 0 {
				w.Fatalf("a family that did not move was revoked")
			}
			w.requireState("before the re-key", i.Session.Family, session.StateActive)
			if row, ok := w.row(i.Token); !ok || row.State != session.TokenCurrent {
				w.Fatalf("the old token is no longer the head")
			}
			if err := again(); err != nil {
				w.Fatalf("the same request again: %v", err)
			}
		case failed == "Rekey":
			if revokes != 1 {
				w.Fatalf("%d revokes after a re-key whose outcome is unknown, want 1", revokes)
			}
			w.requireState("after a re-key that failed", i.Session.Family, session.StateRevoked)
			if _, ok := w.row(i.Token); ok != (m != after) {
				w.Fatalf("the old token is still there: %v", ok)
			}
			if err := again(); !errors.Is(err, session.ErrRefused) {
				w.Fatalf("the same request again: %v, want a refusal", err)
			}
		default:
			w.requireState("after the re-key", i.Session.Family, session.StateRevoked)
		}
	}
}

func TestFault_EveryCallOfReauthenticate(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		req := w.stepUp(i.Session, base)
		run := func() (session.Issued, error) { return w.reauth(req, base) }
		return run, aroundRekey(w, i, func() error { _, err := run(); return err })
	}})
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		req := w.confirm(i, w.firstPasskey(i))
		run := func() (session.Issued, error) { return w.reauth(req, base) }
		return run, aroundRekey(w, i, func() error { _, err := run(); return err })
	}})
}

func TestFault_EveryCallOfRestamp(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		req := w.addSheet(i.Session.Family)
		run := func() (session.Issued, error) { return w.restamp(req, base) }
		return run, aroundRekey(w, i, func() error { _, err := run(); return err })
	}})
}

func TestFault_EveryCallOfConfirmTicket(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}}
		stored := w.record(i.Session.Family)
		return func() (session.Issued, error) {
				got, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
				if err != nil && got != nil {
					w.Fatalf("a ticket beside the error")
				}
				return session.Issued{}, err
			}, func(string, mode, error) {
				w.requireNoWrite("ConfirmTicket")
				if !reflect.DeepEqual(w.record(i.Session.Family), stored) {
					w.Fatalf("the family changed")
				}
			}
	}})
}

// A stolen token is presented and the store fails around the decision. The
// thief gets nothing, and the next presentation ends the family or finds it
// ended.
func TestFault_EveryCallOfReuse(t *testing.T) {
	t.Parallel()
	everyCallFails(t, operation{config: noGrace, prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
		i := w.mint()
		w.refresh(i.Token, base)
		present := func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
		return present, func(failed string, m mode, err error) {
			if failed == log && m != hangUp {
				requireOnly(w, "a reuse that is not recorded", err, session.ErrInvalidSession, audit.ErrNotRecorded)
			}
			w.forget()
			if _, err := present(); !errors.Is(err, session.ErrInvalidSession) {
				w.Fatalf("the next presentation: %v", err)
			}
			w.requireState("after the next presentation", i.Session.Family, session.StateRevoked)
		}
	}})
}

// What was removed stays removed, whatever else failed; what was not is
// reported, so that the caller repeats it.
func TestFault_EveryCallOfARemoval(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]func(w *world, i session.Issued) error{
		"Revoke": func(w *world, i session.Issued) error {
			return w.m.Revoke(w.ctx, w.st, w.subject, i.Session.Family, base)
		},
		"End": func(w *world, i session.Issued) error { return w.end(i.Token, base) },
		"RevokeSubject": func(w *world, _ session.Issued) error {
			n, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base)
			if err != nil && n != 0 {
				w.Fatalf("%d returned beside the error", n)
			}
			return err
		},
		"Purge": func(w *world, _ session.Issued) error { return w.m.Purge(w.ctx, w.st, w.subject, base) },
	} {
		write := name // the store method that removes
		if name == "End" {
			write = "Revoke"
		}
		everyCallFails(t, operation{prepare: func(w *world) (func() (session.Issued, error), func(string, mode, error)) {
			i := w.mint()
			return func() (session.Issued, error) { return session.Issued{}, run(w, i) }, func(failed string, m mode, _ error) {
				ended := !w.live()[i.Session.Family]
				if want := failed == log || failed == write && m == after; ended != want {
					w.Fatalf("the session has ended: %v, want %v", ended, want)
				}
				w.forget()
				if err := run(w, i); err != nil {
					w.Fatalf("the same call again: %v", err)
				}
				if w.live()[i.Session.Family] {
					w.Fatalf("the session outlived the second call")
				}
			}
		}})
	}
	// Sweep and SetAttrs report a failed write as well.
	w := newWorld(t)
	w.tape.fail("EraseSuccessors", 1, before)
	n, err := w.m.Sweep(w.ctx, w.st, base)
	requireInfra(t, "Sweep", err)
	if n != 0 {
		t.Errorf("%d returned beside the error", n)
	}
	w.tape.fail("List", 1, before)
	_, err = w.m.List(w.ctx, w.st, w.subject, base)
	requireInfra(t, "List", err)
}
