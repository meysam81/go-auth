package session_test

import (
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// reader is one operation that reads a stored record by what a caller presented.
type reader struct {
	name    string
	byToken bool // it reads the token row
	// missing is the reason of the answer for a record the store does not hold.
	missing  audit.Reason
	sentinel error
	// prepare returns the operation on the session i.
	prepare func(w *world, i session.Issued) func() error
}

// readers are all of them but End, which needs only the ids, and Verify, whose
// tests stand by themselves.
var readers = []reader{
	{"VerifyFamily", false, audit.ReasonUnknown, session.ErrInvalidSession, func(w *world, i session.Issued) func() error {
		return func() error { _, err := w.verifyFamily(i.Session.Family, base); return err }
	}},
	{"Refresh", true, audit.ReasonUnknown, session.ErrInvalidSession, func(w *world, i session.Issued) func() error {
		return func() error { _, err := w.tryRefresh(i.Token, base); return err }
	}},
	{"Reauthenticate", false, audit.ReasonNotActive, session.ErrRefused, func(w *world, i session.Issued) func() error {
		req := w.stepUp(i.Session, base)
		return func() error { _, err := w.reauth(req, base); return err }
	}},
	{"ReauthenticateByToken", true, audit.ReasonUnknown, session.ErrRefused, func(w *world, i session.Issued) func() error {
		req := w.confirm(i, w.firstPasskey(i))
		return func() error { _, err := w.reauth(req, base); return err }
	}},
	{"Restamp", false, audit.ReasonNotActive, session.ErrRefused, func(w *world, i session.Issued) func() error {
		req := w.addSheet(i.Session.Family)
		return func() error { _, err := w.restamp(req, base); return err }
	}},
	{"ConfirmTicket", false, audit.ReasonNotActive, session.ErrRefused, func(w *world, i session.Issued) func() error {
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}}
		return func() error { _, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base); return err }
	}},
}

func TestRecord_MalformedIsAStoreFaultEverywhere(t *testing.T) {
	t.Parallel()
	list := reader{name: "List", prepare: func(w *world, _ session.Issued) func() error {
		return func() error { _, err := w.m.List(w.ctx, w.st, w.subject, base); return err }
	}}
	replaces := reader{name: "Replaces", prepare: func(w *world, i session.Issued) func() error {
		req := w.signIn(func(r *session.MintRequest) { r.Replaces = i.Session.Family })
		return func() error { _, err := w.tryMint(req, base); return err }
	}}
	for _, op := range append([]reader{list, replaces}, readers...) {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			for _, d := range damages {
				if d.row && !op.byToken {
					continue
				}
				w := newWorld(t)
				i := w.mint()
				run := op.prepare(w, i)
				w.forget()
				held := w.record(i.Session.Family)
				w.spoil(d)
				w.requireStoreFault(d.name, run())
				if !reflect.DeepEqual(w.record(i.Session.Family), held) {
					t.Errorf("%s: the family changed", d.name)
				}
				w.st.doctor = nil
				if err := run(); err != nil {
					t.Errorf("%s: with the field put back: %v", d.name, err)
				}
			}
		})
	}
}

// Nothing tells a session of somebody else from one that is not there (CWE-204).
func TestRecord_MismatchAnswersAsNotFound(t *testing.T) {
	t.Parallel()
	for _, op := range readers {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			// answer runs the operation with the store in one shape and returns the
			// error's text and the refusal recorded.
			answer := func(shape string, doctor func(w *world, other session.Issued) func(*session.Record, *session.TokenRow)) (string, audit.Event) {
				w := newWorld(t)
				i, other := w.mint(), w.mint()
				run := op.prepare(w, i)
				w.forget()
				if doctor == nil {
					if err := w.st.mem.Purge(w.ctx, w.subject, exact); err != nil {
						t.Fatal(err)
					}
				} else {
					w.st.doctor = doctor(w, other)
				}
				err := run()
				requireOnly(t, shape, err, op.sentinel)
				reason := op.missing
				if op.name == "ReauthenticateByToken" && doctor == nil {
					reason = audit.ReasonNotActive // its family is read before its token
				}
				requireReason(t, shape, err, reason)
				w.requireNoWrite(shape)
				events := w.log.take()
				if len(events) != 1 {
					t.Fatalf("%s: events %+v", shape, events)
				}
				return err.Error(), events[0]
			}
			text, event := answer("not found", nil)
			shapes := map[string]func(w *world, other session.Issued) func(*session.Record, *session.TokenRow){
				"another family": func(w *world, other session.Issued) func(*session.Record, *session.TokenRow) {
					rec := w.record(other.Session.Family)
					return func(r *session.Record, _ *session.TokenRow) { *r = rec }
				},
				"another subject": func(*world, session.Issued) func(*session.Record, *session.TokenRow) {
					return func(r *session.Record, row *session.TokenRow) {
						if row == nil {
							r.Subject = "somebody else"
						}
					}
				},
				"another digest": func(w *world, other session.Issued) func(*session.Record, *session.TokenRow) {
					held, _ := w.row(other.Token)
					return func(_ *session.Record, row *session.TokenRow) {
						if row != nil {
							row.Digest = held.Digest
						}
					}
				},
			}
			for shape, doctor := range shapes {
				switch {
				case shape == "another digest" && !op.byToken, shape == "another subject" && op.name == "Refresh":
					continue // it reads no such thing
				case op.name == "ReauthenticateByToken" && shape != "another digest":
					continue // the family is read first, which Reauthenticate covers
				}
				gotText, gotEvent := answer(shape, doctor)
				if op.name != "ReauthenticateByToken" && (gotText != text || gotEvent != event) {
					t.Errorf("%s: %q and %+v, but a session that is not there answers %q and %+v", shape, gotText, gotEvent, text, event)
				}
			}
		})
	}
}

// An id that is present is compared before the form is judged, so a stranger's
// damaged session does not answer otherwise than a missing one.
func TestRecord_MismatchIsJudgedBeforeForm(t *testing.T) {
	t.Parallel()
	for _, op := range readers {
		if op.name == "ReauthenticateByToken" {
			continue // the family is read first, which Reauthenticate covers
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			i := w.mint()
			run := op.prepare(w, i)
			w.forget()
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) {
				*r = session.Record{Family: "another", Subject: "somebody else"}
			}
			err := run()
			w.requireRefusal("another's damaged record", err, op.sentinel, op.missing, "")
			w.requireNoWrite("another's damaged record")
			w.tape.reset()
			for name, empty := range map[string]session.Record{"no subject": {Family: i.Session.Family}, "no family": {Subject: w.subject}} {
				w.st.doctor = func(r *session.Record, _ *session.TokenRow) { *r = empty }
				w.requireStoreFault(name, run())
			}
		})
	}
}
