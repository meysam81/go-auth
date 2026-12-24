package session_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// grants, removals and refusals are the operations by what a lost event means
// for them.
var (
	grants = map[string]func(w *world, i session.Issued) (session.Issued, error){
		"Mint":    func(w *world, _ session.Issued) (session.Issued, error) { return w.tryMint(w.signIn(), base) },
		"Refresh": func(w *world, i session.Issued) (session.Issued, error) { return w.tryRefresh(i.Token, base) },
		"Reauthenticate": func(w *world, i session.Issued) (session.Issued, error) {
			return w.reauth(w.stepUp(i.Session, base), base)
		},
		"Restamp": func(w *world, i session.Issued) (session.Issued, error) {
			return w.restamp(w.addSheet(i.Session.Family), base)
		},
		"Replay": func(w *world, i session.Issued) (session.Issued, error) {
			first, err := w.quiet().Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, base)
			if err != nil || first.Token.IsZero() {
				w.Fatal(err)
			}
			return w.tryRefresh(i.Token, base)
		},
	}
	removals = map[string]func(w *world, i session.Issued) error{
		"End": func(w *world, i session.Issued) error { return w.end(i.Token, base) },
		"Revoke": func(w *world, i session.Issued) error {
			return w.m.Revoke(w.ctx, w.st, w.subject, i.Session.Family, base)
		},
		"RevokeSubject": func(w *world, _ session.Issued) error {
			_, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base)
			return err
		},
		"Purge": func(w *world, _ session.Issued) error { return w.m.Purge(w.ctx, w.st, w.subject, base) },
	}
	refusalsOf = map[string]struct {
		sentinel error
		run      func(w *world, i session.Issued) error
	}{
		"Verify": {session.ErrInvalidSession, func(w *world, i session.Issued) error { _, err := w.verify(i.Token, base); return err }},
		"VerifyFamily": {session.ErrInvalidSession, func(w *world, i session.Issued) error {
			_, err := w.verifyFamily(i.Session.Family, base)
			return err
		}},
		"Refresh": {session.ErrInvalidSession, func(w *world, i session.Issued) error { _, err := w.tryRefresh(i.Token, base); return err }},
		"Mint": {session.ErrRefused, func(w *world, _ session.Issued) error {
			_, err := w.tryMint(w.signIn(func(r *session.MintRequest) { r.Proofs[0].ID = []byte("old") }), base)
			return err
		}},
		"Reauthenticate": {session.ErrRefused, func(w *world, i session.Issued) error {
			_, err := w.reauth(w.stepUp(i.Session, base), base)
			return err
		}},
		"Restamp": {session.ErrRefused, func(w *world, i session.Issued) error {
			_, err := w.restamp(w.addSheet(i.Session.Family), base)
			return err
		}},
		"ConfirmTicket": {session.ErrRefused, func(w *world, i session.Issued) error {
			_, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, w.addSheet(i.Session.Family), base)
			return err
		}},
	}
)

// A client that hangs up does not keep its refusal out of the log.
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	check := func(name string, w *world) {
		t.Helper()
		calls := w.tape.of(log)
		if len(calls) == 0 {
			t.Errorf("%s recorded nothing", name)
		}
		for _, c := range calls {
			if c.ctxErr != nil || c.deadline != 0 || c.value != "caller" {
				t.Errorf("%s: the logger was given a context with %v, deadline %v, value %v", name, c.ctxErr, c.deadline, c.value)
			}
		}
	}
	for name, op := range refusalsOf {
		w := newWorld(t)
		i := w.mint()
		w.endNow(i.Session.Family)
		// The caller goes away in the last read before the refusal.
		for _, method := range []string{"Lookup", "Get", read} {
			w.tape.then(method, 1, w.tape.cancel)
		}
		requireOnly(t, name, op.run(w, i), op.sentinel)
		check(name, w)
	}
	for name, run := range removals {
		w := newWorld(t)
		i := w.mint()
		for _, method := range []string{"Revoke", "RevokeSubject", "Purge"} {
			w.tape.then(method, 1, w.tape.cancel)
		}
		if err := run(w, i); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		check(name, w)
	}
}

func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	for name, run := range removals {
		w := newWorld(t)
		i := w.mint()
		w.tape.fail(log, 1, before)
		requireOnly(t, name, run(w, i), audit.ErrNotRecorded)
		if w.live()[i.Session.Family] {
			t.Errorf("%s: the session is still active", name)
		}
	}
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	for name, run := range grants {
		w := newWorld(t)
		i := w.mint()
		w.tape.fail(log, 1, before)
		got, err := run(w, i)
		requireOnly(t, name, err, audit.ErrNotRecorded)
		requireZero(t, name, got)
	}
}

func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	for name, op := range refusalsOf {
		w := newWorld(t)
		i := w.mint()
		w.endNow(i.Session.Family)
		w.tape.fail(log, 1, before)
		requireOnly(t, name, op.run(w, i), op.sentinel, audit.ErrNotRecorded)
	}
}

// The exact events of every operation that passes. The refusals are pinned
// where they are tested.
func TestEvents_FieldsPerOperation(t *testing.T) {
	t.Parallel()
	refreshed := func(w *world, i session.Issued, replayed bool) audit.Event {
		return audit.SessionRefreshed{Subject: w.subject, Family: i.Session.Family, Generation: 2, Replayed: replayed}
	}
	moved := func(w *world, i session.Issued) audit.Event {
		return audit.SessionReauthenticated{Subject: w.subject, Family: i.Session.Family, Methods: []amr.Method{amr.PWD}}
	}
	for name, want := range map[string]func(w *world, i, got session.Issued) audit.Event{
		"Mint": func(w *world, _, got session.Issued) audit.Event {
			return audit.SessionMinted{Subject: w.subject, Family: got.Session.Family, Methods: []amr.Method{amr.PWD}}
		},
		"Refresh":        func(w *world, i, _ session.Issued) audit.Event { return refreshed(w, i, false) },
		"Replay":         func(w *world, i, _ session.Issued) audit.Event { return refreshed(w, i, true) },
		"Reauthenticate": func(w *world, i, _ session.Issued) audit.Event { return moved(w, i) },
		"Restamp":        func(w *world, i, _ session.Issued) audit.Event { return moved(w, i) },
	} {
		w := newWorld(t)
		i := w.mint()
		got, err := grants[name](w, i)
		if err != nil {
			t.Fatal(err)
		}
		if events := w.log.take(); !reflect.DeepEqual(events, []audit.Event{want(w, i, got)}) {
			t.Errorf("%s: events %+v, want %+v", name, events, want(w, i, got))
		}
	}
	for name, want := range map[string]func(w *world, i session.Issued) audit.Event{
		"End": func(w *world, i session.Issued) audit.Event {
			return audit.SessionRevoked{Subject: w.subject, Family: i.Session.Family}
		},
		"Revoke": func(w *world, i session.Issued) audit.Event {
			return audit.SessionRevoked{Subject: w.subject, Family: i.Session.Family}
		},
		"RevokeSubject": func(w *world, _ session.Issued) audit.Event {
			return audit.SubjectSessionsRevoked{Subject: w.subject, Count: 1}
		},
		"Purge": func(w *world, _ session.Issued) audit.Event { return audit.SubjectSessionsPurged{Subject: w.subject} },
	} {
		w := newWorld(t)
		i := w.mint()
		if err := removals[name](w, i); err != nil {
			t.Fatal(err)
		}
		if events := w.log.take(); !reflect.DeepEqual(events, []audit.Event{want(w, i)}) {
			t.Errorf("%s: events %+v, want %+v", name, events, want(w, i))
		}
	}
	// What gives no grant, ends nothing and refuses nobody says nothing.
	w := newWorld(t)
	i := w.mint()
	if _, err := w.verify(i.Token, base); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.List(w.ctx, w.st, w.subject, base); err != nil {
		t.Fatal(err)
	}
	if err := w.m.SetAttrs(w.ctx, w.st, i.Session, session.Attrs{Rev: i.Session.Attrs.Rev}, base); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.Sweep(w.ctx, w.st, base); err != nil {
		t.Fatal(err)
	}
	w.firstPasskey(i)
	if events := w.log.take(); len(events) != 0 {
		t.Errorf("events %+v", events)
	}
}

// The attack: an event, a log line or an error text carries what grants access,
// or what the application kept private (CWE-532).
func TestAttrsAbsentFromLogsEventsErrors(t *testing.T) {
	t.Parallel()
	private := []byte("opened from kiosk number 7421")
	withData := func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: private} }
	var texts strings.Builder
	var secrets [][]byte
	keep := func(w *world, i session.Issued, err error) {
		if err != nil {
			fmt.Fprintln(&texts, err)
			fmt.Fprintf(&texts, "%+v %#v\n", err, err)
		}
		if token := i.Token.Reveal(); token != "" {
			secrets = append(secrets, []byte(token))
			if row, ok := w.row(i.Token); ok {
				secrets = append(secrets, row.Digest)
			}
		}
		var buf bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
			l, err := audit.NewSlog(slog.New(h))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range w.log.events {
				if err := l.Log(context.Background(), e); err != nil {
					t.Fatal(err)
				}
			}
		}
		texts.Write(buf.Bytes())
		fmt.Fprintf(&texts, "%+v %#v\n", w.log.events, w.log.events)
	}
	open := func() (*world, session.Issued) {
		w := newWorld(t)
		w.creds.change(w.subject, holdLink)
		i, err := w.tryMint(w.signIn(withData), base)
		keep(w, i, err)
		r := w.record(i.Session.Family)
		secrets = append(secrets, r.Attrs, []byte(r.Fingerprint))
		return w, i
	}
	for name, run := range grants {
		w, i := open()
		got, err := run(w, i)
		keep(w, got, err)
		if name == "Replay" {
			continue // its first half would be refused already
		}
		w, i = open()
		w.creds.change(w.subject, rotatePassword)
		_, err = run(w, i)
		keep(w, session.Issued{}, err)
	}
	for _, run := range removals {
		w, i := open()
		keep(w, session.Issued{}, run(w, i))
	}
	for _, op := range refusalsOf {
		w, i := open()
		w.endNow(i.Session.Family)
		keep(w, session.Issued{}, op.run(w, i))
	}
	for _, d := range damages {
		w, i := open()
		w.spoil(d)
		_, err := w.verify(i.Token, base)
		keep(w, session.Issued{}, err)
	}
	for _, method := range []string{"Lookup", "Rotate", "Activate", read, admit, log} {
		w, i := open()
		w.tape.reset()
		w.tape.fail(method, 1, before)
		_, err := w.tryRefresh(i.Token, base)
		keep(w, session.Issued{}, err)
	}
	text := texts.String()
	if len(text) < 10_000 || !strings.Contains(text, "session_refused") {
		t.Fatalf("the run left only %d bytes", len(text))
	}
	for _, secret := range append(secrets, private) {
		if found := shows(text, secret); found != "" {
			t.Fatalf("an event, a log line or an error shows %.40q", found)
		}
	}
}
