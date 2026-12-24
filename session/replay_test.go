package session_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// The calls a replay makes, in order.
var replayCalls = []string{"Lookup", "Rotate", read, admit, log}

func TestReplay_SameSuccessor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: []byte("kept")} })
	next := w.refresh(i.Token, base)
	for range 2 {
		got, err := w.tryRefresh(i.Token, base.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		w.requireCalls("a replay", replayCalls...)
		w.requireNoWrite("a replay")
		if got.Token.Reveal() != next.Token.Reveal() || !reflect.DeepEqual(got.Session, next.Session) {
			t.Errorf("a replay answers another token or session:\n got %+v\nwant %+v", got.Session, next.Session)
		}
		want := []audit.Event{audit.SessionRefreshed{Subject: w.subject, Family: i.Session.Family, Generation: 2, Replayed: true}}
		if events := w.log.take(); !reflect.DeepEqual(events, want) {
			t.Errorf("events %+v, want %+v", events, want)
		}
		w.forget()
	}
}

func TestReplay_ChangedCredentialNoToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.refresh(i.Token, base)
	w.creds.change(w.subject, rotatePassword)
	got, err := w.tryRefresh(i.Token, base)
	w.refusedRefresh("a replay after a change", got, err, audit.ReasonCredentialChanged, i.Session.Family)
	w.requireState("a replay after a change", i.Session.Family, session.StateActive)
}

// The attack: an account is blocked, and only the slower of two tabs asks after
// it. Left alive, the token of the faster one would go on verifying.
func TestReplay_AdmitRefusalRevokes(t *testing.T) {
	t.Parallel()
	for reason, answer := range refusals {
		w := newWorld(t)
		i := w.mint()
		next := w.refresh(i.Token, base)
		w.admit.answer = admitWith(answer)
		got, err := w.tryRefresh(i.Token, base)
		requireZero(t, string(reason), got)
		w.requireRefusal(string(reason), err, session.ErrInvalidSession, reason, i.Session.Family)
		w.requireLiveRevoke(string(reason))
		if _, err = w.verify(next.Token, base); err == nil {
			t.Errorf("%s: the successor still verifies", reason)
		}
	}
}

func TestReplay_FailedLogNoToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.refresh(i.Token, base)
	w.tape.fail(log, 1, before)
	got, err := w.tryRefresh(i.Token, base)
	requireOnly(t, "a failed log", err, audit.ErrNotRecorded)
	requireZero(t, "a failed log", got)
	w.requireNoWrite("a failed log")
}

func TestReplay_PastDeadlineNoToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		i := w.mint()
		w.refresh(i.Token, base)
		w.tape.on(log, 1, func() { time.Sleep(deadline) })
		got, err := w.tryRefresh(i.Token, base)
		requireInfra(t, "past the deadline", err)
		requireZero(t, "past the deadline", got)
		w.requireState("past the deadline", i.Session.Family, session.StateActive)
	})
}

// A key this instance has not received yet, or has dropped, is no theft.
func TestReplay_UnopenableNeverRevokes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.refresh(i.Token, base)
	w.st.replay = func(r *session.RotateResult) { r.Successor[len(r.Successor)-1] ^= 1 }
	got, err := w.tryRefresh(i.Token, base)
	requireOnly(t, "an unopenable successor", err, session.ErrRetry)
	requireZero(t, "an unopenable successor", got)
	w.requireNoWrite("an unopenable successor")
	w.requireState("an unopenable successor", i.Session.Family, session.StateActive)
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events", n)
	}
}

// The attack: whoever writes the database seals nothing, but moves a successor.
// A value that opens to another string than the head's token is a fault.
func TestReplay_WrongSuccessorIsAStoreFault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	w.refresh(i.Token, base)
	row, _ := w.row(i.Token)
	w.st.replay = func(r *session.RotateResult) {
		var err error
		r.Successor, err = w.ring.Seal("session.successor", keyring.Frame([]byte(i.Session.Family), row.Digest, r.SuccessorDigest), []byte("another token"))
		if err != nil {
			t.Error(err)
		}
	}
	got, err := w.tryRefresh(i.Token, base)
	requireZero(t, "another successor", got)
	w.requireStoreFault("another successor", err)
}

func TestReplay_AfterSweep(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	next := w.refresh(i.Token, base)
	if n, err := w.st.mem.EraseSuccessors(w.ctx, exact.Add(time.Minute)); n != 1 || err != nil {
		t.Fatalf("EraseSuccessors = %d, %v", n, err)
	}
	got, err := w.tryRefresh(i.Token, base)
	w.refusedRefresh("a replay after a sweep", got, err, audit.ReasonNotActive, i.Session.Family)
	if _, err = w.verify(next.Token, base); err != nil {
		t.Errorf("the head after it: %v", err)
	}
}

// requireReuse presents token and requires the family to end as stolen.
func (w *world) requireReuse(why string, token keyring.Secret, now time.Time, family string, others ...keyring.Secret) {
	w.Helper()
	w.forget()
	got, err := w.tryRefresh(token, now)
	requireZero(w, why, got)
	requireOnly(w, why, err, session.ErrInvalidSession)
	requireReason(w, why, err, audit.ReasonUsed)
	want := []audit.Event{
		audit.SessionReuseDetected{Subject: w.subject, Family: family},
		audit.SessionRefused{Family: family, Reason: audit.ReasonUsed},
	}
	if events := w.log.take(); !reflect.DeepEqual(events, want) {
		w.Fatalf("%s: events %+v, want %+v", why, events, want)
	}
	w.requireState(why, family, session.StateRevoked)
	for _, other := range append(others, token) {
		if _, err := w.verify(other, now); err == nil {
			w.Fatalf("%s: a token of the family still verifies", why)
		}
		if _, err := w.tryRefresh(other, now); err == nil {
			w.Fatalf("%s: a token of the family still refreshes", why)
		}
	}
}

// The attack: a stolen token is rotated by the thief, and the owner presents it
// after the window (RFC 9700, section 4.14.2).
func TestReuse_AfterWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	next, err := w.tryRefresh(i.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	end := w.tape.of("Activate")[0].now.Add(grace + skew)
	if _, err = w.tryRefresh(i.Token, end.Add(-tick)); err != nil {
		t.Fatalf("one microsecond before the end of the window: %v", err)
	}
	w.requireReuse("at the end of the window", i.Token, end, i.Session.Family, next.Token)
}

// Every rotated digest is kept, so no number of rotations pushes the owner's
// token out of sight.
func TestReuse_AfterManyRotations(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	head := i.Token
	for range 200 {
		head = w.refresh(head, base).Token
	}
	w.requireReuse("the first token after 200 rotations", i.Token, base, i.Session.Family, head)
}

func TestReuse_StandsWhenLogFails(t *testing.T) {
	t.Parallel()
	for n := 1; n <= 2; n++ {
		w := newWorld(t, noGrace)
		i := w.mint()
		w.refresh(i.Token, base)
		w.tape.fail(log, n, before)
		got, err := w.tryRefresh(i.Token, base)
		requireZero(t, "a failed log", got)
		requireOnly(t, "a failed log", err, session.ErrInvalidSession, audit.ErrNotRecorded)
		w.requireState("a failed log", i.Session.Family, session.StateRevoked)
	}
}

// Without a window the second use of a token ends the family at once.
func TestReuse_NoGraceSecondUseEndsFamily(t *testing.T) {
	t.Parallel()
	w := newWorld(t, noGrace)
	i := w.mint()
	next := w.refresh(i.Token, base)
	if row, _ := w.row(i.Token); len(row.Successor) != 0 {
		t.Error("a rotation without a window sealed its successor")
	}
	w.requireReuse("the second use", i.Token, base, i.Session.Family, next.Token)
}

func TestFormat_SealedSuccessor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	next := w.refresh(i.Token, base)
	old, _ := w.row(i.Token)
	head, _ := w.row(next.Token)
	family := []byte(i.Session.Family)
	got, err := w.ring.Open("session.successor", keyring.Frame(family, old.Digest, head.Digest), old.Successor)
	if err != nil || string(got) != next.Token.Reveal() {
		t.Fatalf("the successor does not open under the documented owner: %v", err)
	}
	for _, other := range [][]byte{
		keyring.Frame([]byte("other"), old.Digest, head.Digest), keyring.Frame(family, head.Digest, head.Digest), keyring.Frame(family, old.Digest, old.Digest),
	} {
		if _, err = w.ring.Open("session.successor", other, old.Successor); err == nil {
			t.Error("the successor opens for another owner")
		}
	}
	if len(head.Successor) != 0 {
		t.Error("the head holds a successor")
	}
}

// replayAnswer answers a replay with the store's own fields, edited.
type replayAnswer struct {
	*sessiontest.MemoryStore
	edit func(*session.RotateResult)
}

func (s replayAnswer) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	res, err := s.MemoryStore.Rotate(ctx, r, now)
	if res.Outcome == session.RotateReplayed {
		s.edit(&res)
	}
	return res, err
}

// A field the library needs is never answered by its zero value, and a store
// answering against its contract is an infrastructure failure: no token, and no
// verification or retry sentinel.
func TestReplay_ZeroFieldsOfTheAnswerAreStoreFaults(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*session.RotateResult){
		"no generation":       func(r *session.RotateResult) { r.Generation = 0 },
		"another generation":  func(r *session.RotateResult) { r.Generation++ },
		"no successor":        func(r *session.RotateResult) { r.Successor = nil },
		"no successor digest": func(r *session.RotateResult) { r.SuccessorDigest = nil },
	} {
		w := newWorld(t)
		st := replayAnswer{MemoryStore: sessiontest.NewMemoryStore(), edit: edit}
		i, err := w.m.Mint(w.ctx, st, w.creds, w.admit, w.signIn(), base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.m.Refresh(w.ctx, st, w.creds, w.admit, i.Token, base); err != nil {
			t.Fatal(err)
		}
		_, err = w.m.Refresh(w.ctx, st, w.creds, w.admit, i.Token, base)
		if err == nil || errors.Is(err, session.ErrInvalidSession) || errors.Is(err, session.ErrRetry) {
			t.Errorf("%s: %v, want an infrastructure failure", name, err)
		}
	}
}
