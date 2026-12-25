package session_test

import (
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

func (w *world) end(token keyring.Secret, now time.Time) error {
	return w.m.End(w.ctx, w.st, token, now)
}

// A logout works with whatever the browser still holds: a cookie another tab
// rotated, one past its limits, one whose credentials changed.
func TestEnd_RotatedAndStaleTokenEndsFamily(t *testing.T) {
	t.Parallel()
	for why, tc := range map[string]struct {
		now  time.Time
		edit func(w *world, i session.Issued)
	}{
		"current": {base, func(*world, session.Issued) {}},
		"rotated": {base, func(w *world, i session.Issued) { w.refresh(i.Token, base) }},
		"rotated twice": {base.Add(time.Hour), func(w *world, i session.Issued) {
			w.refresh(w.refresh(i.Token, base).Token, base)
		}},
		"pending": {base, func(w *world, _ session.Issued) {
			w.st.doctor = func(_ *session.Record, row *session.TokenRow) { row.State = session.TokenPending }
		}},
		"past both limits": {exact.Add(lifetime + idle), func(*world, session.Issued) {}},
		"stale stamp":      {base, func(w *world, _ session.Issued) { w.creds.change(w.subject, rotatePassword) }},
	} {
		w := newWorld(t)
		i := w.mint()
		tc.edit(w, i)
		w.forget()
		if err := w.end(i.Token, tc.now); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		w.requireCalls(why, "Lookup", "Revoke", log)
		w.requireState(why, i.Session.Family, session.StateRevoked)
		want := []audit.Event{audit.SessionRevoked{Subject: w.subject, Family: i.Session.Family}}
		if events := w.log.take(); !reflect.DeepEqual(events, want) {
			t.Errorf("%s: events %+v, want %+v", why, events, want)
		}
	}
}

func TestEnd_UnknownIsNil(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	replaced, err := w.reauth(w.stepUp(i.Session, base), base)
	if err != nil {
		t.Fatal(err)
	}
	ended := w.mint()
	w.endNow(ended.Session.Family)
	w.forget()
	for why, token := range map[string]keyring.Secret{
		"unknown": keyring.NewSecret(strings.Repeat("a", 43)), "replaced by a re-authentication": i.Token, "of an ended family": ended.Token,
	} {
		if err := w.end(token, base); err != nil {
			t.Errorf("a token %s: %v", why, err)
		}
	}
	w.tape.reset()
	for _, token := range []string{"", "short", strings.Repeat("a", 42) + "!"} {
		if err := w.end(keyring.NewSecret(token), base); err != nil {
			t.Errorf("a token outside the grammar: %v", err)
		}
	}
	w.requireCalls("tokens outside the grammar")
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events for logouts that ended nothing", n)
	}
	w.requireState("the live session", replaced.Session.Family, session.StateActive)
}

// The attack: a store that matches loosely ends the session of somebody else
// (CWE-639).
func TestEnd_ForeignRowEndsNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i, other := w.mint(), w.mint()
	row, _ := w.row(other.Token)
	for why, doctor := range map[string]func(*session.Record, *session.TokenRow){
		"another digest":                 func(r *session.Record, held *session.TokenRow) { *r, *held = w.record(other.Session.Family), row },
		"a family the row does not name": func(r *session.Record, _ *session.TokenRow) { *r = w.record(other.Session.Family) },
	} {
		w.st.doctor = doctor
		if err := w.end(i.Token, base); err != nil {
			t.Errorf("%s: %v", why, err)
		}
		w.requireNoWrite(why)
	}
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events", n)
	}
}

// A damaged session that nobody could log out would live until it expires.
func TestEnd_MalformedRecordStillEnds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	for why, doctor := range map[string]func(*session.Record, *session.TokenRow){
		"no family":            func(r *session.Record, _ *session.TokenRow) { r.Family = "" },
		"no subject":           func(r *session.Record, _ *session.TokenRow) { r.Subject = "" },
		"a row without family": func(_ *session.Record, row *session.TokenRow) { row.Family = "" },
		"a row without digest": func(_ *session.Record, row *session.TokenRow) { row.Digest = nil },
	} {
		w.st.doctor = doctor
		w.requireStoreFault(why, w.end(i.Token, base))
	}
	w.st.doctor = func(r *session.Record, row *session.TokenRow) {
		*r = session.Record{Family: r.Family, Subject: r.Subject, State: session.StateActive}
		*row = session.TokenRow{Digest: row.Digest, Family: row.Family}
	}
	if err := w.end(i.Token, base); err != nil {
		t.Fatalf("a record of its ids alone: %v", err)
	}
	w.requireState("a record of its ids alone", i.Session.Family, session.StateRevoked)
}

// The attack: a family id read from a log or a device list ends somebody else's
// session, or tells that it exists (CWE-639, CWE-204).
func TestRevoke_CrossSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	for why, tc := range map[string]struct{ subject, family string }{
		"another subject's": {"other", i.Session.Family}, "unknown": {w.subject, "unknown"}, "empty": {w.subject, ""},
		"256 bytes": {w.subject, strings.Repeat("f", 256)}, "a NUL byte": {w.subject, "a\x00"},
	} {
		if err := w.m.Revoke(w.ctx, w.st, tc.subject, tc.family, base); err != nil {
			t.Errorf("%s: %v", why, err)
		}
	}
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events for revokes that ended nothing", n)
	}
	w.requireState("after them", i.Session.Family, session.StateActive)
	requireInfra(t, "no subject", w.m.Revoke(w.ctx, w.st, "", i.Session.Family, base))
	if err := w.m.Revoke(w.ctx, w.st, w.subject, i.Session.Family, base); err != nil {
		t.Fatal(err)
	}
	w.requireState("the subject's own", i.Session.Family, session.StateRevoked)
	want := []audit.Event{audit.SessionRevoked{Subject: w.subject, Family: i.Session.Family}}
	if events := w.log.take(); !reflect.DeepEqual(events, want) {
		t.Errorf("events %+v, want %+v", events, want)
	}
}

func TestRevokeSubject_KeepsOne(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	kept, first, second := w.mint(), w.mint(), w.mint()
	revoke := func(except string, want int, recorded string) {
		t.Helper()
		n, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, except, base)
		if n != want || err != nil {
			t.Fatalf("RevokeSubject = %d, %v, want %d", n, err, want)
		}
		events := []audit.Event{audit.SubjectSessionsRevoked{Subject: w.subject, Kept: recorded, Count: want}}
		if got := w.log.take(); !reflect.DeepEqual(got, events) {
			t.Fatalf("events %+v, want %+v", got, events)
		}
	}
	revoke(kept.Session.Family, 2, kept.Session.Family)
	w.requireState("the kept one", kept.Session.Family, session.StateActive)
	w.requireState("the first", first.Session.Family, session.StateRevoked)
	w.requireState("the second", second.Session.Family, session.StateRevoked)
	revoke(kept.Session.Family, 0, kept.Session.Family)
	// An id no store can hold names no family, so none is kept.
	revoke("a\x00", 1, "")
	requireNoValue(t, func() (int, error) { return w.m.RevokeSubject(w.ctx, w.st, "", "", base) })
}

func requireNoValue(t *testing.T, run func() (int, error)) {
	t.Helper()
	n, err := run()
	requireInfra(t, "a call without a subject", err)
	if n != 0 {
		t.Errorf("%d returned beside an error", n)
	}
}

// The revoke is what ends a session. A credential is added and removed with the
// epoch held, so the ids and the stamp are what they were: only the revoke keeps
// the old session dead.
func TestRevoke_RemovingAddedCredentialDoesNotReviveSession(t *testing.T) {
	t.Parallel()
	for _, revoked := range []bool{true, false} {
		w := newWorld(t)
		i := w.mint()
		held := w.creds.of(w.subject)
		enrolled := held
		holdTOTP(&enrolled)
		w.creds.hold(w.subject, enrolled)
		if _, err := w.verify(i.Token, base); err == nil {
			t.Fatal("the session is not refused after the enrolment")
		}
		if revoked {
			if _, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base); err != nil {
				t.Fatal(err)
			}
		}
		w.creds.hold(w.subject, held)
		_, err := w.verify(i.Token, base)
		if got := errors.Is(err, session.ErrInvalidSession); got != revoked {
			t.Errorf("revoked %v: the session is refused %v, %v", revoked, got, err)
		}
	}
}

func TestList_InsideBothLimits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Data: []byte("private")} })
	w.pendingFamily()
	ended := w.mint()
	w.endNow(ended.Session.Family)
	list := func(now time.Time) []session.Info {
		t.Helper()
		got, err := w.m.List(w.ctx, w.st, w.subject, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := []session.Info{{
		Family: i.Session.Family, Methods: i.Session.Methods, AuthTime: i.Session.AuthTime,
		CreatedAt: exact, LastSeenAt: exact, ExpiresAt: exact.Add(lifetime),
	}}
	if got := list(exact.Add(idle - tick)); !reflect.DeepEqual(got, want) {
		t.Errorf("one microsecond before the idle limit:\n got %+v\nwant %+v", got, want)
	}
	if got := list(exact.Add(idle)); len(got) != 0 {
		t.Errorf("at the idle limit: %+v", got)
	}
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Subject = "somebody else" }
	got, err := w.m.List(w.ctx, w.st, w.subject, base)
	requireInfra(t, "a family of another subject", err)
	if got != nil {
		t.Error("a list beside an error")
	}
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.State = session.StateRevoked }
	if got := list(base); len(got) != 0 {
		t.Errorf("a store that lists an ended family: %+v", got)
	}
	_, err = w.m.List(w.ctx, w.st, "", base)
	requireInfra(t, "no subject", err)
}

func TestPurge_LateMintRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	if err := w.m.Purge(w.ctx, w.st, w.subject, base); err != nil {
		t.Fatal(err)
	}
	want := []audit.Event{audit.SubjectSessionsPurged{Subject: w.subject}}
	if events := w.log.take(); !reflect.DeepEqual(events, want) {
		t.Errorf("events %+v, want %+v", events, want)
	}
	_, err := w.verify(i.Token, base)
	w.requireRefusal("a token of an erased subject", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
	_, err = w.tryMint(w.signIn(), base)
	w.requireRefusal("a later mint", err, session.ErrRefused, audit.ReasonNotAdmitted, "")
	requireInfra(t, "no subject", w.m.Purge(w.ctx, w.st, "", base))

	w = newWorld(t)
	w.tape.then("Create", 1, func() {
		if failed := w.st.mem.Purge(w.ctx, w.subject, exact); failed != nil {
			t.Error(failed)
		}
	})
	got, err := w.tryMint(w.signIn(), base)
	requireZero(t, "a mint during the erasure", got)
	requireOnly(t, "a mint during the erasure", err, session.ErrRefused)
	requireReason(t, "a mint during the erasure", err, audit.ReasonMintRaced)
}

func TestSweep_Cutoff(t *testing.T) {
	t.Parallel()
	for why, tc := range map[string]struct {
		edit func(*session.Config)
		back time.Duration
	}{"a window": {func(*session.Config) {}, grace + skew}, "no window": {noGrace, skew}} {
		w := newWorld(t, tc.edit)
		if _, err := w.m.Sweep(w.ctx, w.st, base); err != nil {
			t.Fatal(err)
		}
		if got := w.tape.of("EraseSuccessors")[0].now; !got.Equal(exact.Add(-tc.back)) {
			t.Errorf("%s: successors erased before %v, want now minus %v", why, got, tc.back)
		}
	}
	w := newWorld(t)
	i := w.mint()
	next, err := w.tryRefresh(i.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	end := w.tape.of("Activate")[0].now.Add(grace + skew)
	for _, tc := range []struct {
		now  time.Time
		want int
	}{{end, 0}, {end.Add(tick), 1}} {
		if n, failed := w.m.Sweep(w.ctx, w.st, tc.now); n != tc.want || failed != nil {
			t.Errorf("Sweep at %v = %d, %v, want %d", tc.now, n, failed, tc.want)
		}
	}
	if _, err = w.verify(next.Token, base); err != nil {
		t.Errorf("the head after a sweep: %v", err)
	}
}

// An application that already has sessions moves them over without signing
// anybody out.
func TestDigest_AdoptsExistingTokens(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, n := range []int{22, 128} {
		token := keyring.NewSecret(strings.Repeat("Ab3_-", 26)[:n])
		d, err := w.m.Digest(token)
		if err != nil {
			t.Fatal(err)
		}
		family := randomID(t, "adopted-")
		r := session.Record{
			Family: family, Subject: w.subject, State: session.StatePending, Generation: 1, Methods: []amr.Method{amr.PWD},
			Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: w.pwd}}, Fingerprint: w.since(), AuthTime: exact, CreatedAt: exact,
			ActivateBy: exact.Add(time.Minute), LastSeenAt: exact, ExpiresAt: exact.Add(lifetime),
		}
		row := session.TokenRow{Digest: d, Family: family, Generation: 1, State: session.TokenPending, CreatedAt: exact}
		if err = w.st.mem.Create(w.ctx, r, row, exact); err != nil {
			t.Fatal(err)
		}
		if ok, failed := w.st.mem.Activate(w.ctx, session.Activation{Family: family, Digest: d}, exact); !ok || failed != nil {
			t.Fatal(ok, failed)
		}
		if _, err = w.verify(token, base); err != nil {
			t.Errorf("an adopted token of %d characters: %v", n, err)
		}
		if _, err = w.tryRefresh(token, base); err != nil {
			t.Errorf("its refresh: %v", err)
		}
	}
	for _, token := range []string{"", strings.Repeat("a", 21), strings.Repeat("a", 129), strings.Repeat("a", 42) + "="} {
		d, err := w.m.Digest(keyring.NewSecret(token))
		requireInfra(t, "a token outside the grammar", err)
		if d != nil {
			t.Error("a digest beside the error")
		}
	}
}

// The attack: whoever stole a token rotates it without pause, so that no logout
// and no revoke ever finds the session at rest.
func TestRevoke_WinsAgainstARotationLoop(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(w *world, first session.Issued) error{
		"End": func(w *world, first session.Issued) error { return w.end(first.Token, base) },
		"Revoke": func(w *world, first session.Issued) error {
			return w.m.Revoke(w.ctx, w.st, w.subject, first.Session.Family, base)
		},
		"RevokeSubject": func(w *world, _ session.Issued) error {
			_, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base)
			return err
		},
		"Purge": func(w *world, _ session.Issued) error { return w.m.Purge(w.ctx, w.st, w.subject, base) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, func(c *session.Config) {
				c.Audit = audit.Discard()
				c.Rotation = session.Rotating(grace, skew, 1_000_000)
			})
			first := w.mint()
			thief := w.quiet()
			warm, stopped := make(chan struct{}), make(chan keyring.Secret, 1)
			var ended atomic.Bool
			go func() {
				token := first.Token
				defer func() { stopped <- token }()
				for i := 0; ; i++ {
					if i == 50 {
						close(warm)
					}
					over := ended.Load()
					next, err := thief.Refresh(t.Context(), w.st.mem, w.reader(), session.AdmitAll(), token, base)
					if err != nil {
						if i < 50 {
							t.Errorf("rotation %d: %v", i, err)
							close(warm)
						}
						return
					}
					if over {
						t.Errorf("the token rotated after %s had returned", name)
						return
					}
					token = next.Token
				}
			}()
			<-warm
			err := end(w, first)
			ended.Store(true)
			var last keyring.Secret
			select {
			case last = <-stopped:
			case <-time.After(10 * time.Second):
				t.Fatal("the holder still rotates")
			}
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err = w.m.Verify(w.ctx, w.st.mem, w.reader(), last, base); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("the holder's last token on a request: %v", err)
			}
			if _, err = w.m.Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), last, base); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("the holder's last token at a refresh: %v", err)
			}
		})
	}
}

// A subject no store can hold is refused before storage is touched, whatever the
// store would have done with it.
func TestManager_UnstorableSubjectNoStoreCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for why, subject := range map[string]string{"empty": "", "256 bytes": strings.Repeat("s", 256), "a NUL byte": "a\x00", "invalid UTF-8": "a\xff"} {
		requireInfra(t, "Revoke, "+why, w.m.Revoke(w.ctx, w.st, subject, "family", base))
		_, err := w.m.RevokeSubject(w.ctx, w.st, subject, "", base)
		requireInfra(t, "RevokeSubject, "+why, err)
		_, err = w.m.List(w.ctx, w.st, subject, base)
		requireInfra(t, "List, "+why, err)
		requireInfra(t, "Purge, "+why, w.m.Purge(w.ctx, w.st, subject, base))
		w.requireCalls(why)
	}
}

// A subject is 1 to 255 bytes of UTF-8 without a NUL byte,
// and every method that takes one refuses another before it touches storage,
// because databases differ in what they accept.
func TestSubject_UnstorableReachesNoStore(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]string{
		"empty": "", "too long": strings.Repeat("s", 256), "a NUL byte": "a\x00b", "not UTF-8": "a\xffb",
	} {
		w := newWorld(t)
		family := w.mint().Session.Family
		for method, call := range map[string]func() error{
			"Revoke":        func() error { return w.m.Revoke(w.ctx, w.st, subject, family, base) },
			"RevokeSubject": func() error { _, err := w.m.RevokeSubject(w.ctx, w.st, subject, "", base); return err },
			"List":          func() error { _, err := w.m.List(w.ctx, w.st, subject, base); return err },
			"Purge":         func() error { return w.m.Purge(w.ctx, w.st, subject, base) },
		} {
			w.forget()
			if err := call(); err == nil {
				t.Errorf("%s, %s: no error", method, name)
			}
			if calls := w.tape.methods(); len(calls) != 0 {
				t.Errorf("%s, %s: the store was called: %v", method, name, calls)
			}
		}
	}
}
