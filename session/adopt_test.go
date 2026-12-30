package session_test

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// carried returns a session of another system, for a cookie value of its own.
func (w *world) carried(edits ...func(*session.AdoptRequest)) session.AdoptRequest {
	w.Helper()
	req := session.AdoptRequest{
		Token:   keyring.NewSecret(rand.Text()),
		Subject: w.subject,
		Methods: []amr.Method{amr.PWD},
		Proofs:  []amr.Proof{{Kind: amr.PasswordInput, ID: w.pwd}},
		Since:   w.since(), AuthTime: base.Add(-time.Hour), CreatedAt: base.Add(-time.Hour), ExpiresAt: base.Add(lifetime),
	}
	for _, edit := range edits {
		edit(&req)
	}
	return req
}

// holding makes the client of the session hold value.
func holding(value string) func(*session.AdoptRequest) {
	held := keyring.NewSecret(value)
	return func(r *session.AdoptRequest) { r.Token = held }
}

func (w *world) adopt(req session.AdoptRequest, now time.Time) (bool, error) {
	return w.m.Adopt(w.ctx, w.st, req, now)
}

// adopted moves req and requires that it was moved.
func (w *world) adopted(req session.AdoptRequest) session.Session {
	w.Helper()
	if moved, err := w.adopt(req, base); err != nil || !moved {
		w.Fatalf("a live session is moved: %t, %v", moved, err)
	}
	s, err := w.verify(req.Token, base)
	if err != nil {
		w.Fatalf("the cookie of a session that was moved: %v", err)
	}
	w.forget()
	return s
}

// requireLeft requires that a run moves nothing and that the cookie stays refused.
func (w *world) requireLeft(why string, req session.AdoptRequest, now time.Time) {
	w.Helper()
	if moved, err := w.adopt(req, now); err != nil || moved {
		w.Errorf("%s: moved again: %t, %v", why, moved, err)
	}
	if _, err := w.verify(req.Token, now); err == nil {
		w.Errorf("%s: the ended session verifies again", why)
	}
}

func TestAdopt_KeepsCookiesAlive(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, n := range []int{22, 128} {
		req := w.carried(holding(strings.Repeat("Ab3_-", 26)[:n]))
		s := w.adopted(req)
		if s.Subject != w.subject || !s.AuthTime.Equal(exact.Add(-time.Hour)) || !s.CreatedAt.Equal(exact.Add(-time.Hour)) || !s.ExpiresAt.Equal(exact.Add(lifetime)) || len(s.Methods) != 1 || len(s.Proofs) != 1 {
			t.Errorf("the session of %d characters is %+v", n, s)
		}
		if len(s.Family) != 22 {
			t.Errorf("the family id is %q", s.Family)
		}
		if _, err := w.tryRefresh(req.Token, base); err != nil {
			t.Errorf("its refresh: %v", err)
		}
		if err := w.end(req.Token, base); err != nil {
			t.Errorf("its logout: %v", err)
		}
		w.requireState("its logout", s.Family, session.StateRevoked)
	}
	if n := count[audit.SessionMinted](w.log.take()); n != 0 {
		t.Errorf("%d sign-ins recorded for sessions that were moved", n)
	}
}

// The backfill runs again after the new key became active, as on a redeploy during a
// rotation. A digest under the new key matches no row, so the row alone cannot tell.
func TestAdopt_EndedSessionStaysEndedAfterAPromotion_CWE613(t *testing.T) {
	t.Parallel()
	for why, end := range map[string]func(w *world, s session.Session, req session.AdoptRequest) error{
		"signed out": func(w *world, _ session.Session, req session.AdoptRequest) error { return w.end(req.Token, base) },
		"revoked": func(w *world, s session.Session, _ session.AdoptRequest) error {
			return w.m.Revoke(w.ctx, w.st, w.subject, s.Family, base)
		},
		"every session revoked": func(w *world, _ session.Session, _ session.AdoptRequest) error {
			_, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base)
			return err
		},
		"erased": func(w *world, _ session.Session, _ session.AdoptRequest) error {
			return w.m.Purge(w.ctx, w.st, w.subject, base)
		},
		// The old value is out of the store, and was handed to nobody any more.
		"replaced by a re-authentication": func(w *world, s session.Session, _ session.AdoptRequest) error {
			_, err := w.reauth(w.stepUp(s, base), base)
			return err
		},
	} {
		p := newPhases(t)
		w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
		w.ring = p.first
		req := w.carried()
		s := w.adopted(req)
		if err := end(w, s, req); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		// Each ring that may come: none changed, the new key active, the old one retired
		// (which no lookup can bridge), and the old one active again after a rollback.
		for ring, next := range map[string]*keyring.Ring{"the same ring": p.first, "promoted": p.second, "retired": p.last, "rolled back": p.old} {
			w.use(next)
			req.Since = w.since()
			w.requireLeft(why+", "+ring, req, base)
		}
	}
}

// Two instances with different active keys run the backfill at once: one is held just
// before its write while the other moves the session and signs it out.
func TestAdopt_InstancesWithOtherRingsMoveItOnce_CWE613(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	for why, pair := range map[string][2]*keyring.Ring{
		"the key promoted meanwhile": {p.first, p.second}, "rolled back meanwhile": {p.second, p.first},
		"no key in common": {p.old, p.last},
	} {
		w := newWorld(t, func(c *session.Config) { c.Ring = pair[0] })
		w.ring = pair[0]
		req := w.carried()
		cfg := w.cfg
		cfg.Ring = pair[1]
		other := w.manager(cfg)
		theirs := req
		quiet := &creds{tape: &tape{}, state: map[string]amr.CredentialState{w.subject: w.creds.of(w.subject)}}
		var err error
		if theirs.Since, err = other.Fingerprint(w.ctx, quiet, w.subject); err != nil {
			t.Fatal(err)
		}
		ran := false
		w.tape.on("Create", 1, func() {
			ran = true
			if moved, inside := other.Adopt(w.ctx, w.st.mem, theirs, base); inside != nil || !moved {
				t.Errorf("%s: the instance that is first: %t, %v", why, moved, inside)
			}
			if inside := other.End(w.ctx, w.st.mem, theirs.Token, base); inside != nil {
				t.Errorf("%s: its logout: %v", why, inside)
			}
		})
		w.requireLeft(why, req, base)
		if !ran {
			t.Fatalf("%s: the two did not overlap", why)
		}
		if _, err := other.Verify(w.ctx, w.st.mem, quiet, req.Token, base); err == nil {
			t.Errorf("%s: the ended session verifies on the other instance", why)
		}
	}
}

// A family that an application wrote under an id of its own is found by its digest,
// under every key the ring holds.
func TestAdopt_FindsAFamilyUnderAnyHeldKey_CWE613(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
	w.ring = p.first
	req := w.carried()
	digest, err := p.first.Digest("session.token", []byte(req.Token.Reveal()))
	if err != nil {
		t.Fatal(err)
	}
	r := session.Record{
		Family: randomID(t, "own-"), Subject: w.subject, State: session.StatePending, Generation: 1, Methods: req.Methods,
		Proofs: req.Proofs, Fingerprint: req.Since, AuthTime: exact, CreatedAt: exact, ActivateBy: exact.Add(time.Minute),
		LastSeenAt: exact, ExpiresAt: exact.Add(lifetime),
	}
	row := session.TokenRow{Digest: digest, Family: r.Family, Generation: 1, State: session.TokenPending, CreatedAt: exact}
	if err := w.st.mem.Create(w.ctx, r, row, exact); err != nil {
		t.Fatal(err)
	}
	w.endNow(r.Family)
	w.use(p.second)
	req.Since = w.since()
	w.requireLeft("a family of the application's own", req, base)
	w.requireNoWrite("a family of the application's own")
}

// A revoke that lands between the two writes ends the session, and it stays so.
func TestAdopt_RevokeBetweenTheWritesWins_CWE613(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.carried()
	w.tape.on("Activate", 1, func() {
		if n, err := w.st.mem.RevokeSubject(w.ctx, w.subject, "", base); err != nil || n != 1 {
			t.Errorf("the revoke ended %d, %v", n, err)
		}
	})
	w.requireLeft("the first run", req, base)
	w.requireLeft("the second run", req, base)
}

// A session that is over in the other system is not moved: the store may have forgotten
// by then that it was ended here.
func TestAdopt_ExpiredIsNotMoved_CWE613(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.carried(func(r *session.AdoptRequest) { r.ExpiresAt = base.Add(time.Minute) })
	for _, now := range []time.Time{exact.Add(time.Minute), base.Add(time.Hour)} {
		if moved, err := w.adopt(req, now); err != nil || moved {
			t.Errorf("at %v: %t, %v", now.Sub(exact), moved, err)
		}
	}
	w.requireNoWrite("a session that is over")
	if moved, err := w.adopt(req, exact.Add(time.Minute-tick)); err != nil || !moved {
		t.Errorf("the last instant: %t, %v", moved, err)
	}
}

func TestAdopt_RefusesWhatNoSessionCanBe(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for why, edit := range map[string]func(*session.AdoptRequest){
		"no token":                  holding(""),
		"a token of 21 characters":  holding(strings.Repeat("a", 21)),
		"a token of 129 characters": holding(strings.Repeat("a", 129)),
		"a token with a pad":        holding(strings.Repeat("a", 42) + "="),
		"no subject":                func(r *session.AdoptRequest) { r.Subject = "" },
		"no methods":                func(r *session.AdoptRequest) { r.Methods = nil },
		"no proofs":                 func(r *session.AdoptRequest) { r.Proofs = nil },
		"a proof without an id":     func(r *session.AdoptRequest) { r.Proofs = []amr.Proof{{Kind: amr.PasswordInput}} },
		"no stamp":                  func(r *session.AdoptRequest) { r.Since = "" },
		"a stamp of no form":        func(r *session.AdoptRequest) { r.Since = "nonsense" },
		"no AuthTime":               func(r *session.AdoptRequest) { r.AuthTime = time.Time{} },
		"an AuthTime after now":     func(r *session.AdoptRequest) { r.AuthTime = base.Add(tick) },
		"no CreatedAt":              func(r *session.AdoptRequest) { r.CreatedAt = time.Time{} },
		"a CreatedAt after now":     func(r *session.AdoptRequest) { r.CreatedAt = base.Add(tick) },
		"no ExpiresAt":              func(r *session.AdoptRequest) { r.ExpiresAt = time.Time{} },
	} {
		moved, err := w.adopt(w.carried(edit), base)
		requireInfra(t, why, err)
		if moved {
			t.Errorf("%s: moved beside the error", why)
		}
		w.requireCalls(why)
	}
	at := func(r *session.AdoptRequest) { r.AuthTime, r.CreatedAt = base, base }
	if moved, err := w.adopt(w.carried(at), base); err != nil || !moved {
		t.Errorf("a session made now: %t, %v", moved, err)
	}
}

// A store that fails moved nothing that anybody may rely on, and what it carries inside
// its error is no answer.
func TestAdopt_AStoreFaultIsNoAnswer_CWE755(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"Lookup", "Create", "Activate"} {
		for _, m := range []mode{before, after} {
			if method == "Lookup" && m == after {
				continue // it writes nothing, so nothing is lost with its answer
			}
			for _, cause := range []error{errInjected, errors.Join(store.ErrDuplicate, session.ErrInvalidSession)} {
				w := newWorld(t)
				w.tape.fail(method, 1, m).err = cause
				req := w.carried()
				moved, err := w.adopt(req, base)
				requireInfra(t, method+" "+m.String(), err)
				if moved {
					t.Errorf("%s %v: moved beside the error", method, m)
				}
			}
		}
	}
}

// Before a session was moved nothing here can end it: the sign-out of its cookie answers
// nil, a revoke of the subject counts none, and the next run moves it. That is why the
// other system ends it too until every session was moved.
func TestEnd_BeforeTheMoveEndsNothing_CWE613(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.carried()
	if err := w.end(req.Token, base); err != nil {
		t.Errorf("the sign-out: %v", err)
	}
	if n, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base); n != 0 || err != nil {
		t.Errorf("the revoke: %d, %v", n, err)
	}
	w.adopted(req)
}

// The call has one deadline like every other that writes a family.
func TestAdopt_ActivatesNothingLate(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *session.Config) { c.Deadline = 100 * time.Millisecond })
	w.tape.then("Create", 1, func() { time.Sleep(110 * time.Millisecond) }) // past the deadline, whatever the load
	req := w.carried()
	moved, err := w.adopt(req, base)
	requireInfra(t, "a call past its deadline", err)
	if moved || len(w.tape.of("Activate")) != 0 {
		t.Error("a session was activated after the deadline")
	}
}

// Whatever happens to a session, on whichever ring: it is moved in once, and once it has
// ended its cookie never verifies again.
func FuzzAdopt_NeverTwice(f *testing.F) {
	for _, seed := range []string{"\x00\x10\x01\x11", "\x00\x05\x20\x02\x30\x03", "\x00\x03\x20\x30\x01", "\x00\x04\x10\x20\x30"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, steps []byte) {
		p := newPhases(t)
		rings := []*keyring.Ring{p.first, p.second, p.last, p.old}
		w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
		w.ring = p.first
		req := w.carried()
		moves, ended := 0, false
		var family string
		for _, step := range steps[:min(len(steps), 24)] {
			w.use(rings[step>>4%4])
			req.Since = w.since()
			switch step % 7 {
			case 0, 1:
				moved, err := w.adopt(req, base)
				if err != nil {
					t.Fatal(err)
				}
				if moved {
					moves++
					s, err := w.verify(req.Token, base)
					if err != nil {
						t.Fatal(err)
					}
					family = s.Family
				}
			case 2:
				// End answers nil also for what this instance cannot find, which ends nothing:
				// a session that was not moved yet, or one under a key its ring lacks.
				_, unfound := w.verify(req.Token, base)
				if err := w.end(req.Token, base); err == nil && unfound == nil {
					ended = true
				}
			case 3:
				if n, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base); err != nil {
					t.Fatal(err)
				} else if n > 0 {
					ended = true
				}
			case 4:
				if err := w.m.Purge(w.ctx, w.st, w.subject, base); err != nil {
					t.Fatal(err)
				}
				ended = true
			case 5:
				_, err := w.tryRefresh(req.Token, base) // its row is no longer the head
				ended = err == nil || ended
			default:
				if family != "" {
					_, err := w.reauth(session.ReauthRequest{
						Family: family, Subject: w.subject, Methods: req.Methods, Proofs: req.Proofs, Since: req.Since, AuthTime: base,
					}, base)
					ended = err == nil || ended
				}
			}
			if _, err := w.verify(req.Token, base); err == nil && ended {
				t.Fatalf("the cookie verifies after step %d of %x", step, steps)
			}
			w.forget()
		}
		if moves > 1 {
			t.Fatalf("moved %d times by %x", moves, steps)
		}
	})
}
