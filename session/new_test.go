package session_test

import (
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// Every zero value is the one that refuses, and the numbers a store persists
// never move.
func TestZeroValues_Refuse(t *testing.T) {
	t.Parallel()
	var (
		state   session.State
		token   session.TokenState
		phase   session.Phase
		verdict session.Verdict
		outcome session.RotateOutcome
		reads   session.ReadConsistency
		mode    session.RevocationMode
	)
	if state != session.StateUnset || token != session.TokenUnset || phase != session.PhaseUnset ||
		verdict != session.VerdictRefuse || outcome != session.RotateUnknown || reads != session.ReadsUnset || mode != session.RevocationUnset {
		t.Error("a zero value is not the one that refuses")
	}
	for i, s := range []session.State{session.StateUnset, session.StatePending, session.StateActive, session.StateRevoked} {
		if int(s) != i {
			t.Errorf("State %d is persisted as %d", i, s)
		}
	}
	for i, s := range []session.TokenState{session.TokenUnset, session.TokenCurrent, session.TokenPending, session.TokenRotated} {
		if int(s) != i {
			t.Errorf("TokenState %d is persisted as %d", i, s)
		}
	}
}

func TestNew_Bounds(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	good := newWorld(t).cfg
	for _, tc := range []struct {
		field string // named by the refusal
		why   string
		ok    bool
		edit  func(c *session.Config)
	}{
		{"", "the valid one", true, func(*session.Config) {}},
		{"Ring", "nil", false, func(c *session.Config) { c.Ring = nil }},
		{"Ring", "zero", false, func(c *session.Config) { c.Ring = new(keyring.Ring) }},
		{"Policy", "no factors", false, func(c *session.Config) { c.Policy = amr.Policy{} }},
		{"Policy", "an empty map", false, func(c *session.Config) { c.Policy.Factors = map[amr.Method]amr.Factor{} }},

		{"Lifetime", "zero", false, func(c *session.Config) { c.Lifetime = 0 }},
		{"Lifetime", "below", false, func(c *session.Config) { c.Lifetime = time.Minute - 1 }},
		{"Lifetime", "least", true, func(c *session.Config) { c.Lifetime, c.Idle, c.TouchEvery = time.Minute, time.Minute, time.Second }},
		{"Lifetime", "most", true, func(c *session.Config) { c.Lifetime = 366 * day }},
		{"Lifetime", "above", false, func(c *session.Config) { c.Lifetime = 366*day + 1 }},

		{"Idle", "zero", false, func(c *session.Config) { c.Idle = 0 }},
		{"Idle", "below", false, func(c *session.Config) { c.Idle, c.TouchEvery = time.Minute-1, time.Second }},
		{"Idle", "least", true, func(c *session.Config) { c.Idle, c.TouchEvery = time.Minute, time.Second }},
		{"Idle", "most", true, func(c *session.Config) { c.Idle = c.Lifetime }},
		{"Idle", "above", false, func(c *session.Config) { c.Idle = c.Lifetime + 1 }},

		{"Deadline", "zero", false, func(c *session.Config) { c.Deadline = 0 }},
		{"Deadline", "below", false, func(c *session.Config) { c.Deadline = 100*time.Millisecond - 1 }},
		{"Deadline", "least", true, func(c *session.Config) { c.Deadline = 100 * time.Millisecond }},
		{"Deadline", "most", true, func(c *session.Config) { c.Deadline = 30 * time.Second }},
		{"Deadline", "above", false, func(c *session.Config) { c.Deadline = 30*time.Second + 1 }},

		{"TouchEvery", "zero", false, func(c *session.Config) { c.TouchEvery = 0 }},
		{"TouchEvery", "NoTouch", true, func(c *session.Config) { c.TouchEvery = session.NoTouch }},
		{"TouchEvery", "below NoTouch", false, func(c *session.Config) { c.TouchEvery = -2 }},
		{"TouchEvery", "least", true, func(c *session.Config) { c.TouchEvery = 1 }},
		{"TouchEvery", "most", true, func(c *session.Config) { c.TouchEvery = c.Idle / 2 }},
		{"TouchEvery", "above", false, func(c *session.Config) { c.TouchEvery = c.Idle/2 + 1 }},

		{"Revocation", "zero", false, func(c *session.Config) { c.Revocation = session.Revocation{} }},
		{"Revocation", "live, below", false, func(c *session.Config) { c.Revocation = session.LiveSessions(-1) }},
		{"Revocation", "live, least", true, func(c *session.Config) { c.Revocation = session.LiveSessions(0) }},
		{"Revocation", "live, most", true, func(c *session.Config) { c.Revocation = session.LiveSessions(time.Minute) }},
		{"Revocation", "live, above", false, func(c *session.Config) { c.Revocation = session.LiveSessions(time.Minute + 1) }},
		{"Revocation", "stateless, zero", false, func(c *session.Config) { c.Revocation = session.Stateless(0) }},
		{"Revocation", "stateless, below", false, func(c *session.Config) { c.Revocation = session.Stateless(time.Second - 1) }},
		{"Revocation", "stateless, least", true, func(c *session.Config) { c.Revocation = session.Stateless(time.Second) }},
		{"Revocation", "stateless, most", true, func(c *session.Config) { c.Revocation = session.Stateless(15 * time.Minute) }},
		{"Revocation", "stateless, above", false, func(c *session.Config) { c.Revocation = session.Stateless(15*time.Minute + 1) }},

		{"Rotation", "zero", false, func(c *session.Config) { c.Rotation = session.RotationPolicy{} }},
		{"Rotation", "none", true, noRotation},
		{"Rotation", "no grace", true, noGrace},
		{"Rotation", "grace zero", false, func(c *session.Config) { c.Rotation = session.Rotating(0, skew, 1) }},
		{"Rotation", "grace below NoGrace", false, func(c *session.Config) { c.Rotation = session.Rotating(-2, skew, 1) }},
		{"Rotation", "grace below", false, func(c *session.Config) { c.Rotation = session.Rotating(time.Second-1, skew, 1) }},
		{"Rotation", "grace least", true, func(c *session.Config) { c.Rotation = session.Rotating(time.Second, skew, 1) }},
		{"Rotation", "grace most", true, func(c *session.Config) { c.Rotation = session.Rotating(10*time.Second, skew, 1) }},
		{"Rotation", "grace above", false, func(c *session.Config) { c.Rotation = session.Rotating(10*time.Second+1, skew, 1) }},
		{"Rotation", "skew below", false, func(c *session.Config) { c.Rotation = session.Rotating(grace, -1, 1) }},
		{"Rotation", "skew least", true, func(c *session.Config) { c.Rotation = session.Rotating(grace, 0, 1) }},
		{"Rotation", "skew most", true, func(c *session.Config) { c.Rotation = session.Rotating(grace, 5*time.Second, 1) }},
		{"Rotation", "skew above", false, func(c *session.Config) { c.Rotation = session.Rotating(grace, 5*time.Second+1, 1) }},
		{"Rotation", "skew above without grace", false, func(c *session.Config) { c.Rotation = session.Rotating(session.NoGrace, 6*time.Second, 1) }},
		{"Rotation", "rotations below", false, func(c *session.Config) { c.Rotation = session.Rotating(grace, skew, 0) }},
		{"Rotation", "rotations most", true, func(c *session.Config) { c.Rotation = session.Rotating(grace, skew, 1_000_000) }},
		{"Rotation", "rotations above", false, func(c *session.Config) { c.Rotation = session.Rotating(grace, skew, 1_000_001) }},

		{"Reads", "zero", false, func(c *session.Config) { c.Reads = session.ReadsUnset }},
		{"Reads", "undefined", false, func(c *session.Config) { c.Reads = 2 }},
	} {
		cfg := good
		tc.edit(&cfg)
		m, err := session.New(cfg)
		if tc.ok {
			if m == nil || err != nil {
				t.Errorf("%s, %s: New = %v, %v, want a manager", tc.field, tc.why, m, err)
			}
			continue
		}
		if m != nil {
			t.Errorf("%s, %s: a manager was returned beside the error", tc.field, tc.why)
		}
		requireInfra(t, tc.field+", "+tc.why, err)
		if !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s, %s: error %q does not name the field", tc.field, tc.why, err)
		}
	}
}

// Without a logger a detected theft of a token would be silent.
func TestNew_LoggerRequired(t *testing.T) {
	t.Parallel()
	cfg := newWorld(t).cfg
	for _, l := range []audit.Logger{nil, (*recorder)(nil)} {
		cfg.Audit = l
		m, err := session.New(cfg)
		if m != nil {
			t.Error("a manager was built without a logger")
		}
		requireInfra(t, "no logger", err)
	}
	cfg.Audit = audit.Discard()
	if _, err := session.New(cfg); err != nil {
		t.Errorf("Discard is refused: %v", err)
	}
}

func TestNew_CopiesPolicy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	clear(w.cfg.Policy.Factors)
	w.mint()
}

// A Manager nobody built answers with an error, never a pass, and calls nothing.
func TestManager_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for name, m := range map[string]*session.Manager{"nil": nil, "zero": {}} {
		w := newWorld(t)
		req := w.signIn()
		w.m = m
		s := session.Session{Family: "f", Subject: w.subject}
		for method, run := range everyMethod(w, req, s, base) {
			requireInfra(t, name+" "+method, run())
		}
		if _, err := m.Fingerprint(w.ctx, w.creds, w.subject); err == nil {
			t.Errorf("%s: Fingerprint returned no error", name)
		}
		if got := m.Revocation(); got.Mode() != session.RevocationUnset || got.Bound() != 0 {
			t.Errorf("%s: Revocation = %+v", name, got)
		}
		w.requireCalls(name)
	}
}

// everyMethod returns every method of the manager that takes an instant.
func everyMethod(w *world, req session.MintRequest, s session.Session, now time.Time) map[string]func() error {
	w.Helper()
	token := keyring.NewSecret(strings.Repeat("a", 43))
	restamp := session.RestampRequest{
		Family: s.Family, Subject: s.Subject, Before: w.creds.of(w.subject),
		Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: []byte("new")}},
	}
	reauth := session.ReauthRequest{
		Family: s.Family, Subject: s.Subject, Methods: req.Methods, Proofs: req.Proofs, Since: req.Since, AuthTime: req.AuthTime,
	}
	adopt := session.AdoptRequest{
		Token: token, Subject: w.subject, Methods: req.Methods, Proofs: req.Proofs, Since: req.Since,
		AuthTime: req.AuthTime, CreatedAt: req.AuthTime, ExpiresAt: base.Add(time.Hour),
	}
	return map[string]func() error{
		"Adopt":          func() error { _, err := w.adopt(adopt, now); return err },
		"Mint":           func() error { _, err := w.tryMint(req, now); return err },
		"Verify":         func() error { _, err := w.verify(token, now); return err },
		"VerifyFamily":   func() error { _, err := w.verifyFamily("family", now); return err },
		"Refresh":        func() error { _, err := w.tryRefresh(token, now); return err },
		"Reauthenticate": func() error { _, err := w.reauth(reauth, now); return err },
		"Restamp":        func() error { _, err := w.restamp(restamp, now); return err },
		"ConfirmTicket":  func() error { _, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, restamp, now); return err },
		"End":            func() error { return w.m.End(w.ctx, w.st, token, now) },
		"Revoke":         func() error { return w.m.Revoke(w.ctx, w.st, w.subject, "family", now) },
		"RevokeSubject":  func() error { _, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", now); return err },
		"SetAttrs":       func() error { return w.m.SetAttrs(w.ctx, w.st, s, session.Attrs{}, now) },
		"List":           func() error { _, err := w.m.List(w.ctx, w.st, w.subject, now); return err },
		"Purge":          func() error { return w.m.Purge(w.ctx, w.st, w.subject, now) },
		"Sweep":          func() error { _, err := w.m.Sweep(w.ctx, w.st, now); return err },
	}
}

func TestRevocation_ModeAndBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		r     session.Revocation
		mode  session.RevocationMode
		bound time.Duration
	}{
		{session.Revocation{}, session.RevocationUnset, 0},
		{session.LiveSessions(time.Second), session.RevocationLive, time.Second},
		{session.Stateless(time.Minute), session.RevocationStateless, time.Minute},
	} {
		if tc.r.Mode() != tc.mode || tc.r.Bound() != tc.bound {
			t.Errorf("mode %d, bound %v, want %d, %v", tc.r.Mode(), tc.r.Bound(), tc.mode, tc.bound)
		}
		if tc.mode == session.RevocationUnset {
			continue
		}
		w := newWorld(t, func(c *session.Config) { c.Revocation = tc.r })
		if got := w.m.Revocation(); got != tc.r {
			t.Errorf("Manager.Revocation = %+v, want %+v", got, tc.r)
		}
	}
}

// A nil dependency is a mistake in the program, never an answer.
func TestManager_NilDependencies(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req, ctx, tok := w.signIn(), w.ctx, i.Token
	step := w.stepUp(i.Session, base)
	restamp := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: w.creds.of(w.subject), Added: []amr.Proof{{Kind: amr.OtherInput, ID: []byte{1}}}}
	adopt := w.carried()
	for name, run := range map[string]func() error{
		"Adopt":                   func() error { _, err := w.m.Adopt(ctx, nil, adopt, base); return err },
		"Mint, store":             func() error { _, err := w.m.Mint(ctx, nil, w.creds, w.admit, req, base); return err },
		"Mint, reader":            func() error { _, err := w.m.Mint(ctx, w.st, nil, w.admit, req, base); return err },
		"Mint, admitter":          func() error { _, err := w.m.Mint(ctx, w.st, w.creds, nil, req, base); return err },
		"Verify, store":           func() error { _, err := w.m.Verify(ctx, nil, w.creds, tok, base); return err },
		"Verify, reader":          func() error { _, err := w.m.Verify(ctx, w.st, nil, tok, base); return err },
		"VerifyFamily, store":     func() error { _, err := w.m.VerifyFamily(ctx, nil, w.creds, "f", "s", base); return err },
		"VerifyFamily, reader":    func() error { _, err := w.m.VerifyFamily(ctx, w.st, nil, "f", "s", base); return err },
		"Refresh, store":          func() error { _, err := w.m.Refresh(ctx, nil, w.creds, w.admit, tok, base); return err },
		"Refresh, reader":         func() error { _, err := w.m.Refresh(ctx, w.st, nil, w.admit, tok, base); return err },
		"Refresh, admitter":       func() error { _, err := w.m.Refresh(ctx, w.st, w.creds, nil, tok, base); return err },
		"Reauthenticate, store":   func() error { _, err := w.m.Reauthenticate(ctx, nil, w.creds, w.admit, step, base); return err },
		"Reauthenticate, reader":  func() error { _, err := w.m.Reauthenticate(ctx, w.st, nil, w.admit, step, base); return err },
		"Reauthenticate, admit":   func() error { _, err := w.m.Reauthenticate(ctx, w.st, w.creds, nil, step, base); return err },
		"Restamp, store":          func() error { _, err := w.m.Restamp(ctx, nil, w.creds, w.admit, restamp, base); return err },
		"Restamp, reader":         func() error { _, err := w.m.Restamp(ctx, w.st, nil, w.admit, restamp, base); return err },
		"Restamp, admitter":       func() error { _, err := w.m.Restamp(ctx, w.st, w.creds, nil, restamp, base); return err },
		"ConfirmTicket, store":    func() error { _, err := w.m.ConfirmTicket(ctx, nil, w.creds, restamp, base); return err },
		"ConfirmTicket, reader":   func() error { _, err := w.m.ConfirmTicket(ctx, w.st, nil, restamp, base); return err },
		"End":                     func() error { return w.m.End(ctx, nil, tok, base) },
		"Revoke":                  func() error { return w.m.Revoke(ctx, nil, "s", "f", base) },
		"RevokeSubject":           func() error { _, err := w.m.RevokeSubject(ctx, nil, "s", "", base); return err },
		"SetAttrs":                func() error { return w.m.SetAttrs(ctx, nil, i.Session, session.Attrs{}, base) },
		"List":                    func() error { _, err := w.m.List(ctx, nil, "s", base); return err },
		"Purge":                   func() error { return w.m.Purge(ctx, nil, "s", base) },
		"Sweep":                   func() error { _, err := w.m.Sweep(ctx, nil, base); return err },
		"Fingerprint":             func() error { _, err := w.m.Fingerprint(ctx, nil, "s"); return err },
		"Fingerprint, no subject": func() error { _, err := w.m.Fingerprint(ctx, w.creds, ""); return err },
	} {
		requireInfra(t, name, run())
	}
	w.requireCalls("nil dependencies")
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events recorded", n)
	}
}

// The sentinel values are part of the configuration an application may store.
func TestConfig_SentinelValues(t *testing.T) {
	t.Parallel()
	if session.NoTouch != -1 || session.NoGrace != -1 {
		t.Errorf("NoTouch = %d, NoGrace = %d, want -1 both", session.NoTouch, session.NoGrace)
	}
}
