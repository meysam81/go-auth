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

// unheld is an instance whose ring lacks a key that another instance has made active, and
// a live session under the key that both hold.
type unheld struct {
	*world
	p      phases
	issued session.Issued
}

func newUnheld(t *testing.T, edits ...func(*session.MintRequest)) *unheld {
	t.Helper()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
	w.ring = p.first
	u := &unheld{world: w, p: p, issued: w.mint(edits...)}
	w.use(p.old)
	return u
}

// foreign runs f on the instance that has promoted k2.
func (u *unheld) foreign(f func()) {
	u.Helper()
	u.use(u.p.second)
	f()
	u.use(u.p.old)
	u.forget()
}

// withForeignAttrs gives the session attributes sealed under k2.
func (u *unheld) withForeignAttrs() {
	u.Helper()
	u.foreign(func() {
		s, err := u.verify(u.issued.Token, base)
		if err != nil {
			u.Fatal(err)
		}
		if err := u.m.SetAttrs(u.ctx, u.st, s, session.Attrs{Version: 1, Data: []byte("kept"), Rev: s.Attrs.Rev}, base); err != nil {
			u.Fatal(err)
		}
	})
}

// A key is rolled out to every instance before it becomes active. While that order is
// broken, or a ring was rolled back, an instance meets values under a key it does not
// hold. It cannot judge them: each is a fault, which signs nobody out, writes nothing and
// records no change of a credential, and works again once the key is there.
func TestUnheldKey_IsAFault_CWE755(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(u *unheld) (run func() error){
		"Mint, Since": func(u *unheld) func() error {
			req := u.signIn()
			u.foreign(func() { req.Since = u.since() })
			return func() error { _, err := u.tryMint(req, base); return err }
		},
		"Reauthenticate, Since": func(u *unheld) func() error {
			req := u.stepUp(u.issued.Session, base)
			u.foreign(func() { req.Since = u.since() })
			return func() error { _, err := u.reauth(req, base); return err }
		},
		"Adopt, Since": func(u *unheld) func() error {
			req := u.carried()
			u.foreign(func() { req.Since = u.since() })
			return func() error {
				moved, err := u.adopt(req, base)
				if moved != (err == nil) {
					u.Errorf("moved %t beside %v", moved, err)
				}
				return err
			}
		},
		"Verify, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			return func() error { _, err := u.verify(u.issued.Token, base.Add(visit)); return err }
		},
		"VerifyFamily, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			return func() error { _, err := u.verifyFamily(u.issued.Session.Family, base.Add(visit)); return err }
		},
		"Refresh, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			return func() error { _, err := u.tryRefresh(u.issued.Token, base); return err }
		},
		"Reauthenticate, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			req := u.stepUp(u.issued.Session, base)
			return func() error { _, err := u.reauth(req, base); return err }
		},
		"Restamp, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			sheet := amr.Proof{Kind: amr.RecoveryInput, ID: []byte("sheet")}
			req := u.added(sheet, func(s *amr.CredentialState) { s.Recovery = amr.Held(sheet.ID) })
			return func() error { _, err := u.restamp(req, base); return err }
		},
		"ConfirmTicket, attributes": func(u *unheld) func() error {
			u.withForeignAttrs()
			req := u.added(amr.Proof{Kind: amr.PasskeyInput, ID: keyID}, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
			return func() error { _, err := u.m.ConfirmTicket(u.ctx, u.st, u.creds, req, base); return err }
		},
		"Reauthenticate, ticket": func(u *unheld) func() error {
			var req session.ReauthRequest
			u.foreign(func() { req = u.confirm(u.issued, u.firstPasskey(u.issued)) })
			return func() error { _, err := u.reauth(req, base); return err }
		},
		"VerifyFamily, stamp": func(u *unheld) func() error {
			u.foreign(func() {
				if _, err := u.reauth(u.stepUp(u.issued.Session, base), base); err != nil {
					u.Fatal(err)
				}
			})
			return func() error { _, err := u.verifyFamily(u.issued.Session.Family, base); return err }
		},
	} {
		u := newUnheld(t)
		run := prepare(u)
		requireInfra(t, name, run())
		u.requireNoWrite(name)
		if events := u.log.take(); len(events) != 0 {
			t.Errorf("%s: recorded %+v", name, events)
		}
		u.requireState(name, u.issued.Session.Family, session.StateActive)
		u.use(u.p.second)
		if err := run(); err != nil {
			t.Errorf("%s: with the key: %v", name, err)
		}
	}
}

// A token names no key, so an instance that has not received the key of a session cannot
// tell its cookie from one of nobody. Its sign-out answers nil and ends nothing. Once the
// ring holds the key, before any instance makes it the active one, it ends the session.
func TestEnd_UnderAKeyNotReceivedYetEndsNothing_CWE613(t *testing.T) {
	t.Parallel()
	u := newUnheld(t)
	var theirs session.Issued
	u.foreign(func() { theirs = u.mint() })
	if err := u.end(theirs.Token, base); err != nil {
		t.Errorf("a sign-out without the key: %v", err)
	}
	u.requireCalls("a sign-out without the key", "Lookup")
	if events := u.log.take(); len(events) != 0 {
		t.Errorf("a sign-out without the key recorded %+v", events)
	}
	u.requireState("a sign-out without the key", theirs.Session.Family, session.StateActive)

	u.use(u.p.first)
	if err := u.end(theirs.Token, base); err != nil {
		t.Errorf("a sign-out with the key: %v", err)
	}
	u.requireState("a sign-out with the key", theirs.Session.Family, session.StateRevoked)
}

// added gives the subject a credential and returns what keeps the session across it.
func (u *unheld) added(p amr.Proof, edit func(*amr.CredentialState)) session.RestampRequest {
	u.Helper()
	req := session.RestampRequest{Family: u.issued.Session.Family, Subject: u.subject, Before: u.creds.of(u.subject), Added: []amr.Proof{p}}
	u.creds.change(u.subject, edit)
	u.forget()
	return req
}

// A successor under a key not received yet is a fault too: the instance that has the key
// answers the refresh.
func TestUnheldKey_SuccessorIsAFault_CWE755(t *testing.T) {
	t.Parallel()
	u := newUnheld(t)
	u.use(u.p.first)
	next := u.refresh(u.issued.Token, base)
	sealed, err := u.p.last.Seal("session.successor", []byte("x"), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	u.use(u.p.old)
	u.st.replay = func(r *session.RotateResult) { r.Successor = sealed }
	_, err = u.tryRefresh(u.issued.Token, base)
	requireInfra(t, "a successor under a key not received yet", err)
	u.requireNoWrite("a successor under a key not received yet")
	u.requireState("a successor under a key not received yet", u.issued.Session.Family, session.StateActive)
	u.st.replay = nil
	if again, err := u.tryRefresh(u.issued.Token, base); err != nil || again.Token.Reveal() != next.Token.Reveal() {
		t.Errorf("with the key: %v", err)
	}
}

// What this instance can judge without the key, it judges: a fault in place of a refusal
// would leave no record of an attempt.
func TestUnheldKey_RealRefusalsStayRefusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		run      func(u *unheld) error
		sentinel error
		reason   audit.Reason
		noFamily bool
	}{
		"Verify of a changed credential": {func(u *unheld) error {
			u.creds.change(u.subject, rotatePassword)
			_, err := u.verify(u.issued.Token, base)
			return err
		}, session.ErrInvalidSession, audit.ReasonCredentialChanged, false},
		"Verify of an ended session": {func(u *unheld) error {
			u.endNow(u.issued.Session.Family)
			_, err := u.verify(u.issued.Token, base)
			return err
		}, session.ErrInvalidSession, audit.ReasonNotActive, false},
		"Verify past the limit": {func(u *unheld) error {
			_, err := u.verify(u.issued.Token, base.Add(lifetime))
			return err
		}, session.ErrInvalidSession, audit.ReasonExpired, false},
		"Refresh of a changed credential": {func(u *unheld) error {
			u.creds.change(u.subject, rotatePassword)
			_, err := u.tryRefresh(u.issued.Token, base)
			return err
		}, session.ErrInvalidSession, audit.ReasonCredentialChanged, false},
		"Reauthenticate past the limit": {func(u *unheld) error {
			_, err := u.reauth(u.stepUp(u.issued.Session, base), base.Add(lifetime))
			return err
		}, session.ErrRefused, audit.ReasonNotActive, false},
		"Mint with a proof that is gone": {func(u *unheld) error {
			req := u.signIn()
			u.foreign(func() { req.Since = u.since() })
			req.Proofs = []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(99)}}
			_, err := u.tryMint(req, base)
			return err
		}, session.ErrRefused, audit.ReasonCredentialChanged, true},
		"Mint with a Since of no form": {func(u *unheld) error {
			_, err := u.tryMint(u.signIn(func(r *session.MintRequest) { r.Since = "nonsense" }), base)
			return err
		}, session.ErrRefused, audit.ReasonCredentialChanged, true},
	} {
		u := newUnheld(t)
		u.withForeignAttrs()
		err := tc.run(u)
		family := u.issued.Session.Family
		if tc.noFamily {
			family = ""
		}
		u.requireRefusal(name, err, tc.sentinel, tc.reason, family)
	}
}

// Whoever presents a token that was rotated away ends the session, also where the
// attributes beside it cannot be read (RFC 9700, section 4.14.2).
func TestUnheldKey_ReuseIsStillDetected_CWE294(t *testing.T) {
	t.Parallel()
	u := newUnheld(t)
	first := u.issued
	u.issued = u.refresh(first.Token, base)
	u.withForeignAttrs()
	later := base.Add(time.Minute)
	_, err := u.tryRefresh(first.Token, later)
	requireOnly(t, "a token that was rotated away", err, session.ErrInvalidSession)
	if n := count[audit.SessionReuseDetected](u.log.take()); n != 1 {
		t.Errorf("%d reuses recorded", n)
	}
	u.requireState("a token that was rotated away", first.Session.Family, session.StateRevoked)
}

// Inside the grace window the successor is held back until the attributes can be read:
// nothing is handed out and nothing is recorded.
func TestUnheldKey_ReplayBesideForeignAttributesIsAFault(t *testing.T) {
	t.Parallel()
	u := newUnheld(t)
	first := u.issued
	u.issued = u.refresh(first.Token, base)
	u.withForeignAttrs()
	got, err := u.tryRefresh(first.Token, base)
	requireInfra(t, "a replay", err)
	requireZero(t, "a replay", got)
	if events := u.log.take(); len(events) != 0 {
		t.Errorf("recorded %+v", events)
	}
	u.requireState("a replay", first.Session.Family, session.StateActive)
}

// A re-authentication that names the passkey which verified the user, on an instance whose
// ring lacks the key of the session, is a fault like any other: the name decides about MFA
// and never about the key. With the key the same request is answered by the name: MFA with
// it, and too weak a session without it (CWE-287). Restamp takes no name, and is a fault too.
func TestUnheldKey_ANamedPasskeyIsJudgedWithTheKey_CWE755(t *testing.T) {
	t.Parallel()
	gone, left := randomBytes(t, 24), randomBytes(t, 24)
	for name, tc := range map[string]struct {
		attrs, since bool // what is under the key that is missing
		named        bool
	}{
		"the attributes, named":                    {attrs: true, named: true},
		"the attributes, not named":                {attrs: true},
		"the fingerprint of the request, named":    {since: true, named: true},
		"the fingerprint of the request, no name":  {since: true},
		"the attributes and the fingerprint, both": {attrs: true, since: true, named: true},
	} {
		u := newUnheld(t)
		u.keysOnly(amr.Held(gone))
		u.foreign(func() { u.issued = u.markedBy(gone) })
		if tc.attrs {
			u.withForeignAttrs()
		}
		u.keysOnly(amr.Held(left))
		family := u.issued.Session.Family
		req := u.onKeys(family, base, left)
		if tc.since {
			u.foreign(func() { req.Since = u.since() })
		}
		if tc.named {
			req.UserVerified = passkey(left)
		}
		u.forget()
		got, err := u.reauth(req, base)
		requireInfra(t, name, err)
		requireZero(t, name, got)
		u.requireNoWrite(name)
		if events := u.log.take(); len(events) != 0 {
			t.Errorf("%s: recorded %+v", name, events)
		}
		u.requireState(name, family, session.StateActive)

		u.use(u.p.second)
		got, err = u.reauth(req, base)
		if !tc.named {
			u.requireRefusal(name+", with the key", err, session.ErrRefused, audit.ReasonFactorRequired, family)
			continue
		}
		if err != nil {
			t.Fatalf("%s, with the key: %v", name, err)
		}
		u.requireMark(name+", with the key", got.Session, true)
	}

	u := newUnheld(t)
	u.keysOnly(amr.Held(gone))
	u.foreign(func() { u.issued = u.markedBy(gone) })
	req := u.added(passkey(left), func(s *amr.CredentialState) { s.Passkeys = amr.Held(gone, left) })
	_, err := u.restamp(req, base)
	requireInfra(t, "Restamp", err)
	u.requireNoWrite("Restamp")
	u.use(u.p.second)
	got, err := u.restamp(req, base)
	if err != nil {
		t.Fatalf("Restamp, with the key: %v", err)
	}
	u.requireMark("Restamp, with the key", got.Session, true)
}

// The session and the confirmation ticket were made on an instance that has the new key, and
// the confirming request arrives at one that has not. The token names no key, so it is not
// found; the ticket beside it says why. Nobody is refused and nothing is recorded, or an
// application that ends a refused session would sign the owner out.
func TestUnheldKey_ConfirmUnderTheSameKeyIsAFault_CWE755(t *testing.T) {
	t.Parallel()
	u := newUnheld(t)
	var req session.ReauthRequest
	u.foreign(func() {
		u.issued = u.mint()
		req = u.confirm(u.issued, u.firstPasskey(u.issued))
	})
	const why = "a confirming request without the key"
	got, err := u.reauth(req, base)
	requireInfra(t, why, err)
	requireZero(t, why, got)
	u.requireNoWrite(why)
	if events := u.log.take(); len(events) != 0 {
		t.Errorf("%s: recorded %+v", why, events)
	}
	u.requireState(why, req.Family, session.StateActive)
	u.use(u.p.second)
	if _, err := u.reauth(req, base); err != nil {
		t.Errorf("with the key: %v", err)
	}
}

// A token that is found is judged, whatever the ticket beside it names, and so is one that no
// key can have made. One that is not found is unknown where the ticket does not explain it.
func TestUnheldKey_ConfirmRefusalsStayRefusals(t *testing.T) {
	t.Parallel()
	present := func(value string) func(*unheld) keyring.Secret {
		return func(*unheld) keyring.Secret { return keyring.NewSecret(value) }
	}
	current := func(u *unheld) keyring.Secret { return u.issued.Token }
	absent := present(strings.Repeat("a", 43))
	for why, tc := range map[string]struct {
		cookie func(u *unheld) keyring.Secret // made before the ticket
		held   bool                           // the ticket is under the key that both hold
		edit   func(u *unheld, req *session.ReauthRequest)
		reason audit.Reason
	}{
		"a rotated token": {cookie: func(u *unheld) keyring.Secret {
			old := u.issued.Token
			u.refresh(old, base)
			return old
		}, reason: audit.ReasonUnknown},
		"another family's token":      {cookie: func(u *unheld) keyring.Secret { return u.mint().Token }, reason: audit.ReasonUnknown},
		"a token outside the grammar": {cookie: present("malformed"), reason: audit.ReasonUnknown},
		"a pending token": {cookie: current, edit: func(u *unheld, _ *session.ReauthRequest) {
			u.st.doctor = func(_ *session.Record, row *session.TokenRow) {
				if row != nil {
					row.State = session.TokenPending
				}
			}
		}, reason: audit.ReasonUnknown},
		"an ended family": {cookie: current, edit: func(u *unheld, req *session.ReauthRequest) {
			u.endNow(req.Family)
		}, reason: audit.ReasonNotActive},
		"an unknown token, the ticket under a key held": {cookie: absent, held: true, reason: audit.ReasonUnknown},
		"an unknown token, a ticket that names no key": {cookie: absent, held: true, edit: func(_ *unheld, req *session.ReauthRequest) {
			req.Ticket = []byte("no ticket")
		}, reason: audit.ReasonUnknown},
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			u := newUnheld(t)
			cookie := tc.cookie(u)
			var req session.ReauthRequest
			confirming := func() { req = u.confirm(u.issued, u.firstPasskey(u.issued)) }
			if tc.held {
				confirming()
			} else {
				u.foreign(confirming)
			}
			req.Token = cookie
			if tc.edit != nil {
				tc.edit(u, &req)
			}
			u.refusedConfirm(why, req, base, tc.reason)
		})
	}
}
