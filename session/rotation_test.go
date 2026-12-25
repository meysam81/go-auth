package session_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// phases are the rings of one key rotation, in the order they are deployed.
type phases struct {
	old, first, second, last *keyring.Ring
}

func newPhases(t testing.TB) phases {
	t.Helper()
	k1, k2 := newKey(t, "k1", keyring.Active), newKey(t, "k2", keyring.VerifyOnly)
	retired, promoted := k1, k2
	retired.State, promoted.State = keyring.VerifyOnly, keyring.Active
	return phases{old: newRing(t, k1), first: newRing(t, k1, k2), second: newRing(t, promoted, retired), last: newRing(t, promoted)}
}

// use makes every later call go through a manager over ring.
func (w *world) use(ring *keyring.Ring) {
	w.Helper()
	w.cfg.Ring, w.ring = ring, ring
	w.m = w.manager(w.cfg)
}

// While a new key is rolled out two instances hold neighboring rings. What one
// made the other reads.
func TestKeys_PromotionEndsNoSession(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	for name, pair := range map[string][2]*keyring.Ring{
		"old to first": {p.old, p.first}, "first to old": {p.first, p.old}, "first to second": {p.first, p.second}, "second to first": {p.second, p.first},
	} {
		w := newWorld(t, func(c *session.Config) { c.Ring = pair[0] })
		w.ring = pair[0]
		withData := func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: []byte("kept")} }
		i, leaver := w.mint(withData), w.mint()
		next := w.refresh(i.Token, base)
		held := w.since()
		w.use(pair[1])
		req := w.signIn()
		req.Since = held
		if _, err := w.tryMint(req, base); err != nil {
			t.Errorf("%s: a mint whose Since the other instance read: %v", name, err)
		}
		s, err := w.verify(next.Token, base)
		if err != nil || string(s.Attrs.Data) != "kept" {
			t.Errorf("%s: a request: %v", name, err)
		}
		if _, err = w.verifyFamily(i.Session.Family, base); err != nil {
			t.Errorf("%s: a request by family: %v", name, err)
		}
		if again, failed := w.tryRefresh(i.Token, base); failed != nil || again.Token.Reveal() != next.Token.Reveal() {
			t.Errorf("%s: a replay: %v", name, failed)
		}
		if _, err = w.tryRefresh(next.Token, base); err != nil {
			t.Errorf("%s: a refresh: %v", name, err)
		}
		if err = w.end(leaver.Token, base); err != nil || w.live()[leaver.Session.Family] {
			t.Errorf("%s: a logout: %v", name, err)
		}
		// The registration ran on one instance and its confirmation on the other.
		w.use(pair[0])
		acting := w.mint()
		ticket := w.firstPasskey(acting)
		w.use(pair[1])
		if _, err = w.reauth(w.confirm(acting, ticket), base); err != nil {
			t.Errorf("%s: a confirmation: %v", name, err)
		}
	}
}

// The new key becomes active between the two halves of a refresh whose response
// was lost.
func TestKeys_PromotionInsideARefresh(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
	w.ring = p.first
	i := w.mint()
	promoted := w.cfg
	promoted.Ring = p.second
	var inside session.Issued
	w.tape.then("Activate", 1, func() {
		var err error
		if inside, err = w.manager(promoted).Refresh(w.ctx, w.st.mem, w.reader(), session.AdmitAll(), i.Token, base); err != nil {
			t.Errorf("the replay on the promoted instance: %v", err)
		}
	})
	got, err := w.tryRefresh(i.Token, base)
	if err != nil || got.Token.Reveal() != inside.Token.Reveal() {
		t.Fatalf("the two instances hand out two tokens: %v", err)
	}
	w.use(p.second)
	if _, err = w.verify(got.Token, base); err != nil {
		t.Errorf("the successor on the promoted instance: %v", err)
	}
	next := w.refresh(got.Token, base)
	if stamp := w.record(i.Session.Family).Fingerprint; keyIDOf(t, stamp) != "k2" {
		t.Error("a refresh on the promoted instance kept the old key")
	}
	w.use(p.first)
	if _, err = w.verify(next.Token, base); err != nil {
		t.Errorf("a token of the promoted instance on the other: %v", err)
	}
}

// A key dropped too early is a mistake that costs nothing: everything made under
// it is refused, nothing is destroyed, and with the key back it all works again.
func TestKeys_DroppedKeyRefusesWithoutRevoking(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.old })
	w.ring = p.old
	i := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Data: []byte("kept")} })
	next := w.refresh(i.Token, base)
	acting := w.mint()
	ticket := w.firstPasskey(acting)
	rotated, _ := w.row(i.Token)
	w.use(p.last)
	w.forget()

	_, err := w.verify(next.Token, base)
	w.requireRefusal("a token", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
	_, err = w.verifyFamily(i.Session.Family, base)
	requireInfra(t, "a stamp", err)
	// The rows are found by another key's digest only when the store is asked with
	// it, so what the ring cannot read is shown to it here.
	fresh, err := w.m.Digest(i.Token)
	if err != nil {
		t.Fatal(err)
	}
	stamp := w.since()
	stale := w.creds.of(w.subject)
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = stamp }
	_, err = w.verifyFamily(i.Session.Family, base)
	w.requireRefusal("attributes", err, session.ErrInvalidSession, audit.ReasonMalformed, i.Session.Family)
	w.st.doctor = nil
	req := w.confirm(acting, ticket)
	_, err = w.reauth(req, base)
	w.requireRefusal("a ticket", err, session.ErrRefused, audit.ReasonUnknown, acting.Session.Family)
	if _, err = w.ring.Open("session.successor", keyring.Frame([]byte(i.Session.Family), rotated.Digest, fresh), rotated.Successor); err == nil {
		t.Error("a successor opens without its key")
	}
	w.requireNoWrite("a key that was dropped")
	w.requireState("the first session", i.Session.Family, session.StateActive)
	w.requireState("the second session", acting.Session.Family, session.StateActive)

	w.use(p.second)
	w.forget()
	if _, err = w.reauth(req, base); err != nil {
		t.Errorf("the ticket with the key back: %v", err)
	}
	stale.Passkeys = passwordOnly(w.pwd).Passkeys
	stale.Epoch--
	w.creds.hold(w.subject, stale)
	if s, err := w.verify(next.Token, base.Add(time.Second)); err != nil || string(s.Attrs.Data) != "kept" {
		t.Errorf("the token with the key back: %v", err)
	}
	if again, err := w.tryRefresh(i.Token, base.Add(time.Second)); err != nil || again.Token.Reveal() != next.Token.Reveal() {
		t.Errorf("the replay with the key back: %v", err)
	}
}

// A successor sealed under a key this instance lacks is a retry. The instance
// that has the key answers it.
func TestKeys_SuccessorOfAnUnknownKeyIsRetry(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
	w.ring = p.first
	i := w.mint()
	w.refresh(i.Token, base)
	foreign, err := p.last.Seal("session.successor", []byte("x"), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	w.use(p.old)
	w.st.replay = func(r *session.RotateResult) { r.Successor = foreign }
	_, err = w.tryRefresh(i.Token, base)
	requireOnly(t, "a successor under a key not received yet", err, session.ErrRetry)
	w.requireNoWrite("a successor under a key not received yet")
	w.requireState("a successor under a key not received yet", i.Session.Family, session.StateActive)
}

// A re-authentication stamps the reading it judged under the active key, not the
// value the application read earlier, which may name a key about to be retired.
func TestKeys_ReauthStampsUnderTheActiveKey(t *testing.T) {
	t.Parallel()
	k1 := newKey(t, "k1", keyring.Active)
	w := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, k1) })
	i := w.mint()
	req := w.stepUp(i.Session, base) // Since is made under k1
	k1.State = keyring.VerifyOnly
	cfg := w.cfg
	cfg.Ring = newRing(t, newKey(t, "k2", keyring.Active), k1)
	if _, err := w.manager(cfg).Reauthenticate(w.ctx, w.st, w.creds, w.admit, req, base); err != nil {
		t.Fatal(err)
	}
	if id := keyIDOf(t, w.record(i.Session.Family).Fingerprint); id != "k2" {
		t.Errorf("the stamp names key %q, want the active k2", id)
	}
}

// What the wrong stamp would cost: a re-authentication that wrote back Since
// would keep the old key alive on a session, and retiring that key would sign it
// out. An application without rotation re-stamps in no other way.
func TestReauth_StampsUnderTheActiveKey(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
	w.ring = p.first
	i := w.mint()
	held := w.since() // read under the old key, as by an instance not yet promoted
	w.use(p.second)
	req := w.stepUp(i.Session, base)
	req.Since = held
	got, err := w.reauth(req, base)
	if err != nil {
		t.Fatal(err)
	}
	w.use(p.last)
	if _, err := w.verify(got.Token, base); err != nil {
		t.Fatalf("after the old key was retired: %v", err)
	}
}
