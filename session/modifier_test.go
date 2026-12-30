package session_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

func passkey(id []byte) amr.Proof { return amr.Proof{Kind: amr.PasskeyInput, ID: id} }

// keysOnly makes the subject one that signs in with passkeys alone, so that the mark
// decides whether a session meets the floor.
func (w *world) keysOnly(keys amr.Inputs) {
	w.Helper()
	w.creds.change(w.subject, func(s *amr.CredentialState) { noPassword(s); s.Passkeys = keys })
}

// markedBy signs the subject in with passkeys of which one verified the user.
func (w *world) markedBy(ids ...[]byte) session.Issued {
	w.Helper()
	return w.mint(func(r *session.MintRequest) {
		r.Methods, r.Proofs = []amr.Method{amr.HWK, amr.MFA}, nil
		for _, id := range ids {
			r.Proofs = append(r.Proofs, passkey(id))
		}
	})
}

// onKeys re-authenticates the family with a passkey method and the mark, on those proofs.
func (w *world) onKeys(family string, now time.Time, ids ...[]byte) session.ReauthRequest {
	w.Helper()
	req := session.ReauthRequest{
		Family: family, Subject: w.subject, Since: w.since(), AuthTime: now, Methods: []amr.Method{amr.MFA, amr.HWK},
	}
	for _, id := range ids {
		req.Proofs = append(req.Proofs, passkey(id))
	}
	return req
}

func (w *world) requireMark(why string, s session.Session, want bool) {
	w.Helper()
	if got := slices.Contains(s.Methods, amr.MFA); got != want {
		w.Errorf("%s: methods %v, want the mark: %v", why, s.Methods, want)
	}
}

// CWE-287: a passkey that verified the user opened the session and is removed. The one
// that takes its place only tests presence, and alone it is one factor.
func TestReauth_MFADoesNotOutliveItsAssertion_CWE287(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	verified, presence := randomBytes(t, 24), randomBytes(t, 24)
	w.keysOnly(amr.Held(verified, presence))
	_, err := w.tryMint(w.signIn(func(r *session.MintRequest) {
		r.Methods, r.Proofs = []amr.Method{amr.HWK}, []amr.Proof{passkey(presence)}
	}), base)
	requireReason(t, "the presence-only key alone", err, audit.ReasonFactorRequired)

	i := w.markedBy(verified)
	w.keysOnly(amr.Held(presence))
	req := w.onKeys(i.Session.Family, base, presence)
	w.forget()
	got, err := w.reauth(req, base)
	if err == nil {
		t.Fatalf("a presence-only key met the floor on the mark of a removed one: %v", got.Session.Methods)
	}
	requireZero(t, "a mark without its assertion", got)
	w.requireRefusal("a mark without its assertion", err, session.ErrRefused, audit.ReasonFactorRequired, i.Session.Family)
	w.requireNoWrite("a mark without its assertion")
}

func TestReauth_TheMarkLeavesWithItsPasskey(t *testing.T) {
	t.Parallel()
	a, b := randomBytes(t, 24), randomBytes(t, 24)
	for name, c := range map[string]struct {
		recorded [][]byte
		held     [][]byte // after the change of this request
		proofs   [][]byte
		verified []byte
		want     bool
	}{
		"it is gone, and the other tests presence":        {[][]byte{a}, [][]byte{b}, [][]byte{b}, nil, false},
		"it is gone, and the other verified the user now": {[][]byte{a}, [][]byte{b}, [][]byte{b}, b, true},
		"it stays": {[][]byte{a}, [][]byte{a, b}, [][]byte{a}, nil, true},
		"it stays beside one that tests presence":     {[][]byte{a}, [][]byte{a, b}, [][]byte{a, b}, nil, true},
		"it is held, but the session goes on without": {[][]byte{a}, [][]byte{a, b}, [][]byte{b}, nil, false},
		"one of two is gone":                          {[][]byte{a, b}, [][]byte{b}, [][]byte{b}, nil, false},
		"one of two is gone, the other verified now":  {[][]byte{a, b}, [][]byte{b}, [][]byte{b}, b, true},
		"both of two stay":                            {[][]byte{a, b}, [][]byte{a, b}, [][]byte{b, a}, nil, true},
	} {
		w := newWorld(t)
		w.keysOnly(amr.Held(a, b))
		i := w.markedBy(c.recorded...)
		w.keysOnly(amr.Held(c.held...))
		req := w.onKeys(i.Session.Family, base, c.proofs...)
		if c.verified != nil {
			req.UserVerified = passkey(c.verified)
		}
		w.forget()
		got, err := w.reauth(req, base)
		if !c.want {
			w.requireRefusal(name, err, session.ErrRefused, audit.ReasonFactorRequired, i.Session.Family)
			w.requireNoWrite(name)
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		w.requireMark(name, got.Session, true)
		w.requireMark(name+", after a refresh", w.refresh(got.Token, base).Session, true)
	}
}

// Another second factor keeps the session: only the mark leaves, and nobody is told of it
// any more.
func TestReauth_TheMarkLeavesAndTheSessionStays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	gone, left := randomBytes(t, 24), randomBytes(t, 24)
	known := amr.Proof{Kind: amr.PasswordInput, ID: w.pwd}
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(gone, left) })
	i := w.mint(func(r *session.MintRequest) {
		r.Methods, r.Proofs = []amr.Method{amr.PWD, amr.HWK, amr.MFA}, []amr.Proof{known, passkey(gone)}
	})
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(left) })
	req := w.onKeys(i.Session.Family, base, left)
	req.Methods, req.Proofs = []amr.Method{amr.PWD, amr.MFA, amr.HWK, amr.MFA}, append(req.Proofs, known)
	asked := slices.Clone(req.Methods)
	w.forget()
	got, err := w.reauth(req, base)
	if err != nil {
		t.Fatal(err)
	}
	want := []amr.Method{amr.PWD, amr.HWK}
	event, ok := w.log.take()[0].(audit.SessionReauthenticated)
	if !ok {
		t.Fatal("the first event is not the re-authentication")
	}
	for who, methods := range map[string][]amr.Method{
		"the answer": got.Session.Methods, "the record": w.record(i.Session.Family).Methods, "the event": event.Methods,
		"the first account check": w.admit.asked[0].Methods, "the second account check": w.admit.asked[1].Methods,
		"a refresh": w.refresh(got.Token, base).Session.Methods,
	} {
		if !slices.Equal(methods, want) {
			t.Errorf("%s says %v, want %v", who, methods, want)
		}
	}
	if !slices.Equal(req.Methods, asked) {
		t.Errorf("the slice of the caller became %v", req.Methods)
	}
}

// CWE-287: the field names something that did not verify the user in this request, as far
// as the library can see. It is ignored, so the mark leaves; an id among the proofs that
// the subject does not hold is refused as a proof.
func TestReauth_ANameThatBacksNothing_CWE287(t *testing.T) {
	t.Parallel()
	gone, left, other, doubted, foreign := randomBytes(t, 24), randomBytes(t, 24), randomBytes(t, 24), randomBytes(t, 24), randomBytes(t, 24)
	for name, c := range map[string]struct {
		named  amr.Proof
		proved bool // it is among the proofs as well
		reason audit.Reason
	}{
		"held, but not among the proofs":              {passkey(other), false, audit.ReasonFactorRequired},
		"the one that this request removed":           {passkey(gone), false, audit.ReasonFactorRequired},
		"another subject's":                           {passkey(foreign), false, audit.ReasonFactorRequired},
		"a suspended one":                             {passkey(doubted), false, audit.ReasonFactorRequired},
		"a prefix of the one proved":                  {passkey(left[:23]), false, audit.ReasonFactorRequired},
		"the id of the one proved under another kind": {amr.Proof{Kind: amr.TOTPInput, ID: left}, false, audit.ReasonFactorRequired},
		"the id of the one proved without a kind":     {amr.Proof{ID: left}, false, audit.ReasonFactorRequired},
		"a passkey without an id":                     {passkey(nil), false, audit.ReasonFactorRequired},
		"the removed one, still among the proofs":     {passkey(gone), true, audit.ReasonCredentialChanged},
		"another subject's, among the proofs":         {passkey(foreign), true, audit.ReasonCredentialChanged},
		"a suspended one, among the proofs":           {passkey(doubted), true, audit.ReasonCredentialChanged},
		"one without an id, among the proofs":         {passkey(nil), true, audit.ReasonCredentialChanged},
	} {
		w := newWorld(t)
		w.creds.hold("other", amr.CredentialState{Passkeys: amr.Held(foreign)})
		w.keysOnly(amr.Held(gone, left, other).Suspend(doubted))
		i := w.markedBy(gone)
		w.keysOnly(amr.Held(left, other).Suspend(doubted))
		req := w.onKeys(i.Session.Family, base, left)
		req.UserVerified = c.named
		if c.proved {
			req.Proofs = append(req.Proofs, c.named)
		}
		w.forget()
		got, err := w.reauth(req, base)
		requireZero(t, name, got)
		w.requireRefusal(name, err, session.ErrRefused, c.reason, i.Session.Family)
		w.requireNoWrite(name)
	}
}

// Another kind of proof that is named, and is among the proofs, verified no user.
func TestReauth_OnlyAPasskeyVerifiesTheUser(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	gone, left := randomBytes(t, 24), randomBytes(t, 24)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(gone, left) })
	i := w.markedBy(gone)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(left) })
	req := w.onKeys(i.Session.Family, base, left)
	req.UserVerified = amr.Proof{Kind: amr.PasswordInput, ID: w.pwd}
	req.Proofs = append(req.Proofs, req.UserVerified)
	_, err := w.reauth(req, base)
	w.requireRefusal("a password", err, session.ErrRefused, audit.ReasonFactorRequired, i.Session.Family)
}

func TestReauth_ANameAddsNoMethod(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID); holdTOTP(s) })
	i := w.mint(twoFactor)
	req := w.stepUp(i.Session, base)
	req.Methods, req.Proofs = append(req.Methods, amr.HWK), append(req.Proofs, passkey(keyID))
	req.UserVerified = passkey(keyID)
	got, err := w.reauth(req, base)
	if err != nil {
		t.Fatal(err)
	}
	w.requireMark("a name without the method", got.Session, false)
	// The assertion of this request gives the mark to a session that had none, by its name.
	for _, named := range []bool{false, true} {
		req = w.stepUp(got.Session, base)
		req.Methods = append(req.Methods, amr.MFA)
		if named {
			req.UserVerified = passkey(keyID)
		}
		if got, err = w.reauth(req, base); err != nil {
			t.Fatal(err)
		}
		w.requireMark(fmt.Sprintf("a step-up, named %v", named), got.Session, named)
	}
}

// CWE-287: the session has a passkey that tested presence and no mark. The confirming
// request of another one proves only that one: the name of the recorded passkey is no
// assertion of this request, although it is among the proofs of the session afterwards.
func TestReauth_AConfirmingRequestNamesItsOwnPasskey_CWE287(t *testing.T) {
	t.Parallel()
	recorded, added := randomBytes(t, 24), randomBytes(t, 24)
	for name, c := range map[string]struct {
		named amr.Proof
		want  bool
	}{
		"none": {amr.Proof{}, false}, "the recorded one": {passkey(recorded), false}, "its own": {passkey(added), true},
	} {
		w := newWorld(t)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(recorded) })
		i := w.mint(func(r *session.MintRequest) {
			r.Methods, r.Proofs = append(r.Methods, amr.HWK), append(r.Proofs, passkey(recorded))
		})
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(recorded, added) })
		ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
			Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{passkey(added)},
		}, base)
		if err != nil {
			t.Fatal(err)
		}
		req := w.confirm(i, ticket)
		req.Proofs, req.UserVerified = []amr.Proof{passkey(added)}, c.named
		got, err := w.reauth(req, base)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		w.requireMark("named: "+name, got.Session, c.want)
	}
}

// A password and a code are two factors without the mark, and stay so when a passkey of
// the session, or of the account, is gone.
func TestReauth_APasswordAndACodeStayMultiFactor(t *testing.T) {
	t.Parallel()
	both := []amr.Method{amr.PWD, amr.OTP}
	for name, edit := range map[string]func(*session.MintRequest){
		"no passkey in the session": twoFactor,
		"a passkey beside them": func(r *session.MintRequest) {
			twoFactor(r)
			r.Methods, r.Proofs = append(r.Methods, amr.HWK, amr.MFA), append(r.Proofs, passkey(keyID))
		},
	} {
		w := newWorld(t)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID, []byte("passkey-2")); holdTOTP(s) })
		i := w.mint(edit)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held([]byte("passkey-2")) })
		req := w.stepUp(i.Session, base)
		req.Methods = slices.DeleteFunc(req.Methods, func(m amr.Method) bool { return m == amr.HWK })
		req.Proofs = slices.DeleteFunc(req.Proofs, func(p amr.Proof) bool { return p.Kind == amr.PasskeyInput })
		got, err := w.reauth(req, base)
		if err != nil || !slices.Equal(got.Session.Methods, both) || len(got.Session.Proofs) != 2 {
			t.Errorf("%s: %+v, %v", name, got.Session, err)
		}
	}
}

// A record that holds a mark and no passkey, adopted, damaged or written under a policy that
// rests a passkey method on another kind of credential, lends it to nobody, by a step-up or
// by a ticket.
func TestReauth_AMarkWithoutAPasskeyInTheRecord(t *testing.T) {
	t.Parallel()
	doctor := func(r *session.Record, _ *session.TokenRow) { r.Methods = append(r.Methods, amr.MFA) }
	for name, named := range map[string]bool{"unnamed": false, "named": true} {
		w := newWorld(t)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID); holdTOTP(s) })
		i := w.mint(twoFactor)
		req := w.stepUp(i.Session, base)
		req.Methods, req.Proofs = append(req.Methods, amr.HWK, amr.MFA), append(req.Proofs, passkey(keyID))
		if named {
			req.UserVerified = passkey(keyID)
		}
		w.st.doctor = doctor
		got, err := w.reauth(req, base)
		if err != nil {
			t.Fatal(err)
		}
		w.requireMark("a step-up, "+name, got.Session, named)

		w = newWorld(t)
		i = w.mint()
		confirm := w.confirm(i, w.firstPasskey(i))
		confirm.Methods = []amr.Method{amr.HWK}
		if !named {
			confirm.UserVerified = amr.Proof{}
		}
		w.st.doctor = doctor
		got, err = w.reauth(confirm, base)
		if err != nil {
			t.Fatal(err)
		}
		w.requireMark("a ticket, "+name, got.Session, named)
	}
}

// Every combination of the passkeys a session recorded, those a request proves and the one
// it names, against the rule in plain words. A password and a code beside them meet the
// floor, so what is left of the methods always shows.
func TestReauth_TheMarkAgainstAPlainModel(t *testing.T) {
	t.Parallel()
	keys := [][]byte{[]byte("key-0"), []byte("key-1"), []byte("key-2")}
	const sets = 1 << 3
	of := func(set int) (methods []amr.Method, proofs []amr.Proof) {
		for n, id := range keys {
			if set&(1<<n) != 0 {
				methods, proofs = []amr.Method{amr.HWK}, append(proofs, passkey(id))
			}
		}
		return methods, proofs
	}
	w := newWorld(t)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keys...); holdTOTP(s) })
	for n := range sets * sets * 4 * 2 * 2 {
		recorded, proved, named, marked, asked := n%sets, n/sets%sets, 1<<(n/sets/sets%4)&(sets-1), n/sets/sets/4%2 == 1, n/sets/sets/8 == 1
		why := fmt.Sprintf("recorded %03b, marked %v, proved %03b, asked %v, named %03b", recorded, marked, proved, asked, named)
		if marked && recorded == 0 {
			continue // no session is minted so
		}
		i := w.mint(twoFactor, func(r *session.MintRequest) {
			methods, proofs := of(recorded)
			if marked {
				methods = append(methods, amr.MFA)
			}
			r.Methods, r.Proofs = append(r.Methods, methods...), append(r.Proofs, proofs...)
		})
		methods, proofs := of(proved)
		req := w.stepUp(i.Session, base)
		req.Methods = append([]amr.Method{amr.PWD, amr.OTP}, methods...)
		req.Proofs = append(req.Proofs[:2:2], proofs...)
		if asked {
			req.Methods = append(req.Methods, amr.MFA)
		}
		if _, name := of(named); len(name) == 1 {
			req.UserVerified = name[0]
		}
		got, err := w.reauth(req, base)
		stays := marked && recorded&^proved == 0 || named&proved != 0
		if asked && stays && proved == 0 {
			requireReason(t, why, err, audit.ReasonCredentialChanged) // a mark beside no passkey
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		w.requireMark(why, got.Session, asked && stays)
	}
}

// A refresh, a restamp and a confirming request keep every proof of the record, so they
// keep the mark; and none of them carries the session past the removal of its passkey.
func TestMark_StaysWhereEveryProofStays(t *testing.T) {
	t.Parallel()
	verified, presence := randomBytes(t, 24), randomBytes(t, 24)
	restamp := func(w *world, i session.Issued) func() (session.Issued, error) {
		req := w.addSheet(i.Session.Family)
		return func() (session.Issued, error) { return w.restamp(req, base) }
	}
	confirm := func(w *world, i session.Issued) func() (session.Issued, error) {
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(verified, presence) })
		ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
			Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{passkey(presence)},
		}, base)
		if err != nil {
			t.Fatal(err)
		}
		req := w.confirm(i, ticket)
		req.Methods, req.Proofs = []amr.Method{amr.HWK}, []amr.Proof{passkey(presence)}
		return func() (session.Issued, error) { return w.reauth(req, base) }
	}
	refresh := func(w *world, i session.Issued) func() (session.Issued, error) {
		return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
	}
	for name, prepare := range map[string]func(w *world, i session.Issued) func() (session.Issued, error){
		"a refresh": refresh, "a restamp": restamp, "a confirming request": confirm,
	} {
		for _, removed := range []bool{false, true} {
			w := newWorld(t)
			w.keysOnly(amr.Held(verified))
			i := w.markedBy(verified)
			run := prepare(w, i)
			if removed {
				w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(presence) })
			}
			w.forget()
			got, err := run()
			if removed {
				requireReason(t, name, err, audit.ReasonCredentialChanged)
				requireZero(t, name, got)
				w.requireNoWrite(name)
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			w.requireMark(name, got.Session, true)
			if !slices.ContainsFunc(got.Session.Proofs, func(p amr.Proof) bool { return slices.Equal(p.ID, verified) }) {
				t.Errorf("%s: the mark stays without its proof: %v", name, got.Session.Proofs)
			}
		}
	}
}
