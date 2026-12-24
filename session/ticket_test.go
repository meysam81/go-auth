package session_test

import (
	"encoding/binary"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// refusedConfirm requires the confirming request to be refused with nothing
// written.
func (w *world) refusedConfirm(why string, req session.ReauthRequest, now time.Time, reason audit.Reason) {
	w.Helper()
	w.forget()
	got, err := w.reauth(req, now)
	requireZero(w, why, got)
	w.requireRefusal(why, err, session.ErrRefused, reason, req.Family)
	w.requireNoWrite(why)
}

// The subject's first passkey raises the floor above the session that added it.
// The confirming request proves the key, and carries the session over.
func TestReauth_ByTokenPassesStaleStamp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	ticket := w.firstPasskey(i)
	if _, err := w.verify(i.Token, base); err == nil {
		t.Fatal("the session middleware lets the stale session through")
	}
	w.forget()
	got, err := w.reauth(w.confirm(i, ticket), base.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	w.requireCalls("a confirming request", "Get", "Lookup", read, admit, "Rekey", read, admit, log)
	s := got.Session
	if !slices.Equal(s.Methods, []amr.Method{amr.PWD, amr.HWK, amr.MFA}) || !s.AuthTime.Equal(i.Session.AuthTime) || s.Family != i.Session.Family ||
		!reflect.DeepEqual(s.Proofs, []amr.Proof{{Kind: amr.PasswordInput, ID: w.pwd}, {Kind: amr.PasskeyInput, ID: keyID}}) {
		t.Errorf("the session after the confirmation: %+v", s)
	}
	if again, err := w.verify(got.Token, base.Add(time.Minute)); err != nil || !reflect.DeepEqual(again, s) {
		t.Errorf("a request afterwards: %+v, %v", again, err)
	}
}

func TestReauth_ByTokenNotCurrentRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i, other := w.mint(), w.mint()
	head := w.refresh(i.Token, base)
	ticket := w.firstPasskey(i)
	for why, token := range map[string]string{
		"a rotated token": i.Token.Reveal(), "another family's token": other.Token.Reveal(),
		"an unknown token": strings.Repeat("a", 43), "a token outside the grammar": "malformed",
	} {
		req := w.confirm(i, ticket)
		req.Token = keyring.NewSecret(token)
		w.refusedConfirm(why, req, base, audit.ReasonUnknown)
	}
	req := w.confirm(i, ticket)
	req.Token = head.Token
	w.st.doctor = func(_ *session.Record, row *session.TokenRow) {
		if row != nil {
			row.State = session.TokenPending
		}
	}
	w.refusedConfirm("a pending token", req, base, audit.ReasonUnknown)
	w.st.doctor = nil
	if _, err := w.reauth(req, base); err != nil {
		t.Errorf("the current token: %v", err)
	}
}

func TestReauth_ByTokenWithoutTicketRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	ticket := w.firstPasskey(i)
	w.forget()
	tokenOnly, ticketOnly := w.confirm(i, nil), w.confirm(i, ticket)
	tokenOnly.Since, tokenOnly.AuthTime = w.since(), base
	ticketOnly.Token = keyring.Secret{}
	for why, req := range map[string]session.ReauthRequest{"a token without a ticket": tokenOnly, "a ticket without a token": ticketOnly} {
		_, err := w.reauth(req, base)
		requireInfra(t, why, err)
	}
	w.requireCalls("one without the other")
}

// The attack: a stolen session adds a passkey and has the confirming request
// say that it was proved just now, which opens every step-up window.
func TestReauth_ByTokenRefusesCallerAuthTime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	ticket := w.firstPasskey(i)
	w.forget()
	for why, edit := range map[string]func(*session.ReauthRequest){
		"an AuthTime": func(r *session.ReauthRequest) { r.AuthTime = base },
		"a Since":     func(r *session.ReauthRequest) { r.Since = w.since() },
	} {
		req := w.confirm(i, ticket)
		edit(&req)
		_, err := w.reauth(req, base)
		requireInfra(t, why, err)
	}
	w.requireCalls("a value of the caller's beside a ticket")
}

// The attack: a session that was stale before the registration, because the
// revoke of an earlier change was lost, comes back to life through the passkey
// it registers.
func TestReauth_ByTokenRefusesStampStaleBeforeTheWrite(t *testing.T) {
	t.Parallel()
	for _, mode := range []session.Revocation{session.LiveSessions(0), session.Stateless(15 * time.Minute)} {
		w := newWorld(t, func(c *session.Config) { c.Revocation = mode })
		i := w.mint()
		w.creds.change(w.subject, rotatePassword) // its revoke was lost
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		_, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
			Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
		}, base)
		w.requireRefusal("a session stale before the write", err, session.ErrRefused, audit.ReasonCredentialChanged, i.Session.Family)
	}
}

// The attack: a credential is suspended between the commit of the registration
// and the ticket; a stamp read then would already contain it.
func TestReauth_ByTokenRefusesChangeBetweenCommitAndRecord(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Password = amr.NoneHeld().Suspend(w.pwd) })
	got, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
	}, base)
	if got != nil {
		t.Error("a ticket was sealed")
	}
	w.requireRefusal("a suspension before the ticket", err, session.ErrRefused, audit.ReasonCredentialChanged, i.Session.Family)
}

func TestReauth_ByTokenRefusedAfterAnyOtherChange(t *testing.T) {
	t.Parallel()
	for why, edit := range map[string]func(*amr.CredentialState){
		"the password changed":         rotatePassword,
		"the new passkey was removed":  func(s *amr.CredentialState) { s.Passkeys = amr.NoneHeld() },
		"the new passkey is in doubt":  func(s *amr.CredentialState) { s.Passkeys = amr.NoneHeld().Suspend(keyID) },
		"an identity was linked":       holdLink,
		"something came and went away": func(*amr.CredentialState) {},
	} {
		w := newWorld(t)
		i := w.mint()
		ticket := w.firstPasskey(i)
		w.creds.change(w.subject, edit)
		w.refusedConfirm(why, w.confirm(i, ticket), base, audit.ReasonCredentialChanged)
	}
}

func TestReauth_TicketBoundToFamilyGenerationProofAndWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i, other := w.mint(), w.mint()
	ticket := w.firstPasskey(i)
	good := w.confirm(i, ticket)

	elsewhere := w.confirm(other, ticket)
	w.refusedConfirm("another family of the subject", elsewhere, base, audit.ReasonCredentialChanged)
	flipped := w.confirm(i, ticket)
	flipped.Ticket[len(flipped.Ticket)-1] ^= 1
	w.refusedConfirm("a flipped bit", flipped, base, audit.ReasonCredentialChanged)
	for why, proof := range map[string]amr.Proof{
		"a proof of another passkey":      {Kind: amr.PasskeyInput, ID: []byte("passkey-2")},
		"the same id under another kind":  {Kind: amr.RecoveryInput, ID: keyID},
		"a proof the session already had": {Kind: amr.PasswordInput, ID: w.pwd},
	} {
		req := w.confirm(i, ticket)
		req.Proofs = []amr.Proof{proof}
		if proof.Kind == amr.PasswordInput {
			req.Methods = []amr.Method{amr.PWD} // which it backs, so only the ticket refuses it
		}
		w.refusedConfirm(why, req, base, audit.ReasonCredentialChanged)
	}
	w.refusedConfirm("at the end of the window", good, exact.Add(session.ConfirmWindow), audit.ReasonCredentialChanged)

	// The family of another subject: the ticket was sealed for the first.
	stranger := randomID(t, "other-")
	w.creds.hold(stranger, w.creds.of(w.subject))
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Subject = stranger }
	theirs := w.confirm(i, ticket)
	theirs.Subject = stranger
	w.refusedConfirm("another subject", theirs, base, audit.ReasonCredentialChanged)
	w.st.doctor = nil

	k2 := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, newKey(t, "k2", keyring.Active)) })
	foreign, err := k2.ring.Seal("session.confirm", keyring.Frame([]byte(w.subject), []byte(i.Session.Family)), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	w.refusedConfirm("a key the ring dropped", w.confirm(i, foreign), base, audit.ReasonCredentialChanged)
	garbage, err := w.ring.Seal("session.confirm", keyring.Frame([]byte(w.subject), []byte(i.Session.Family)), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	w.refusedConfirm("a ticket in no known format", w.confirm(i, garbage), base, audit.ReasonCredentialChanged)

	w.forget()
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Generation++ }
	w.refusedConfirm("a generation later", good, base, audit.ReasonCredentialChanged)
	w.st.doctor = nil
	if _, err = w.reauth(good, exact.Add(session.ConfirmWindow-tick)); err != nil {
		t.Errorf("one microsecond before the end of the window: %v", err)
	}
}

// Recovery codes handed out with the passkey are no assertion of it, although the
// ticket names both.
func TestReauth_ByTokenNeedsTheAddedPasskey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	sheet := amr.Proof{Kind: amr.RecoveryInput, ID: []byte("sheet")}
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys, s.Recovery = amr.Held(keyID), amr.Held(sheet.ID) })
	ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}, sheet},
	}, base)
	if err != nil {
		t.Fatal(err)
	}
	req := w.confirm(i, ticket)
	req.Methods, req.Proofs = []amr.Method{amr.PWD}, []amr.Proof{sheet}
	w.refusedConfirm("a proof of the codes", req, base, audit.ReasonCredentialChanged)
}

func TestConfirmTicket_Refusals(t *testing.T) {
	t.Parallel()
	for why, tc := range map[string]struct {
		reason  audit.Reason
		matched bool
		edit    func(w *world, i session.Issued, r *session.RestampRequest)
	}{
		"another subject's": {audit.ReasonNotActive, false, func(_ *world, _ session.Issued, r *session.RestampRequest) { r.Subject = "other" }},
		"an unknown one":    {audit.ReasonNotActive, false, func(_ *world, _ session.Issued, r *session.RestampRequest) { r.Family = "unknown" }},
		"an ended one":      {audit.ReasonNotActive, true, func(w *world, i session.Issued, _ *session.RestampRequest) { w.endNow(i.Session.Family) }},
		"an idle one": {audit.ReasonNotActive, true, func(w *world, _ session.Issued, _ *session.RestampRequest) {
			w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.LastSeenAt = exact.Add(-idle) }
		}},
		"a Before the session was not current in": {audit.ReasonCredentialChanged, true, func(_ *world, _ session.Issued, r *session.RestampRequest) { r.Before.Epoch-- }},
		"more than Added changed": {audit.ReasonCredentialChanged, true, func(w *world, _ session.Issued, _ *session.RestampRequest) {
			s := w.creds.of(w.subject)
			holdLink(&s)
			w.creds.hold(w.subject, s)
		}},
		"no passkey among Added": {audit.ReasonCredentialChanged, true, func(w *world, _ session.Issued, r *session.RestampRequest) {
			w.creds.hold(w.subject, r.Before)
			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Recovery = amr.Held(keyID) })
			r.Added = []amr.Proof{{Kind: amr.RecoveryInput, ID: keyID}}
		}},
	} {
		w := newWorld(t)
		i := w.mint()
		req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: w.creds.of(w.subject), Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}}
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
		tc.edit(w, i, &req)
		family := ""
		if tc.matched {
			family = i.Session.Family
		}
		got, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
		if got != nil {
			t.Errorf("%s: a ticket was sealed", why)
		}
		w.requireRefusal(why, err, session.ErrRefused, tc.reason, family)
		w.requireNoWrite(why)
		if len(w.admit.asked) != 0 {
			t.Errorf("%s: the account check was asked", why)
		}
	}
}

func TestFormat_Ticket(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	head := w.refresh(i.Token, base)
	sheet := amr.Proof{Kind: amr.RecoveryInput, ID: []byte("sheet")}
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys, s.Recovery = amr.Held(keyID), amr.Held(sheet.ID) })
	ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}, sheet},
	}, base)
	if err != nil {
		t.Fatal(err)
	}
	w.requireNoWrite("ConfirmTicket")
	plain, err := w.ring.Open("session.confirm", framed([]byte(w.subject), []byte(i.Session.Family)), ticket)
	if err != nil {
		t.Fatalf("the ticket does not open under the documented owner: %v", err)
	}
	micros := uint64(exact.Add(15 * time.Minute).UnixMicro()) //nolint:gosec // G115: after 1970
	want := framed(
		[]byte{1}, []byte{0, 0, 0, 0, 0, 0, 0, 2}, binary.BigEndian.AppendUint64(nil, micros),
		[]byte(w.since()), []byte{2}, keyID, []byte{4}, sheet.ID,
	)
	if !slices.Equal(plain, want) {
		t.Errorf("the ticket holds\n% x\nwant\n% x", plain, want)
	}
	req := w.confirm(head, ticket)
	if _, err = w.reauth(req, base); err != nil {
		t.Errorf("the ticket is refused: %v", err)
	}
}

// The same request must not earn a confirmation ticket either.
func TestConfirmTicket_PasskeyWithoutAnIDRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req := session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: w.creds.of(w.subject),
		Added: []amr.Proof{{Kind: amr.PasskeyInput}},
	}
	moveEpoch(1)(w)
	w.forget()
	ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
	if len(ticket) != 0 {
		t.Errorf("a ticket of %d bytes for a passkey without an id", len(ticket))
	}
	w.requireRefusal("a passkey without an id", err, session.ErrRefused, audit.ReasonCredentialChanged, i.Session.Family)
}
