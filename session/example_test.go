package session_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// account stands for the application's credential tables: one user with a
// password, and what is enrolled later. Every change raises the epoch, in the
// transaction that makes it.
type account struct{ state amr.CredentialState }

func (a *account) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return a.state, nil
}

func (a *account) change(edit func(*amr.CredentialState)) {
	edit(&a.state)
	a.state.Epoch++
}

func newAccount() *account {
	return &account{amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}}
}

func newManager() *session.Manager {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		panic(err)
	}
	m, err := session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(),
		Lifetime: 30 * 24 * time.Hour, Idle: 7 * 24 * time.Hour, Deadline: 5 * time.Second, TouchEvery: time.Minute,
		Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 100_000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		panic(err)
	}
	return m
}

// passwordSignIn is what an application does when a password form is posted.
func passwordSignIn(ctx context.Context, m *session.Manager, st session.Store, a *account, now time.Time) (session.Issued, error) {
	// First the state, then the credential: a password changed in between refuses
	// the mint.
	since, err := m.Fingerprint(ctx, a, "user-1")
	if err != nil {
		return session.Issued{}, err
	}
	// Here the password digest is read and verified. It was version 1.
	return m.Mint(ctx, st, a, session.AdmitAll(), session.MintRequest{
		Subject: "user-1", Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: now, Phase: session.PhaseSignIn,
	}, now)
}

func ExampleManager_Mint() {
	ctx, now, m, sessions, a := context.Background(), time.Now(), newManager(), sessiontest.NewMemoryStore(), newAccount()
	issued, err := passwordSignIn(ctx, m, sessions, a, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	cookie := issued.Token.Reveal() // the only place that reveals it
	fmt.Println(len(cookie), issued.Token)

	s, err := m.Verify(ctx, sessions, a, keyring.NewSecret(cookie), now)
	fmt.Println(s.Subject, s.Methods, err)

	a.change(func(s *amr.CredentialState) { s.Password = amr.Held(amr.PasswordVersion(2)) })
	_, err = m.Verify(ctx, sessions, a, keyring.NewSecret(cookie), now)
	fmt.Println(errors.Is(err, session.ErrInvalidSession))
	// Output:
	// 43 [redacted]
	// user-1 [pwd] <nil>
	// true
}

func ExampleManager_Refresh() {
	ctx, now, m, sessions, a := context.Background(), time.Now(), newManager(), sessiontest.NewMemoryStore(), newAccount()
	first, err := passwordSignIn(ctx, m, sessions, a, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	second, err := m.Refresh(ctx, sessions, a, session.AdmitAll(), first.Token, now)
	fmt.Println(second.Session.Generation, err)
	// The response was lost, and the client sends the old token again.
	again, err := m.Refresh(ctx, sessions, a, session.AdmitAll(), first.Token, now.Add(time.Second))
	fmt.Println(again.Token.Reveal() == second.Token.Reveal(), err)
	// A minute later somebody still sends it: the session ends.
	_, err = m.Refresh(ctx, sessions, a, session.AdmitAll(), first.Token, now.Add(time.Minute))
	fmt.Println(errors.Is(err, session.ErrInvalidSession))
	_, err = m.Verify(ctx, sessions, a, second.Token, now.Add(time.Minute))
	fmt.Println(errors.Is(err, session.ErrInvalidSession))
	// Output:
	// 2 <nil>
	// true <nil>
	// true
	// true
}

// A user generates recovery codes. Every other session ends, and this one goes
// on under a new token.
func ExampleManager_Restamp() {
	ctx, now, m, sessions, a := context.Background(), time.Now(), newManager(), sessiontest.NewMemoryStore(), newAccount()
	issued, err := passwordSignIn(ctx, m, sessions, a, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	sheet := []byte("sheet-1")
	before := a.state // read before the write
	a.change(func(s *amr.CredentialState) { s.Recovery = amr.Held(sheet) })
	if _, err = m.RevokeSubject(ctx, sessions, "user-1", issued.Session.Family, now); err != nil {
		fmt.Println(err)
		return
	}
	kept, err := m.Restamp(ctx, sessions, a, session.AdmitAll(), session.RestampRequest{
		Family: issued.Session.Family, Subject: "user-1", Before: before, Added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}},
	}, now)
	fmt.Println(kept.Session.Family == issued.Session.Family, kept.Session.Methods, err)
	// Output:
	// true [pwd] <nil>
}

// A user adds a first passkey. Its registration proves nothing, so a second
// request asserts it, and only then does the session go on.
func ExampleManager_ConfirmTicket() {
	ctx, now, m, sessions, a := context.Background(), time.Now(), newManager(), sessiontest.NewMemoryStore(), newAccount()
	issued, err := passwordSignIn(ctx, m, sessions, a, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	passkey := amr.Proof{Kind: amr.PasskeyInput, ID: []byte("credential-1")}
	before := a.state
	a.change(func(s *amr.CredentialState) { s.Passkeys = amr.Held(passkey.ID) })
	ticket, err := m.ConfirmTicket(ctx, sessions, a, session.RestampRequest{
		Family: issued.Session.Family, Subject: "user-1", Before: before, Added: []amr.Proof{passkey},
	}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	// The next request carries a verified assertion of the passkey.
	confirmed, err := m.Reauthenticate(ctx, sessions, a, session.AdmitAll(), session.ReauthRequest{
		Family: issued.Session.Family, Subject: "user-1", Token: issued.Token, Ticket: ticket,
		Methods: []amr.Method{amr.HWK, amr.MFA}, Proofs: []amr.Proof{passkey}, UserVerified: passkey,
	}, now)
	fmt.Println(confirmed.Session.Methods, err)
	// Output:
	// [pwd hwk mfa] <nil>
}

func ExampleManager_RevokeSubject() {
	ctx, now, m, sessions, a := context.Background(), time.Now(), newManager(), sessiontest.NewMemoryStore(), newAccount()
	var acting session.Issued
	for range 3 {
		var err error
		if acting, err = passwordSignIn(ctx, m, sessions, a, now); err != nil {
			fmt.Println(err)
			return
		}
	}
	fmt.Println(m.RevokeSubject(ctx, sessions, "user-1", acting.Session.Family, now))
	left, err := m.List(ctx, sessions, "user-1", now)
	fmt.Println(len(left), err)
	// Output:
	// 2 <nil>
	// 1 <nil>
}
