package session

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

type benchReader struct{ state amr.CredentialState }

func (r benchReader) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return r.state, nil
}

// BenchmarkAdmit is one reading of the check: the stamp, the proofs, the account
// check and the floor. A mint and a refresh each make it twice.
func BenchmarkAdmit(b *testing.B) {
	secret := make([]byte, 32)
	rand.Read(secret)
	ring, err := keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		b.Fatal(err)
	}
	m, err := New(Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: time.Hour, Idle: time.Hour,
		Deadline: time.Second, TouchEvery: NoTouch, Revocation: LiveSessions(0), Rotation: NoRotation(), Reads: ReadYourWrites,
	})
	if err != nil {
		b.Fatal(err)
	}
	version := amr.PasswordVersion(1)
	cr := benchReader{amr.CredentialState{
		Epoch: 1, Password: amr.Held(version), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NoneHeld(), Other: amr.NotOffered(),
	}}
	since, err := m.Fingerprint(b.Context(), cr, "user-1")
	if err != nil {
		b.Fatal(err)
	}
	basis := &basis{phase: PhaseSignIn, subject: "user-1", methods: []amr.Method{amr.PWD},
		proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: version}}, since: since}
	b.ReportAllocs()
	for b.Loop() {
		if v, err := m.check(b.Context(), cr, AdmitAll(), basis); err != nil || v.refused() {
			b.Fatal(v.reason, err)
		}
	}
}
