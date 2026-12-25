package webauthn_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// benchAuthenticator verifies the user and holds a discoverable credential.
func benchAuthenticator(b *testing.B, alg int) *webauthntest.Authenticator {
	b.Helper()
	a, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{Algorithm: alg, UserVerified: true, Discoverable: true})
	if err != nil {
		b.Fatal(err)
	}
	return a
}

// The benchmarks time the Finish alone: a Begin, and what the browser does, is not
// in them.

func BenchmarkFinishRegistration(b *testing.B) {
	r := newFuzzRig(b, benchAuthenticator(b, -7))
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		begun, response := r.beginRegistration(b)
		b.StartTimer()
		c, err := r.rp.FinishRegistration(b.Context(), r.flows, r.store, expectFor(alice, begun), response)
		if err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		r.store.Delete(alice.ID, c.ID)
		b.StartTimer()
	}
}

func BenchmarkFinishPasskey(b *testing.B) {
	for name, alg := range map[string]int{"ES256": -7, "Ed25519": -8, "RS256": -257} {
		b.Run(name, func(b *testing.B) {
			r := newFuzzRig(b, benchAuthenticator(b, alg))
			r.enroll(b)
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				begun, err := r.rp.BeginPasskey(b.Context(), r.flows, signIn)
				if err != nil {
					b.Fatal(err)
				}
				response, err := r.auth.Assert(begun.Options, origin)
				if err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if _, err = r.rp.FinishPasskey(b.Context(), r.flows, r.store, r.store, signInExpect(begun), response); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFinishSecondFactor(b *testing.B) {
	r := newFuzzRig(b, benchAuthenticator(b, -7))
	r.enroll(b)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		begun, err := r.rp.BeginSecondFactor(b.Context(), r.flows, r.store, r.store, alice.ID, stepUp)
		if err != nil {
			b.Fatal(err)
		}
		response, err := r.auth.Assert(begun.Options, origin)
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if _, err = r.rp.FinishSecondFactor(b.Context(), r.flows, r.store, stepUpExpect(alice, begun), response); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFingerprintInputs(b *testing.B) {
	creds := make([]webauthn.Credential, 20)
	for i := range creds {
		creds[i] = webauthn.Credential{
			ID: fmt.Appendf(nil, "credential-%020d", i), CreatedAt: time.UnixMicro(int64(i)), Confirmation: webauthn.Confirmed,
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		if in := webauthn.FingerprintInputs(creds); !in.Any() {
			b.Fatal("no credential is held")
		}
	}
}
