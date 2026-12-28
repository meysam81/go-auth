package oidcrptest_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// An application attacks its own callback: each attack must leave nobody signed
// in. This runs inside a test, which NewIdP needs, so it has no output here.
func ExampleNewIdP() {
	_ = func(t *testing.T) {
		idp := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
		idp.SignIn(oidcrptest.Identity{Subject: "ada", Email: "ada@example.test", EmailVerified: oidcrptest.True})
		providers, err := oidcrp.Static(idp.Provider("corp", "https://app.example.test/callback/corp"))
		if err != nil {
			t.Fatal(err)
		}
		flows, at := flowtest.NewMemoryStore(), time.Now()
		rp, err := oidcrp.New(oidcrp.Config{
			HTTP: idp.Client(), Audit: audit.Discard(), Cookie: oidcrp.HostCookie(),
			FlowTTL: 10 * time.Minute, HandoffTTL: time.Minute, MetadataTTL: time.Hour, ClockSkew: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}

		idp.Arm(oidcrptest.WrongAudience)
		begun, err := rp.Begin(t.Context(), flows, providers, oidcrp.BeginRequest{
			ProviderID: "corp", Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn,
		}, at)
		if err != nil {
			t.Fatal(err)
		}
		request, err := idp.Authorize(begun.RedirectURL, begun.Binding)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = rp.Complete(t.Context(), flows, providers, oidcrp.Callback{Request: request, Route: "corp"}, at); err == nil {
			t.Error("a token for another client signed somebody in")
		}
	}
}
