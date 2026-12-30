package main

import (
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
)

// CWE-287: the session manager cannot check that the passkey named verified the user, so
// the application names only one whose assertion did, in this request. One that only shows
// presence, named there, would keep mfa on the word of nothing.
func TestVerifiedNow_NamesOnlyAPasskeyThatVerified_CWE287(t *testing.T) {
	t.Parallel()
	known := amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}
	held := amr.Proof{Kind: amr.PasskeyInput, ID: []byte("key")}
	for name, tc := range map[string]struct {
		proven []challenge.Proven
		want   amr.Proof
	}{
		"nothing proved":                {nil, amr.Proof{}},
		"a passkey that shows presence": {provenBy(held, amr.HWK), amr.Proof{}},
		"a password claimed to verify":  {provenBy(known, amr.PWD, amr.MFA), amr.Proof{}},
		"a passkey that verified":       {provenBy(held, amr.HWK, amr.MFA), held},
		"a passkey beside a password":   {append(provenBy(known, amr.PWD), provenBy(held, amr.SWK, amr.MFA)...), held},
	} {
		if got := verifiedNow(tc.proven); got.Kind != tc.want.Kind || !slices.Equal(got.ID, tc.want.ID) {
			t.Errorf("%s: named %v %q, want %v %q", name, got.Kind, got.ID, tc.want.Kind, tc.want.ID)
		}
	}
}
