package jwtx_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// phases are the sets of a key change from k1 to k2, in order: before it, the new
// key known, the new key signing, the old key gone.
type phases struct {
	name                       string
	old, first, second, latest *jwtx.KeySet
}

func rotations(t *testing.T) []phases {
	t.Helper()
	const a, v = keyring.Active, keyring.VerifyOnly
	ring := func(keys ...keyring.Key) *jwtx.KeySet { return mustRingKeys(t, mustRing(t, keys...), family) }
	k1, k2 := ecKeys()[0], ecKeys()[1]
	// The retired key still has its signer, which must stay unused.
	retired := active("k1", jwtx.ES256, k1)
	retired.State = v
	return []phases{
		{
			"ring", ring(ringKey("k1", 0, a)), ring(ringKey("k1", 0, a), ringKey("k2", 1, v)),
			ring(ringKey("k1", 0, v), ringKey("k2", 1, a)), ring(ringKey("k2", 1, a)),
		},
		{
			"ES256", mustSet(t, active("k1", jwtx.ES256, k1)), mustSet(t, active("k1", jwtx.ES256, k1), verifyOnly("k2", jwtx.ES256, k2)),
			mustSet(t, retired, active("k2", jwtx.ES256, k2)), mustSet(t, active("k2", jwtx.ES256, k2)),
		},
	}
}

func issuedBy(t *testing.T, set *jwtx.KeySet) string {
	t.Helper()
	token, _ := issue(t, mustIssuer[custom](t, config(set)), jwtx.Claims[custom]{Subject: "u1"}, t0)
	return token
}

func kidOf(t *testing.T, token string) string {
	t.Helper()
	header, _, _ := segments(t, token)
	for _, kid := range []string{"k1", "k2"} {
		for _, alg := range []string{"HS256", "ES256"} {
			if string(header) == goodHeader(alg).with("kid", `"`+kid+`"`).String() {
				return kid
			}
		}
	}
	return string(header)
}

// Two instances one phase apart accept each other's tokens; two phases apart
// they do not.
func TestRotation_TwoPhaseTokens(t *testing.T) {
	t.Parallel()

	for _, r := range rotations(t) {
		sets := []*jwtx.KeySet{r.old, r.first, r.second, r.latest}
		for i, signs := range sets {
			token, kid := issuedBy(t, signs), "k1"
			if i >= 2 {
				kid = "k2"
			}
			if got := kidOf(t, token); got != kid {
				t.Errorf("%s: phase %d signs under %s, want %s", r.name, i, got, kid)
			}
			for j, reads := range sets {
				v := mustVerifier[custom](t, config(reads))
				if kid == "k1" && j == 3 || kid == "k2" && j == 0 {
					refused(t, v, token, "kid", r.name+": a set without the key")
					continue
				}
				accepted(t, v, token, r.name)
			}
		}
	}
}

func TestRotation_VerifyOnlyKeyNeverSigns(t *testing.T) {
	t.Parallel()

	for _, r := range rotations(t) {
		for range 20 {
			if kid := kidOf(t, issuedBy(t, r.second)); kid != "k2" {
				t.Fatalf("%s: signed under %s", r.name, kid)
			}
		}
	}
}

func TestRotation_DroppedKeyRefuses(t *testing.T) {
	t.Parallel()

	for _, r := range rotations(t) {
		token := issuedBy(t, r.old)
		refused(t, mustVerifier[custom](t, config(r.latest)), token, "kid", r.name+": the key is gone")
		accepted(t, mustVerifier[custom](t, config(r.second)), token, r.name+": the key is back")
	}
}

// Attack: a new key under the id of the old one would make old tokens look
// broken and hide which key signed.
func TestRotation_SameIDOtherKeyRefused(t *testing.T) {
	t.Parallel()

	for _, r := range []struct{ old, other *jwtx.KeySet }{
		{mustSet(t, active("k1", jwtx.ES256, ecKeys()[0])), mustSet(t, active("k1", jwtx.ES256, ecKeys()[1]))},
		{
			mustRingKeys(t, mustRing(t, ringKey("k1", 0, keyring.Active)), family),
			mustRingKeys(t, mustRing(t, ringKey("k1", 1, keyring.Active)), family),
		},
	} {
		refused(t, mustVerifier[custom](t, config(r.other)), issuedBy(t, r.old), "signature", "another key under one id")
	}
}
