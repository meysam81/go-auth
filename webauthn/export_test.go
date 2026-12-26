package webauthn

import (
	"encoding/base64"
	"encoding/json"

	"github.com/meysam81/go-auth/v2/store"
)

// RewriteChallenge returns f, a flow of this package, with the challenge of its
// session replaced: a published vector and a fuzz seed answer a challenge that was
// fixed before the ceremony began. It is defined in a test file: only this
// package's tests can call it.
func RewriteChallenge(f store.Flow, challenge []byte) (store.Flow, error) {
	var p flowPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		return store.Flow{}, err
	}
	p.Session.Challenge = base64.RawURLEncoding.EncodeToString(challenge)
	payload, err := json.Marshal(p)
	if err != nil {
		return store.Flow{}, err
	}
	f.Payload = payload
	return f, nil
}

// SmallOrder is smallOrder, for the test that holds it to the rule of jwtx.
func SmallOrder(x []byte) bool { return smallOrder(x) }
