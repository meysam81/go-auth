package challenge

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	digestPurpose keyring.Purpose = "challenge.token"

	handoffBytes = 32
	handoffChars = 43 // of a token as the client holds it
	idBytes      = 16
	idChars      = 22
)

// encoding refuses a last character whose unused bits are set, so a token has
// one spelling.
var encoding = base64.RawURLEncoding.Strict()

func random(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails: it ends the process when the system has no randomness
	return encoding.EncodeToString(b)
}

// mint returns a new hand-off token and its digest under the active key.
func (m *Manager) mint(op string) (keyring.Secret, keyring.Digest, error) {
	text := random(handoffBytes)
	digest, err := m.ring.Digest(digestPurpose, []byte(text))
	if err != nil {
		return keyring.Secret{}, nil, fmt.Errorf("challenge: %s: %w", op, err)
	}
	return keyring.NewSecret(text), digest, nil
}

// wellShaped reports whether token can have been minted. The length comes first,
// so nothing is copied of a longer one.
func wellShaped(token string) bool {
	if len(token) != handoffChars {
		return false
	}
	// The decoder skips line breaks, so the count of bytes is checked too.
	raw, err := encoding.DecodeString(token)
	return err == nil && len(raw) == handoffBytes
}
