package store

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

const (
	flowIDBytes = 32 // what NewFlowID draws from crypto/rand
	flowIDLen   = 43 // those bytes in unpadded base64url
)

// AppFlowPrefix starts every id an application chooses for its own flows. Its
// dot is outside the grammar of [ValidFlowID], so no library function takes a
// flow stored under such an id on a client's word.
const AppFlowPrefix = "app."

// NewFlowID returns a library flow id: 32 bytes from crypto/rand, unpadded
// base64url.
func NewFlowID() (string, error) {
	b := make([]byte, flowIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("store: flow id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ValidFlowID reports whether id is 43 characters of the base64url alphabet,
// the shape of every library flow id. It decides on the shape alone. Every
// function that takes a flow id from a client calls it before
// [FlowStore.Take] and refuses anything else as it refuses an unknown flow, so
// a client that names an application's flow neither consumes it nor learns
// that it exists.
func ValidFlowID(id string) bool {
	if len(id) != flowIDLen {
		return false
	}
	for i := range len(id) {
		if !base64URLChar(id[i]) {
			return false
		}
	}
	return true
}

func base64URLChar(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// AppFlowID returns [AppFlowPrefix] + name, an id for a flow of the
// application's own. Build name from state the server holds, never from a
// string the client sent.
func AppFlowID(name string) string { return AppFlowPrefix + name }
