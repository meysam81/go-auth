package session

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The purposes this package uses the ring for. They are persisted inside every
// digest and sealed value and never change.
const (
	purposeToken       keyring.Purpose = "session.token"
	purposeFingerprint keyring.Purpose = "session.fingerprint"
	purposeSuccessor   keyring.Purpose = "session.successor"
	purposeAttrs       keyring.Purpose = "session.attrs"
	purposeConfirm     keyring.Purpose = "session.confirm"
)

// strict is unpadded base64url in its one spelling.
var strict = base64.RawURLEncoding.Strict()

// Fingerprint reads the subject's state and returns its keyed digest.
//
// Call it as soon as the subject of a sign-in is known and before any credential
// of that subject is read; the value is MintRequest.Since.
func (m *Manager) Fingerprint(ctx context.Context, cr CredentialReader, subject string) (amr.Fingerprint, error) {
	if err := m.ready(); err != nil {
		return "", err
	}
	if cr == nil {
		return "", errors.New("session: fingerprint: the CredentialReader is nil")
	}
	if !storable(subject) {
		return "", errors.New("session: fingerprint: the subject is not 1 to 255 bytes of UTF-8 without a NUL byte")
	}
	state, err := m.read(ctx, cr, subject)
	if err != nil {
		return "", err
	}
	return m.stamp(subject, state)
}

// read returns a complete state. An unanswered kind and an epoch of zero are a
// fault of the application's reader, never "holds nothing" and never a refusal.
func (m *Manager) read(ctx context.Context, cr CredentialReader, subject string) (amr.CredentialState, error) {
	state, err := cr.CredentialState(ctx, subject)
	if err != nil {
		return amr.CredentialState{}, infra("read the credential state", err)
	}
	if !state.Complete() {
		return amr.CredentialState{}, errors.New("session: the credential state is incomplete: a kind is unanswered or the epoch is 0")
	}
	return state, nil
}

// message encodes everything of a complete state that can sign the subject in.
// A kind with nothing held adds no part, so offering a new kind changes nothing
// for a subject without one.
func message(subject string, s amr.CredentialState) []byte {
	parts := [][]byte{[]byte(subject), binary.BigEndian.AppendUint64(nil, s.Epoch)}
	for kind := range kinds(s) {
		if ids := s.Of(kind).IDs(); len(ids) > 0 {
			parts = append(parts, keyring.Frame(append([][]byte{{byte(kind)}}, ids...)...))
		}
	}
	return keyring.Frame(parts...)
}

// kinds yields every credential kind of a complete state in ascending order.
func kinds(s amr.CredentialState) func(yield func(amr.InputKind) bool) {
	return func(yield func(amr.InputKind) bool) {
		for kind := amr.NoInput + 1; s.Of(kind).Answered(); kind++ {
			if !yield(kind) {
				return
			}
		}
	}
}

// stamp returns the fingerprint of s under the active key.
func (m *Manager) stamp(subject string, s amr.CredentialState) (amr.Fingerprint, error) {
	d, err := m.cfg.Ring.Digest(purposeFingerprint, message(subject, s))
	if err != nil {
		return "", infra("stamp the credential state", err)
	}
	return amr.Fingerprint(strict.EncodeToString(d)), nil
}

// matches reports whether ref is the fingerprint of s under the key ref names.
// Two fingerprints are never compared as strings: that would end every session
// when a new key becomes active.
func (m *Manager) matches(subject string, s amr.CredentialState, ref amr.Fingerprint) bool {
	d, err := strict.DecodeString(string(ref))
	return err == nil && m.cfg.Ring.Verify(purposeFingerprint, message(subject, s), d)
}

// keyOf returns the key id a stored fingerprint names, false when it is not the
// encoding of a digest.
func keyOf(ref amr.Fingerprint) (string, bool) {
	d, err := strict.DecodeString(string(ref))
	if err != nil {
		return "", false
	}
	return keyring.Digest(d).KeyID()
}

// known returns an infrastructure failure when the ring lacks the key the stored
// fingerprint names. An instance that has not received a new key yet fails its
// requests without ending anything.
func (m *Manager) known(ref amr.Fingerprint) error {
	if id, ok := keyOf(ref); !ok || !m.keys[id] {
		return errors.New("session: the stored fingerprint names a key the ring does not hold")
	}
	return nil
}
