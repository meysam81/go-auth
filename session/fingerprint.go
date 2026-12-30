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

// digestOf returns the digest ref encodes, nil when it encodes none.
func digestOf(ref amr.Fingerprint) keyring.Digest {
	d, err := strict.DecodeString(string(ref))
	if err != nil {
		return nil
	}
	return d
}

// keyed is a value that says which key made it.
type keyed interface{ KeyID() (string, bool) }

// judgeable returns an infrastructure failure when v names a key the ring lacks. An
// instance that has not received a new key yet, or has dropped an old one too early,
// cannot tell a good value from a bad one: it refuses nobody, writes nothing and records
// no change of a credential. A value that names no key is the caller's to judge.
func (m *Manager) judgeable(what string, v keyed) error {
	if id, ok := v.KeyID(); ok && !m.keys[id] {
		return errors.New("session: the key of " + what + " is not in the ring")
	}
	return nil
}
