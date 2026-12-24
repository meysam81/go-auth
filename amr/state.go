package amr

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// answer says what the application told us about one credential kind.
type answer uint8

const (
	unanswered answer = iota // the zero value: nothing was said
	notOffered
	offered
)

// input is one credential of a kind.
type input struct {
	id        []byte
	suspended bool
}

// Inputs is the application's answer for one credential kind: which
// credentials the subject holds, and which of those may not prove at present.
// The zero value is unanswered, which is not the same as holding none. Inputs
// is immutable and safe for concurrent use.
type Inputs struct {
	answer answer
	held   []input // sorted by id, unique; never written after construction
}

// Held answers that the subject holds the credentials with these ids. An id
// names one credential in one version and is new on every change to it. With no
// ids it answers as NoneHeld does. An empty id is a fault and makes the whole
// value unanswered. The ids are copied.
func Held(ids ...[]byte) Inputs {
	return NoneHeld().with(ids, false)
}

// NoneHeld answers that the application offers this kind and the subject holds
// none.
func NoneHeld() Inputs { return Inputs{answer: offered} }

// NotOffered answers that the application has no credential of this kind.
func NotOffered() Inputs { return Inputs{answer: notOffered} }

// Suspend returns a copy that also holds these ids, none of which may prove: a
// credential in doubt still raises [CredentialState.Floor]. An id both held and
// suspended is suspended. With no ids it returns the value unchanged. With ids
// it makes an unanswered value, and one built by NotOffered, unanswered; an
// empty id does the same to any value. The ids are copied.
func (in Inputs) Suspend(ids ...[]byte) Inputs {
	if len(ids) == 0 {
		return in
	}
	if in.answer != offered {
		return Inputs{}
	}
	return in.with(ids, true)
}

// with returns a copy of an offered value that also holds ids. Held builds on
// a value that holds nothing and Suspend only suspends, so where an id is given
// twice the later call decides.
func (in Inputs) with(ids [][]byte, suspended bool) Inputs {
	held := make([]input, 0, len(ids)+len(in.held))
	for _, id := range ids {
		if len(id) == 0 {
			return Inputs{}
		}
		held = append(held, input{id: bytes.Clone(id), suspended: suspended})
	}
	held = append(held, in.held...)
	// Stable, and CompactFunc keeps the first of two equal ids: the one of this
	// call.
	slices.SortStableFunc(held, func(a, b input) int { return bytes.Compare(a.id, b.id) })
	held = slices.CompactFunc(held, func(a, b input) bool { return bytes.Equal(a.id, b.id) })
	return Inputs{answer: offered, held: held}
}

// Answered reports whether the value was built by Held, NoneHeld or NotOffered
// and no fault made it unanswered since.
func (in Inputs) Answered() bool { return in.answer != unanswered }

// Any reports whether the subject holds a credential of this kind, suspended
// ones included.
func (in Inputs) Any() bool { return len(in.held) > 0 }

// Contains reports whether the credential named id is held and not suspended.
func (in Inputs) Contains(id []byte) bool {
	i, ok := slices.BinarySearchFunc(in.held, id, func(e input, id []byte) int {
		return bytes.Compare(e.id, id)
	})
	return ok && !in.held[i].suspended
}

// IDs returns every id, suspended ones included, sorted by [bytes.Compare] and
// unique. It is empty for NoneHeld and NotOffered alike, so an application that
// starts to offer a kind changes nothing for a subject without one. The ids are
// copies.
func (in Inputs) IDs() [][]byte {
	ids := make([][]byte, len(in.held))
	for i, e := range in.held {
		ids[i] = bytes.Clone(e.id)
	}
	return ids
}

// CredentialState is everything that can sign a subject in, at one instant. The
// application answers it; the package comment states the contract. The zero
// value is incomplete and refuses.
type CredentialState struct {
	// Epoch is required. It rises by one with every credential change and never
	// falls. Zero is unanswered.
	Epoch     uint64
	Password  Inputs
	Passkeys  Inputs
	TOTP      Inputs
	Recovery  Inputs
	Federated Inputs
	Other     Inputs
}

// Complete reports whether every kind is answered and Epoch is not zero.
func (s CredentialState) Complete() bool {
	return s.Epoch != 0 &&
		s.Password.Answered() &&
		s.Passkeys.Answered() &&
		s.TOTP.Answered() &&
		s.Recovery.Answered() &&
		s.Federated.Answered() &&
		s.Other.Answered()
}

// Of returns the answer for kind k. NoInput and undefined kinds are unanswered.
func (s CredentialState) Of(k InputKind) Inputs {
	switch k {
	case PasswordInput:
		return s.Password
	case PasskeyInput:
		return s.Passkeys
	case TOTPInput:
		return s.TOTP
	case RecoveryInput:
		return s.Recovery
	case FederatedInput:
		return s.Federated
	case OtherInput:
		return s.Other
	default:
		return Inputs{}
	}
}

// Floor is the least a sign-in of this subject must reach: Unmeetable while the
// state is incomplete, MultiFactor when a TOTP secret or a passkey is held,
// suspended or not, and AnyFactor otherwise. Recovery codes, a federated link
// and an OtherInput credential do not raise it; an application that treats its
// own credential as a second factor raises the requirement itself.
func (s CredentialState) Floor() Requirement {
	switch {
	case !s.Complete():
		return Unmeetable
	case s.TOTP.Any() || s.Passkeys.Any():
		return MultiFactor
	default:
		return AnyFactor
	}
}

// PasswordVersion is the proof and input id of a password: its version v as 8
// big-endian bytes. The encoding is persisted and never changes. The version
// rises on every set, change, reset, invalidation and removal of the password,
// never on a rehash, and never restarts.
func PasswordVersion(v uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, v)
}

// Fingerprint is a keyed digest of a subject and its credential state. It is
// opaque outside the session package, which computes and verifies it. The empty
// value matches nothing. Never compare two with ==: a fingerprint names its
// key, so two of the same state differ after a key change, and two empty ones
// would be equal.
type Fingerprint string
