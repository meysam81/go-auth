package keyring

import (
	"crypto/hmac"
	"crypto/sha256"
	"slices"
)

const (
	formatVersion = 0x01
	headerSize    = 2 // version and length of the key id
	tagSize       = sha256.Size
)

// header starts a persisted value under the key id, with room for size bytes
// behind it.
func header(id string, size int) []byte {
	out := make([]byte, 0, headerSize+len(id)+size)
	out = append(out, formatVersion, byte(len(id)))
	return append(out, id...)
}

// parse splits a persisted value into its key id and the bytes behind it. It is
// false for another version and for a key id outside its grammar.
func parse(b []byte) (id string, rest []byte, ok bool) {
	if len(b) < headerSize || b[0] != formatVersion {
		return "", nil, false
	}
	end := headerSize + int(b[1])
	if len(b) < end {
		return "", nil, false
	}
	id = string(b[headerSize:end])
	if !validID(id) {
		return "", nil, false
	}
	return id, b[end:], true
}

// Digest is version, key id and HMAC-SHA-256 tag in one value.
//
// A nil or malformed Digest equals nothing, itself included, so an empty column
// never matches an empty value.
type Digest []byte

func (d Digest) split() (id string, tag []byte, ok bool) {
	id, tag, ok = parse(d)
	if !ok || len(tag) != tagSize {
		return "", nil, false
	}
	return id, slices.Clip(tag), true
}

// KeyID returns the key that made d, false when d is not a well-formed digest.
func (d Digest) KeyID() (string, bool) {
	id, _, ok := d.split()
	return id, ok
}

// Tag returns the raw 32-byte MAC, nil when d is not a well-formed digest.
func (d Digest) Tag() []byte {
	_, tag, _ := d.split()
	return tag
}

// Equal compares in constant time. It is false unless both are well-formed digests.
func (d Digest) Equal(o Digest) bool {
	_, _, ok := d.split()
	_, _, other := o.split()
	return ok && other && hmac.Equal(d, o)
}

func (k *masterKey) mac(p Purpose, msg []byte) ([]byte, error) {
	subkey, err := k.subkey("mac", p)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, subkey)
	mac.Write(msg)
	return mac.Sum(nil), nil
}

func (k *masterKey) digest(p Purpose, msg []byte) (Digest, error) {
	tag, err := k.mac(p, msg)
	if err != nil {
		return nil, err
	}
	return append(header(k.id, tagSize), tag...), nil
}

// Digest computes the digest of msg under the active key.
func (r *Ring) Digest(p Purpose, msg []byte) (Digest, error) {
	state, err := r.ready(p)
	if err != nil {
		return nil, err
	}
	return state.keys[0].digest(p, msg)
}

// Candidates returns one digest of msg per key, the active one first, for
// looking up a row by the digest of a value that carries no key id.
func (r *Ring) Candidates(p Purpose, msg []byte) ([]Digest, error) {
	state, err := r.ready(p)
	if err != nil {
		return nil, err
	}
	out := make([]Digest, 0, len(state.keys))
	for i := range state.keys {
		d, err := state.keys[i].digest(p, msg)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Verify reports whether d is the digest of msg under the key d names.
func (r *Ring) Verify(p Purpose, msg []byte, d Digest) bool {
	id, tag, ok := d.split()
	return ok && r.VerifyTag(p, id, msg, tag)
}

// VerifyTag checks a raw tag under a named key, for a format that carries the
// key id itself.
func (r *Ring) VerifyTag(p Purpose, keyID string, msg, tag []byte) bool {
	state, err := r.ready(p)
	if err != nil {
		return false
	}
	k := state.find(keyID)
	if k == nil {
		return false
	}
	want, err := k.mac(p, msg)
	return err == nil && hmac.Equal(want, tag)
}
