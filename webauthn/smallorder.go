package webauthn

import (
	"bytes"
	"slices"
)

// smallOrderPoints are the encodings, sign bit clear, of the points of the
// Ed25519 curve whose order divides 8. The last two spell 0 and 1 a second time.
// Package jwtx refuses the same ones; a test holds the two lists together.
var smallOrderPoints = [][]byte{
	{31: 0},
	{0: 1, 31: 0},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	nearPrime(0xec),
	nearPrime(0xed),
	nearPrime(0xee),
}

// nearPrime encodes a number next to the prime 2^255 - 19, whose lowest byte is
// 0xed.
func nearPrime(lowest byte) []byte {
	p := bytes.Repeat([]byte{0xff}, 32)
	p[0], p[31] = lowest, 0x7f
	return p
}

// smallOrder reports whether x is the public key of a pair without a private
// one: under a point of small order a signature of public values verifies for
// every message or for one in a few, and ed25519.Verify accepts such a key.
// Zeroed bytes are one.
func smallOrder(x []byte) bool {
	if len(x) != 32 {
		return false // no Ed25519 key, which go-webauthn refuses
	}
	bare := bytes.Clone(x)
	bare[31] &= 0x7f
	return slices.ContainsFunc(smallOrderPoints, func(p []byte) bool { return bytes.Equal(p, bare) })
}
