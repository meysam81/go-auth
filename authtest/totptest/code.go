package totptest

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 fixes HMAC-SHA-1, whose strength does not rest on collision resistance
	"errors"
	"fmt"
	"strings"
	"time"
)

// alphabet is base32 (RFC 4648 section 6).
const alphabet = "ABCDEFGHIJKLM" + "NOPQRSTUVWXYZ" + "234567"

// Code returns the six digits an authenticator app shows at an instant for a
// base32 secret, which may be in either case and padded. It shares no code with
// the package it tests.
func Code(secret string, at time.Time) (string, error) {
	seconds := at.Unix()
	if seconds < 0 {
		return "", errors.New("totptest: code: the instant is before the Unix epoch")
	}
	key, err := unbase32(secret)
	if err != nil {
		return "", err
	}
	var message [8]byte
	step := seconds / 30
	for i := range message {
		message[7-i] = byte(step >> (8 * i))
	}
	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	var number uint32 // 2^31 does not fit the int of a 32-bit platform
	for _, b := range sum[sum[19]%16:][:4] {
		number = number<<8 | uint32(b)
	}
	return fmt.Sprintf("%06d", number%(1<<31)%1_000_000), nil
}

// unbase32 collects five bits per character and gives a byte for every eight.
// Bits left over are no part of the key.
func unbase32(s string) ([]byte, error) {
	var key []byte
	bits, held := 0, 0
	for i, r := range strings.TrimRight(s, "=") {
		if r >= 'a' && r <= 'z' {
			r += 'A' - 'a'
		}
		value := strings.IndexRune(alphabet, r)
		if value < 0 {
			return nil, fmt.Errorf("totptest: code: the secret is not base32 at byte %d", i)
		}
		bits, held = (bits<<5|value)&0xfff, held+5
		if held >= 8 {
			held -= 8
			key = append(key, byte(bits>>held))
		}
	}
	if len(key) == 0 {
		return nil, errors.New("totptest: code: the secret is empty")
	}
	return key, nil
}
