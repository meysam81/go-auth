package webauthn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// refuseKeyMaterial refuses a response whose clientExtensionResults carries
// key material: a prf object whose results is not null, or an hmacGetSecret
// that is not null. A client may keep that output as an encryption key of its
// own, so a server must never receive it; every Finish refuses it, whatever
// go-webauthn's unsolicited-output policy would decide. Names match
// case-insensitively, as encoding/json binds them, and every occurrence of a
// duplicated name counts, so neither a spelling nor a duplicate the decoder
// merges or overwrites hides the output. A prf without results is left to the
// policy.
//
// The response must be exactly one JSON object: bytes the guard cannot read
// as one are refused too, never answered "no key material".
func refuseKeyMaterial(response []byte) error {
	found, err := carriesKeyMaterial(response)
	switch {
	case err != nil:
		return fail(ErrInvalidCredentials, "unreadable response", err)
	case found:
		return fail(ErrInvalidCredentials, "response carries key material (prf or hmac-secret output)", nil)
	}
	return nil
}

// carriesKeyMaterial reports whether any member of response named
// clientExtensionResults holds key material.
func carriesKeyMaterial(response []byte) (bool, error) {
	if !json.Valid(response) {
		return false, errors.New("not one JSON value")
	}
	return anyMember(response, func(name string, value json.RawMessage) (bool, error) {
		if !strings.EqualFold(name, "clientExtensionResults") || !isObject(value) {
			return false, nil // null, or a value go-webauthn refuses to decode
		}
		return anyMember(value, isKeyMaterial)
	})
}

// isKeyMaterial reports whether one client extension output is key material:
// an hmacGetSecret that is not null, or a prf object with a results that is
// not null.
func isKeyMaterial(name string, value json.RawMessage) (bool, error) {
	switch {
	case strings.EqualFold(name, "hmacGetSecret"):
		return !isNull(value), nil
	case strings.EqualFold(name, "prf") && isObject(value):
		return anyMember(value, func(name string, value json.RawMessage) (bool, error) {
			return strings.EqualFold(name, "results") && !isNull(value), nil
		})
	}
	return false, nil
}

// anyMember reports whether found holds for any member of object, a JSON
// object, visiting the members in order with every duplicated name kept and
// every name decoded, escapes included. Anything but one whole object is an
// error.
func anyMember(object []byte, found func(name string, value json.RawMessage) (bool, error)) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(object))
	if err := expectDelim(dec, '{'); err != nil {
		return false, err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return false, err
		}
		name, ok := tok.(string)
		if !ok {
			return false, fmt.Errorf("member name %v is not a string", tok)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return false, err
		}
		if hit, err := found(name, value); hit || err != nil {
			return hit, err
		}
	}
	return false, expectDelim(dec, '}')
}

// expectDelim reads the next token and fails unless it is want. A truncated
// input is an error here, even where the decoder reports it as io.EOF.
func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("found %v where %v belongs", tok, want)
	}
	return nil
}

// isObject reports whether value, one JSON value, is an object.
func isObject(value json.RawMessage) bool {
	v := bytes.TrimLeft(value, jsonSpace)
	return len(v) > 0 && v[0] == '{'
}

// isNull reports whether value, one JSON value, is null. An empty value is
// what a decoder may leave for null.
func isNull(value json.RawMessage) bool {
	v := bytes.Trim(value, jsonSpace)
	return len(v) == 0 || bytes.Equal(v, []byte("null"))
}

const jsonSpace = " \t\r\n"
