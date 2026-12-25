package webauthn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/meysam81/go-auth/v2/audit"
)

// refuseKeyMaterial refuses a response whose clientExtensionResults carries
// key material: a prf object whose results is not null, or an hmacGetSecret
// that is not null. A client may keep that output as an encryption key of its
// own, so a server must never receive it; every Finish refuses it, whatever
// go-webauthn's unsolicited-output policy would decide. Names are decoded,
// escapes included, and match under Unicode simple case folding
// (strings.EqualFold), the rule encoding/json uses to bind a name to a field;
// every occurrence of a duplicated name counts, so neither a spelling nor a
// duplicate the decoder merges or overwrites hides the output. Only the
// top-level clientExtensionResults member is read: go-webauthn reads extension
// outputs from nowhere else. A prf without results is left to the policy.
//
// A response that holds clientExtensionResults more than once is refused
// whatever the copies hold: go-webauthn keeps only the last copy, so an
// earlier one would hide its members from the unsolicited-output check, and
// no client sends two.
//
// The response must be exactly one JSON object: bytes the guard cannot read
// as one are refused too, never answered "no key material". An error names
// the kind of token it met, never the token, so no response byte reaches a
// log line.
func refuseKeyMaterial(response []byte) error {
	found, err := carriesKeyMaterial(response)
	switch {
	case errors.Is(err, errRepeatedOutputs):
		return fail(ErrInvalidCredentials, audit.ReasonInput, "response repeats clientExtensionResults", nil)
	case err != nil:
		return fail(ErrInvalidCredentials, audit.ReasonMalformed, "unreadable response", err)
	case found:
		return fail(ErrInvalidCredentials, audit.ReasonInput, "response carries key material (prf or hmac-secret output)", nil)
	}
	return nil
}

// errRepeatedOutputs is a response holding clientExtensionResults more than
// once.
var errRepeatedOutputs = errors.New("clientExtensionResults repeated")

// carriesKeyMaterial reports whether the one member of response named
// clientExtensionResults holds key material; a second such member is
// errRepeatedOutputs.
func carriesKeyMaterial(response []byte) (bool, error) {
	if !json.Valid(response) {
		return false, errors.New("not one JSON value")
	}
	seen := false
	return anyMember(response, func(name string, value json.RawMessage) (bool, error) {
		switch {
		case !strings.EqualFold(name, "clientExtensionResults"):
			return false, nil
		case seen:
			return false, errRepeatedOutputs
		}
		seen = true
		if !isObject(value) {
			return false, nil // a value that is not an object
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
			return false, fmt.Errorf("member name of type %T is not a string", tok)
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
// input is an error here, even where the decoder reports it as io.EOF. The
// error names the token's type, never its value, which is the client's.
func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("found a token of type %T where %v belongs", tok, want)
	}
	return nil
}

// isObject reports whether value, one JSON value, is an object.
func isObject(value json.RawMessage) bool {
	v := bytes.TrimLeft(value, jsonSpace)
	return len(v) > 0 && v[0] == '{'
}

// isNull reports whether value, one JSON value, is null. An empty value is
// not null, so it never answers "no key material".
func isNull(value json.RawMessage) bool {
	return bytes.Equal(bytes.Trim(value, jsonSpace), []byte("null"))
}

const jsonSpace = " \t\r\n"
