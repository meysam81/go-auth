package jwtx

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxTokenSize is the longest token an issuer writes and a verifier reads.
const maxTokenSize = 8192

// strict refuses padding and nonzero trailing bits, but skips CR and LF.
var strict = base64.RawURLEncoding.Strict()

// compact is a token in its three parts, decoded but not trusted.
type compact struct {
	header, payload, signature []byte
	input                      []byte // the bytes the signature covers
}

// split reads the compact form. One byte string has one spelling.
func split(token string) (compact, error) {
	if len(token) > maxTokenSize {
		return compact{}, fail("size")
	}
	segments := strings.SplitN(token, ".", 4)
	if len(segments) != 3 || segments[0] == "" || segments[1] == "" || segments[2] == "" {
		return compact{}, fail("segments")
	}
	var parts [3][]byte
	for i, segment := range segments {
		if strings.ContainsFunc(segment, notBase64URL) {
			return compact{}, fail("alphabet")
		}
		part, err := strict.DecodeString(segment)
		if err != nil {
			return compact{}, fail("encoding")
		}
		parts[i] = part
	}
	return compact{
		header: parts[0], payload: parts[1], signature: parts[2],
		input: []byte(token[:strings.LastIndexByte(token, '.')]),
	}, nil
}

func notBase64URL(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

var errObject = errors.New("not one JSON object with distinct names in UTF-8")

// members reads one JSON object by exact name.
//
// It reads names one by one, because a decode into a map or a struct keeps the
// last of two equal names, ignores case and takes null for an object. It refuses
// invalid UTF-8 first: encoding/json reads each such byte as U+FFFD, which makes
// two different names, or two different subjects, one.
//
// It refuses an object of more than most members without reading the rest: the
// reader costs an allocation or more per member, and nobody has signed a header.
func members(b []byte, most int) (map[string]json.RawMessage, error) {
	if !utf8.Valid(b) {
		return nil, errObject
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, errObject
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		if len(out) == most {
			return nil, errObject
		}
		var value json.RawMessage
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || d.Decode(&value) != nil {
			return nil, errObject
		}
		if _, repeated := out[name]; repeated {
			return nil, errObject
		}
		out[name] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, errObject
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errObject
	}
	return out, nil
}

// text reads a string. Neither null nor an absent member is one.
func text(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err == nil
}

// integer reads an integer literal that fits an int64: no fraction, no
// exponent, no string.
func integer(raw json.RawMessage) (int64, bool) {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, err == nil
}
