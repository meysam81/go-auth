package oidcrp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxMembers = 1024  // of an object, and entries of an array
	maxDepth   = 10000 // where encoding/json stops
	maxSubject = 255
	maxAddress = 254
	// maxDate is the last second of the year 9999.
	maxDate = 253402300799
)

var errObject = errors.New("not one JSON object with distinct names in UTF-8")

// bounded reports whether no object and no array in b, at any depth, has more than
// maxMembers entries. It runs before a decoder, here or in a library, sees b: what a
// provider writes in three bytes can cost hundreds of times as much once it is
// decoded, and neither go-oidc nor go-jose counts. It goes by place and not by name,
// because encoding/json gives a member called AUD to a field called aud.
//
// It counts the commas of each open bracket and judges nothing else: b that is no
// JSON is left to the decoder, which refuses it.
func bounded(b []byte) bool {
	var commas []int // of each bracket that is open
	text, escaped := false, false
	for _, c := range b {
		switch {
		case escaped:
			escaped = false
		case text:
			text, escaped = c != '"', c == '\\'
		case c == '"':
			text = true
		case c == '{' || c == '[':
			if len(commas) == maxDepth {
				return false
			}
			commas = append(commas, 0)
		case c == '}' || c == ']':
			commas = commas[:max(len(commas)-1, 0)]
		case c == ',':
			if len(commas) == 0 {
				return false
			}
			last := len(commas) - 1
			commas[last]++
			if commas[last] == maxMembers {
				return false
			}
		}
	}
	return true
}

// members reads one JSON object by exact name, if it is bounded.
func members(b []byte) (map[string]json.RawMessage, error) {
	if !bounded(b) {
		return nil, errObject
	}
	return fields(b)
}

// fields reads one JSON object by exact name. What is inside a member may be over the
// bound.
//
// It reads names one by one, because a decode into a map or a struct keeps the
// last of two equal names, ignores case and takes null for an object. It refuses
// invalid UTF-8 first: encoding/json reads each such byte as U+FFFD, which makes
// two different names, or two different subjects, one. It refuses an object of
// more than maxMembers without reading the rest.
func fields(b []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(b) {
		return nil, errObject
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil, errObject
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		if len(out) == maxMembers {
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

// array reads an array. Neither null nor an absent member is one. It refuses an array
// of more than maxMembers without reading the rest. What is inside an entry may be
// over the bound.
func array(raw json.RawMessage) ([]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if open, err := d.Token(); err != nil || open != json.Delim('[') {
		return nil, false
	}
	var out []json.RawMessage
	for d.More() {
		var entry json.RawMessage
		if len(out) == maxMembers || d.Decode(&entry) != nil {
			return nil, false
		}
		out = append(out, entry)
	}
	if _, err := d.Token(); err != nil {
		return nil, false
	}
	_, err := d.Token()
	return out, errors.Is(err, io.EOF)
}

// texts reads an array of strings.
func texts(raw json.RawMessage) ([]string, bool) {
	entries, ok := array(raw)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		s, ok := text(entry)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// numericDate reads a JSON number above 0 and before the year 10000. A fraction
// is kept (RFC 7519 section 2): dropping it would move nbf earlier. The range is
// checked on the float, so an exponent costs nothing.
func numericDate(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return time.Time{}, false
	}
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || f <= 0 || f > maxDate {
		return time.Time{}, false
	}
	whole, fraction := math.Modf(f)
	return time.Unix(int64(whole), int64(fraction*float64(time.Second))), true
}

// address reports whether s is one @ with both parts, at most 254 bytes and
// without a space or control character. The application normalizes it.
func address(s string) bool {
	local, domain, found := strings.Cut(s, "@")
	return found && local != "" && domain != "" && !strings.Contains(domain, "@") &&
		len(s) <= maxAddress && !strings.ContainsFunc(s, spaceOrControl)
}

// printableSubject reports whether s may name an account: at most 255 bytes,
// printable and not blank. U+FFFD is refused: encoding/json reads half of a
// surrogate pair as it, which would make two subjects one.
func printableSubject(s string) bool {
	return len(s) <= maxSubject && strings.TrimSpace(s) != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r) || r == utf8.RuneError
	})
}
