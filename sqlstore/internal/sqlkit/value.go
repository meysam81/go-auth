package sqlkit

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// maxKey is the longest subject or flow id a store holds, in bytes.
const maxKey = 255

var zeroInstant = time.Time{}.UnixMicro()

// Instant encodes t as Unix microseconds. It rounds towards the past, so an
// expiry is early and never late. It refuses the zero time, judged after the
// rounding, and an instant whose microseconds an int64 cannot hold: wrapped
// around, a now lies so far in the past that nothing has expired.
func Instant(t time.Time) (int64, error) {
	v := t.UnixMicro()
	switch {
	case v == zeroInstant:
		return 0, errors.New("zero instant")
	case time.UnixMicro(v).Unix() != t.Unix():
		return 0, errors.New("instant out of range")
	}
	return v, nil
}

// OptionalInstant encodes t as [Instant] does, and the zero time as NULL.
func OptionalInstant(t time.Time) (sql.NullInt64, error) {
	if t.UnixMicro() == zeroInstant {
		return sql.NullInt64{}, nil
	}
	v, err := Instant(t)
	if err != nil {
		return sql.NullInt64{}, err
	}
	return sql.NullInt64{Int64: v, Valid: true}, nil
}

// Time decodes what [Instant] encoded, in UTC.
func Time(v int64) time.Time { return time.UnixMicro(v).UTC() }

// OptionalTime decodes what [OptionalInstant] encoded, in UTC.
func OptionalTime(v sql.Null[Integer]) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return Time(int64(v.V))
}

// Bool encodes b as 0 or 1.
func Bool(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// ReadBool decodes what [Bool] encoded. Any other number is a store fault, and
// never true.
func ReadBool(v Integer) (bool, error) {
	if v != 0 && v != 1 {
		return false, fmt.Errorf("%d where 0 or 1 is stored", v)
	}
	return v == 1, nil
}

// Number encodes v, and refuses one above 2^63-1, the most a BIGINT holds: wrapped
// around, it would be negative. Scan it back into an [Integer] and decode that with
// [ReadNumber].
func Number(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, errors.New("number above 2^63-1")
	}
	return int64(v), nil
}

// Strings encodes list as a JSON array of strings, nil and none alike as [], never as
// null. A text that is not valid UTF-8 is refused under name, which says what one
// element is: encoding/json would store another text. A NUL byte is escaped, so a text
// column holds it.
func Strings[S ~string](name string, list []S) (string, error) {
	for _, s := range list {
		if !utf8.ValidString(string(s)) {
			return "", errors.New(name + " is not valid UTF-8")
		}
	}
	if list == nil {
		list = []S{}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return string(b), nil
}

// ReadStrings decodes what [Strings] encoded, an empty list as nil. It accepts one
// array of strings and nothing else. encoding/json takes a null for an empty string,
// hence the pointers, and puts U+FFFD in the place of what is not UTF-8 or is half of a
// surrogate pair: both are refused, or two stored texts would read as one.
func ReadStrings[S ~string](text string) ([]S, error) {
	if !utf8.ValidString(text) {
		return nil, errors.New("a stored list is not valid UTF-8")
	}
	var stored []*S
	if err := json.Unmarshal([]byte(text), &stored); err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, errors.New("null where a list is stored")
	}
	if halfPair(text) {
		return nil, errors.New("half of a surrogate pair in a stored list")
	}
	var list []S
	for _, s := range stored {
		if s == nil {
			return nil, errors.New("a null in the list")
		}
		list = append(list, *s)
	}
	return list, nil
}

// halfPair reports whether text, which is JSON, escapes one half of a surrogate pair
// without the other half right behind it.
func halfPair(text string) bool {
	for {
		i := strings.IndexByte(text, '\\')
		if i < 0 {
			return false
		}
		text = text[i:]
		r, ok := escaped(text)
		if !ok {
			text = text[2:] // also over an escaped backslash
			continue
		}
		text = text[6:]
		if !utf16.IsSurrogate(r) {
			continue
		}
		second, _ := escaped(text)
		if utf16.DecodeRune(r, second) == utf8.RuneError {
			return true
		}
		text = text[6:]
	}
}

// escaped returns the UTF-16 unit that text, which is a rest of JSON, begins with an
// escape for.
func escaped(text string) (rune, bool) {
	if !strings.HasPrefix(text, `\u`) {
		return 0, false
	}
	unit, err := strconv.ParseUint(text[2:6], 16, 16)
	return rune(unit), err == nil
}

// CheckText refuses, under name, a text that PostgreSQL cannot hold: one that is
// not valid UTF-8 or holds a NUL byte. SQLite holds both, so one rule for both
// keeps a database movable.
func CheckText(name, s string) error {
	switch {
	case !utf8.ValidString(s):
		return errors.New(name + " is not valid UTF-8")
	case strings.ContainsRune(s, 0):
		return errors.New(name + " holds a NUL byte")
	}
	return nil
}

// CheckKey refuses, under name, what [CheckText] refuses, and a text that is
// empty or longer than 255 bytes.
func CheckKey(name, s string) error {
	switch {
	case s == "":
		return errors.New("empty " + name)
	case len(s) > maxKey:
		return errors.New(name + " longer than 255 bytes")
	}
	return CheckText(name, s)
}
