package sqlkit

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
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
func OptionalTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return Time(v.Int64)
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
func ReadBool(v int64) (bool, error) {
	if v != 0 && v != 1 {
		return false, fmt.Errorf("%d where 0 or 1 is stored", v)
	}
	return v == 1, nil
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
