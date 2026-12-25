package httpmw

import (
	"reflect"
	"strconv"
	"strings"
)

// class is a set of characters.
type class [256]bool

const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var (
	tokenChars   = classOf(alphanumeric + "!#$%&'*+-.^_`|~") // RFC 9110, section 5.6.2
	cookieChars  = classOf(alphanumeric + "-_.")
	hostChars    = classOf(alphanumeric + "-_.")
	token68Chars = classOf(alphanumeric + "-._~+/") // RFC 9110, section 11.2, without the padding
)

func classOf(chars string) *class {
	var c class
	for i := range len(chars) {
		c[chars[i]] = true
	}
	return &c
}

// spells reports whether s has only characters of the class, at least one.
func (c *class) spells(s string) bool {
	for i := range len(s) {
		if !c[s[i]] {
			return false
		}
	}
	return s != ""
}

// validPort reports whether s is a port of 1 to 65535 without a leading zero.
// The length comes first: strconv copies what it refuses into its error.
func validPort(s string) bool {
	if len(s) > len("65535") || strings.HasPrefix(s, "0") {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

// isNil reports whether v is nil or holds a nil pointer, function, map, slice or
// channel.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch r := reflect.ValueOf(v); r.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return r.IsNil()
	default:
		return false
	}
}
