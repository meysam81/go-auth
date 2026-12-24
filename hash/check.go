package hash

import (
	"context"
	"reflect"
)

// Blocklist answers whether a password is one the application refuses.
type Blocklist interface {
	// Blocked is asked when a password is set, never at sign-in. words holds
	// words of this account. It must not keep or log password.
	Blocked(ctx context.Context, password []byte, words []string) (bool, error)
}

type noBlocklist struct{}

func (noBlocklist) Blocked(context.Context, []byte, []string) (bool, error) { return false, nil }

// NoBlocklist declares, by name, that no password is refused by list.
func NoBlocklist() Blocklist { return noBlocklist{} }

// missing reports whether l is nil, a typed nil included: a list that was never
// loaded refuses nothing.
func missing(l Blocklist) bool {
	if l == nil {
		return true
	}
	switch v := reflect.ValueOf(l); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
