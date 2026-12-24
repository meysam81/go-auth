package hash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"unicode/utf8"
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

// minRunesFloor is the lowest MinRunes: what NIST SP 800-63B-4 3.1.1.2 allows
// for a password that is one of two factors.
const minRunesFloor = 8

// NewPassword is a password about to be set.
type NewPassword struct {
	Password []byte
	MinRunes int      // required, 8 to MaxBytes: the floor for this account
	Words    []string // words of this account, handed to the Blocklist
}

// Check refuses a password this policy will not store.
func (p *Policy) Check(ctx context.Context, np NewPassword) error {
	if err := p.usable(); err != nil {
		return err
	}
	if np.MinRunes < minRunesFloor || np.MinRunes > p.cfg.MaxBytes {
		return fmt.Errorf("hash: MinRunes is %d, want %d to %d", np.MinRunes, minRunesFloor, p.cfg.MaxBytes)
	}
	reason, err := p.judge(ctx, np)
	if err != nil {
		return err
	}
	if reason != RejectionUnset {
		return &RejectedError{Reason: reason, MinRunes: np.MinRunes, MaxBytes: p.cfg.MaxBytes}
	}
	return nil
}

// judge returns the first rule np breaks. The blocklist, which may be a service,
// is asked last.
func (p *Policy) judge(ctx context.Context, np NewPassword) (Rejection, error) {
	switch {
	case len(np.Password) > p.cfg.MaxBytes:
		return TooLong, nil
	case bytes.IndexByte(np.Password, 0) >= 0:
		return ContainsNUL, nil
	case utf8.RuneCount(np.Password) < np.MinRunes:
		return TooShort, nil
	}
	// Copies: a list that wipes or changes what it is given must not change what Hash hashes.
	blocked, err := p.cfg.Blocklist.Blocked(ctx, bytes.Clone(np.Password), slices.Clone(np.Words))
	if err != nil {
		return RejectionUnset, listFailure(err)
	}
	if blocked {
		return Blocklisted, nil
	}
	return RejectionUnset, nil
}

// listFailure is an infrastructure failure. One that itself matches a sentinel
// of this package is kept as text, so that an outage never reads as a refusal.
func listFailure(err error) error {
	for _, sentinel := range []error{ErrMismatch, ErrRejected, ErrUnsupported} {
		if errors.Is(err, sentinel) {
			// Sprint, unlike err.Error(), survives a nil pointer inside err.
			return errors.New("hash: the blocklist failed: " + fmt.Sprint(err))
		}
	}
	return fmt.Errorf("hash: the blocklist failed: %w", err)
}
