package verdicts

import (
	"errors"
	"slices"
	"testing"
)

// These tests use lists of their own: what they put into the list of the module would
// stay there.

func panics(t *testing.T, why string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: no panic", why)
		}
	}()
	f()
}

func TestRegister_SameValueTwicePanics(t *testing.T) {
	t.Parallel()
	var r registry
	first, second := errors.New("one: refused"), errors.New("another: refused")
	if r.register(first) != first || r.register(second) != second { //nolint:errorlint // the value itself
		t.Fatal("Register returns another value than it was given")
	}
	// As the declaration of a second package would, that passes on the error of the first.
	alias := first
	panics(t, "the first one again", func() { _ = r.register(alias) }) //nolint:errcheck // it panics
	panics(t, "the last one again", func() { _ = r.register(second) }) //nolint:errcheck // it panics
	if !slices.Equal(r.sentinels, []error{first, second}) {
		t.Errorf("the list after the panics: %v", r.sentinels)
	}
}

func TestRegister_NilPanics(t *testing.T) {
	t.Parallel()
	var r registry
	panics(t, "nil", func() { _ = r.register(nil) }) //nolint:errcheck // it panics
	if len(r.sentinels) != 0 {
		t.Errorf("the list after the panic: %v", r.sentinels)
	}
}

func TestRegister_OneTextIsTwoSentinels(t *testing.T) {
	t.Parallel()
	var r registry
	one, other := r.register(errors.New("refused")), r.register(errors.New("refused"))
	if len(r.sentinels) != 2 || !r.is(one, one) || r.is(one, other) || r.is(errors.Join(one, other), one) {
		t.Error("two values with the same text are taken for one sentinel")
	}
}

// Without a sentinel in the list every error stays what it is.
func TestRegistry_Empty(t *testing.T) {
	t.Parallel()
	var r registry
	err := errors.New("gone")
	if r.outage(err) != err || !r.is(err, err) || r.is(nil, err) { //nolint:errorlint // the value itself
		t.Error("an empty list changes an error")
	}
}
