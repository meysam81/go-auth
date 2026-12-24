package audit

import (
	"context"
	"errors"
	"fmt"
	"reflect"
)

// ErrNotRecorded marks an error caused by an event that could not be recorded.
// It is not a verification sentinel. It is joined to the one sentinel of a
// refusal and to no other; an error that matches only ErrNotRecorded is an
// infrastructure failure.
var ErrNotRecorded = errors.New("audit: event not recorded")

// Logger records an event. It is safe for concurrent use. An error fails the
// call that emitted the event.
type Logger interface {
	// Log records e. ctx carries the caller's values, the request facts among
	// them, and no cancellation and no deadline: the logger sets its own.
	Log(ctx context.Context, e Event) error
}

type discard struct{}

func (discard) Log(context.Context, Event) error { return nil }

// Discard returns the logger that records nothing and never fails.
func Discard() Logger { return discard{} }

// Require refuses a nil Logger, a typed nil included. Every constructor that
// emits calls it.
func Require(l Logger) error {
	if l == nil {
		return errors.New("audit: a Logger is required; pass Discard() to record nothing")
	}
	switch v := reflect.ValueOf(l); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		if v.IsNil() {
			return fmt.Errorf("audit: the Logger is a nil %T", l)
		}
	default:
	}
	return nil
}

// Record is how every emitter of this module logs. It calls l.Log with
// context.WithoutCancel(ctx) and reports a failure as ErrNotRecorded.
//
// The logger's own error is kept as text only, so that nothing it wraps, a
// verification sentinel least of all, matches. l must have passed [Require].
func Record(ctx context.Context, l Logger, e Event) error {
	if err := l.Log(context.WithoutCancel(ctx), e); err != nil {
		return fmt.Errorf("%w: %s", ErrNotRecorded, err.Error())
	}
	return nil
}
