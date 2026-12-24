package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/meysam81/go-auth/v2/amr"
)

// Slog adapts a *slog.Logger. It counts the events the handler's level dropped.
//
// The record's message is the event's kind, and so is its attribute "event".
// Each non-empty field follows under its snake_case name, "methods" as a
// []string; booleans and integers are always written. These names are part of
// the contract: alerting is built on them.
//
// An event whose Refusal method reports true is written at [slog.LevelWarn], any
// other at [slog.LevelInfo]. The zero Slog records nothing and fails every Log;
// build one with [NewSlog].
type Slog struct {
	handler slog.Handler
	dropped atomic.Uint64
}

// NewSlog refuses a nil logger and a logger whose handler is not enabled at
// slog.LevelInfo.
func NewSlog(l *slog.Logger) (*Slog, error) {
	if l == nil || l.Handler() == nil {
		return nil, errors.New("audit: NewSlog needs a *slog.Logger with a handler")
	}
	h := l.Handler()
	if !h.Enabled(context.Background(), slog.LevelInfo) {
		return nil, errors.New("audit: the slog handler is not enabled at info and would drop events")
	}
	return &Slog{handler: h}, nil
}

// Log hands e to the handler and returns the handler's error. When the handler
// is not enabled at the event's level, the event is dropped, counted, and Log
// returns nil.
//
// A nil event, a pointer, or a type that is not one of this package's structs is
// an error whatever the level: it is a programming error, not a dropped event.
func (s *Slog) Log(ctx context.Context, e Event) error {
	if s.handler == nil {
		return errors.New("audit: the zero Slog records nothing; use NewSlog")
	}
	if t := reflect.TypeOf(e); t == nil || t.PkgPath() != reflect.TypeFor[Slog]().PkgPath() {
		return fmt.Errorf("audit: %v is not an event of this package, passed by value", t)
	}
	level := slog.LevelInfo
	if e.Refusal() {
		level = slog.LevelWarn
	}
	if !s.handler.Enabled(ctx, level) {
		s.dropped.Add(1)
		return nil
	}
	fields, err := fieldAttrs(e)
	if err != nil {
		return err
	}
	kind := string(e.Kind())
	// The handler is called directly: slog.Logger discards its error.
	r := slog.NewRecord(time.Now(), level, kind, 0)
	r.AddAttrs(slog.String("event", kind))
	r.AddAttrs(fields...)
	return s.handler.Handle(ctx, r)
}

// Dropped is the number of events dropped since construction.
func (s *Slog) Dropped() uint64 { return s.dropped.Load() }

// fieldAttrs returns the fields of e, a struct of this package, to write, in
// declaration order. A test keeps their types to the ones named here.
func fieldAttrs(e Event) ([]slog.Attr, error) {
	v := reflect.ValueOf(e)
	t := v.Type()
	attrs := make([]slog.Attr, 0, t.NumField())
	for i := range t.NumField() {
		name := snakeCase(t.Field(i).Name)
		switch f := v.Field(i).Interface().(type) {
		case string:
			if f != "" {
				attrs = append(attrs, slog.String(name, f))
			}
		case Reason:
			if f != NoReason {
				attrs = append(attrs, slog.String(name, string(f)))
			}
		case []amr.Method:
			if len(f) > 0 {
				attrs = append(attrs, slog.Any(name, methodNames(f)))
			}
		case bool:
			attrs = append(attrs, slog.Bool(name, f))
		case int:
			attrs = append(attrs, slog.Int(name, f))
		case uint64:
			attrs = append(attrs, slog.Uint64(name, f))
		default:
			return nil, fmt.Errorf("audit: field %s of %s has an unsupported type", name, t)
		}
	}
	return attrs, nil
}

// methodNames copies, so that a handler which keeps the record does not share
// the event's slice.
func methodNames(methods []amr.Method) []string {
	names := make([]string, len(methods))
	for i, m := range methods {
		names[i] = string(m)
	}
	return names
}

// snakeCase turns a field name such as CredentialRef into credential_ref. No
// field name holds an acronym.
func snakeCase(name string) string {
	var b strings.Builder
	for i, r := range name {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}
