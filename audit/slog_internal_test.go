package audit

import (
	"bytes"
	"log/slog"
	"testing"
)

// unreviewed is a test-only event with a field of a type no event may have.
type unreviewed struct{ Detail []byte }

func (unreviewed) Kind() Kind    { return "unreviewed" }
func (unreviewed) Refusal() bool { return false }
func (unreviewed) sealed()       {}

// A field type nobody reviewed is refused, not skipped and not written
// (CWE-532).
func TestFieldAttrs_RefusesUnreviewedFieldType(t *testing.T) {
	t.Parallel()
	attrs, err := fieldAttrs(unreviewed{Detail: []byte("x")})
	if err == nil || attrs != nil {
		t.Errorf("fieldAttrs = %v, %v; want nil and an error", attrs, err)
	}
}

// The refusal fails the call: the event is not written without the field.
func TestSlog_UnreviewedFieldTypeFailsLog(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	s, err := NewSlog(slog.New(slog.NewJSONHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Log(t.Context(), unreviewed{Detail: []byte("x")}); err == nil || out.Len() != 0 {
		t.Errorf("Log = %v and wrote %q, want an error and nothing", err, out.String())
	}
}
