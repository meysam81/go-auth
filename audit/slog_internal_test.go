package audit

import "testing"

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
