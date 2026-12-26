package attempt_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
)

// A broken store does not read as a broken sink (audit, rule 2 of its package
// documentation). A store that keeps a journal of its own may answer with that
// very error, and the call did not do what was asked.
func TestStoreError_IsNeverAnUnrecordedEvent_CWE636(t *testing.T) {
	t.Parallel()
	down := fmt.Errorf("the journal: %w", audit.ErrNotRecorded)
	r := newGuardRig(t)
	r.store.forget()
	r.store.fail = failCall(0, down)
	err := r.Lift(t.Context(), r.store, r.store, who, six)
	if err == nil || errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("Lift over a failing store: error = %v, want one that does not say the event was lost", err)
	}
}
