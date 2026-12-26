package token_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/token"
)

// The attack: a caller commits on audit.ErrNotRecorded, because a revocation
// that matches it stands, while the store revoked nothing and the links still
// work (CWE-636). A store that keeps a journal of its own may answer with that
// very error.
func TestStoreFailure_IsNeverAnUnrecordedEvent_CWE636(t *testing.T) {
	t.Parallel()
	down := fmt.Errorf("the journal: %w", audit.ErrNotRecorded)
	for name, method := range storeMethod {
		s := newScene(t, token.RevokeOlder)
		tok := issue(t, s.m, s.st, subject)
		s.st.answers = map[string]answer{method: {err: down}}
		err := methods(tok)[name](t, s.m, s.st, now)
		if err == nil || errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("%s over a failing %s: error = %v, want one that does not say the event was lost", name, method, err)
		}
	}
}
