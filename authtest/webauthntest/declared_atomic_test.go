package webauthntest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// handleCheckedThenWritten is atomic per subject, and looks up the handle's
// holder in a step of its own, so two subjects can both end up with one handle.
type handleCheckedThenWritten struct{ *MemoryStore }

func (s handleCheckedThenWritten) Ensure(ctx context.Context, subject string, h []byte) ([]byte, error) {
	if owner, err := s.Subject(ctx, h); err == nil && owner != subject {
		return nil, store.ErrDuplicate
	}
	time.Sleep(20 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if have, ok := s.handles[subject]; ok {
		return bytes.Clone(have), nil
	}
	if s.handles == nil {
		s.handles, s.byHandle = make(map[string][]byte), make(map[string]string)
	}
	s.handles[subject], s.byHandle[string(h)] = bytes.Clone(h), subject
	return bytes.Clone(h), nil
}

// Attack: a harness names Ensure in Atomic although the handle check is a step of
// its own (CWE-367). Only many subjects racing for one handle show it.
func TestDeclaredAtomic_HandleCheckIsRaced(t *testing.T) {
	t.Parallel()
	n := 0
	mutant.Run(t, mutant.Mutant{Name: "HandleCheckDeclaredAtomic", Fails: "ConcurrentEnsure_OneSubjectPerHandle", Suite: Suite(Harness{
		New: func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
			m := NewMemoryStore()
			return m, handleCheckedThenWritten{m}
		},
		NewSubject: func(*testing.T) string { n++; return "subject-" + time.Duration(n).String() },
		Atomic:     []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"},
	})})
}
