package recovery_test

import (
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
)

func TestRemoveLeavesNoCode(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	mine, theirs := s.generated(t, subject), s.generated(t, other)
	s.forget()
	if err := s.m.Remove(t.Context(), s.st, subject, now); err != nil {
		t.Fatal(err)
	}
	if trace := s.st.trace(); trace != "Delete" {
		t.Errorf("store calls %q, want one Delete", trace)
	}
	s.wantEvents(t, "Remove", audit.RecoveryRemoved{Subject: subject})
	if _, err := s.st.Status(t.Context(), subject); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Status after Remove: %v, want store.ErrNotFound", err)
	}
	for _, code := range mine.Codes {
		s.refused(t, "a code of a removed sheet", subject, code.Reveal(), audit.ReasonUnknown)
	}
	if got := s.spend(t, "another subject's code", other, theirs.Codes[0].Reveal()); got.Remaining != count-1 {
		t.Errorf("another subject's sheet has %d codes left", got.Remaining)
	}
}

func TestRemove_WithoutASheet(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	if err := s.m.Remove(t.Context(), s.st, subject, now); err != nil {
		t.Error(err)
	}
	s.wantEvents(t, "Remove without a sheet", audit.RecoveryRemoved{Subject: subject})
}
