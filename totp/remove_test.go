package totp_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/totp"
)

func TestRemoveDeletesBothSlots(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	current := s.enrolled(t, subject, now)
	pending := s.enroll(t, subject, now)
	others := s.enrolled(t, "account-2", now)
	if err := s.m.Remove(t.Context(), s.st, subject, now); err != nil {
		t.Fatal(err)
	}
	if trace := s.st.trace(); trace != "Delete" {
		t.Errorf("store calls %q, want one Delete", trace)
	}
	s.wantEvents(t, "Remove", audit.TOTPRemoved{Subject: subject})
	s.forget()
	_, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, current, now), now)
	wantRefused(t, "a code of the removed secret", err, totp.ErrInvalidCode)
	_, err = s.m.Confirm(t.Context(), s.st, subject, codeAt(t, pending.Secret, now), now)
	wantRefused(t, "a code of the removed pending secret", err, totp.ErrInvalidCode)
	s.wantEvents(t, "codes of removed secrets", refusedAs(audit.ReasonUnknown), refusedAs(audit.ReasonUnknown))
	if _, err := s.m.Verify(t.Context(), s.st, "account-2", codeAt(t, others, now), now); err != nil {
		t.Errorf("another subject's secret: %v", err)
	}
	if err := s.m.Remove(t.Context(), s.st, "account-3", now); err != nil {
		t.Errorf("a subject with no secret: %v", err)
	}
}
