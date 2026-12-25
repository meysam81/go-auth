package totptest

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	var s MemoryStore
	if _, err := s.Current(t.Context(), "account"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Current on a zero store: error = %v, want store.ErrNotFound", err)
	}
	r := pendingRecord(t, "account", exact)
	if err := s.PutPending(t.Context(), r, exact); err != nil {
		t.Fatalf("PutPending on a zero store: %v", err)
	}
	got, err := s.Pending(t.Context(), "account", exact)
	if err != nil {
		t.Fatal(err)
	}
	if field := roundtrip.Diff(got, r); field != "" {
		t.Fatalf("the field %s differs", field)
	}
}

// The suite builds the record it expects of an Enable with the function this
// store promotes with, so the fields are written out here.
func TestMemoryStore_EnableKeepsCreatedAtAndDropsExpiry(t *testing.T) {
	t.Parallel()
	s := NewMemoryStore()
	r := pendingRecord(t, "account", exact)
	if err := s.PutPending(t.Context(), r, exact); err != nil {
		t.Fatal(err)
	}
	if _, counted, err := s.CountAttempt(t.Context(), r.Subject, r.ID, 5, exact); !counted || err != nil {
		t.Fatalf("CountAttempt = (%v, %v)", counted, err)
	}
	later, sealed := exact.Add(time.Minute), newSecret(t)
	if ok, err := s.Enable(t.Context(), r.Subject, r.ID, sealed, 7, later); !ok || err != nil {
		t.Fatalf("Enable = (%v, %v)", ok, err)
	}
	got, err := s.Current(t.Context(), r.Subject)
	if err != nil {
		t.Fatal(err)
	}
	want := totp.Record{
		Subject: "account", ID: r.ID, Secret: sealed, State: totp.Enabled, LastStep: 7,
		CreatedAt: exact, ConfirmedAt: later,
	}
	if field := roundtrip.Diff(got, want); field != "" {
		t.Errorf("the field %s differs", field)
	}
}

func TestMemoryStore_CopiesSecrets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := NewMemoryStore()
	r := pendingRecord(t, "account", exact)
	want := newSecret(t)
	steps := []struct {
		name  string
		write func(secret []byte) error
		read  func() (totp.Record, error)
	}{
		{"PutPending", func(secret []byte) error {
			r.Secret = secret
			return s.PutPending(ctx, r, exact)
		}, func() (totp.Record, error) { return s.Pending(ctx, "account", exact) }},
		{"Enable", func(secret []byte) error {
			_, err := s.Enable(ctx, "account", r.ID, secret, 1, exact)
			return err
		}, func() (totp.Record, error) { return s.Current(ctx, "account") }},
		{"Reseal", func(secret []byte) error {
			_, err := s.Reseal(ctx, "account", r.ID, want, secret, exact)
			return err
		}, func() (totp.Record, error) { return s.Current(ctx, "account") }},
		{"Insert", func(secret []byte) error {
			other := enabledRecord(t, "other", exact)
			other.Secret = secret
			return s.Insert(ctx, other, exact)
		}, func() (totp.Record, error) { return s.Current(ctx, "other") }},
	}
	for _, step := range steps {
		given := append([]byte(nil), want...)
		if err := step.write(given); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		given[0] ^= 0xff // the caller edits its own slice after the call
		for _, whose := range []string{"the caller's bytes", "the bytes of an earlier answer"} {
			got, err := step.read()
			if err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
			if string(got.Secret) != string(want) {
				t.Fatalf("after %s, editing %s changed what is stored", step.name, whose)
			}
			got.Secret[0] ^= 0xff
		}
	}
}

// CWE-178.
func TestMemoryStore_SubjectsCompareAsBytes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := NewMemoryStore()
	subjects := []string{"account", "Account", "account ", "account\u00e9", "accounte\u0301"}
	records := make(map[string]totp.Record, len(subjects))
	for _, subject := range subjects {
		records[subject] = enabledRecord(t, subject, exact)
		if err := s.Insert(ctx, records[subject], exact); err != nil {
			t.Fatalf("Insert for %+q: %v", subject, err)
		}
	}
	for _, subject := range subjects {
		got, err := s.Current(ctx, subject)
		if err != nil {
			t.Fatalf("Current of %+q: %v", subject, err)
		}
		if field := roundtrip.Diff(got, records[subject]); field != "" {
			t.Fatalf("Current of %+q: the field %s is another subject's", subject, field)
		}
	}
}
