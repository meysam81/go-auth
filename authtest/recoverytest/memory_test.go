package recoverytest

import (
	"errors"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// memoryProbe is a probe of a memory store outside a suite.
func memoryProbe(t *testing.T, s *MemoryStore) probe {
	t.Helper()
	return harness().probe(t, s)
}

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	var m MemoryStore
	s := memoryProbe(t, &m)
	s.noStatus(t, "a zero store", "account")
	s.remove(t, "a zero store", "account")
	s.whole(t, "a zero store", s.stored(t, "account", 8))
}

// A caller that reuses its slice must not change what is stored.
func TestMemoryStore_CopiesDigests(t *testing.T) {
	t.Parallel()
	s := memoryProbe(t, NewMemoryStore())
	sheet := s.sheetOf(t, "account", 8)
	given := sheet
	given.Digests = make([]keyring.Digest, len(sheet.Digests))
	for i, d := range sheet.Digests {
		given.Digests[i] = slices.Clone(d)
	}
	s.replace(t, "a sheet", given)
	for _, d := range given.Digests[:4] {
		clear(d)
	}
	for i := range given.Digests[4:] {
		given.Digests[4+i] = nil
	}
	s.whole(t, "after the caller cleared its own", sheet)
}

func TestMemoryStore_SubjectsCompareAsBytes(t *testing.T) {
	t.Parallel()
	s := memoryProbe(t, NewMemoryStore())
	subjects := []string{"ann", "Ann", "ann ", " ann", "andré", "andre\u0301"}
	sheets := make([]recovery.Sheet, 0, len(subjects))
	for i, subject := range subjects {
		s.noStatus(t, subject, subject)
		sheets = append(sheets, s.stored(t, subject, 8+i))
	}
	for _, sheet := range sheets {
		s.whole(t, sheet.Subject, sheet)
	}
}

// The attack: an empty column and an empty value compare as equal.
func TestMemoryStore_MalformedDigestMatchesNothing(t *testing.T) {
	t.Parallel()
	s := memoryProbe(t, NewMemoryStore())
	sheet := s.sheetOf(t, "account", 8)
	good := sheet.Digests[7]
	malformed := []keyring.Digest{nil, {}, good[:1], good[:len(good)-1], append(slices.Clone(good), 0)}
	copy(sheet.Digests, malformed[1:]) // nil and the empty one are the same bytes, which a sheet names once
	s.replace(t, "a sheet that holds malformed digests", sheet)
	for _, d := range malformed {
		s.notFound(t, "a malformed digest", "account", d)
		s.notSpent(t, "a malformed digest", "account", d)
	}
	s.notFound(t, "no digest", "account")
	s.spend(t, "the well-formed one", sheet, 7, good)
}

func TestMemoryStore_KeepsTheInstantOfUse(t *testing.T) {
	t.Parallel()
	m := NewMemoryStore()
	s := memoryProbe(t, m)
	sheet := s.stored(t, "account", 8)
	if _, err := m.Spend(t.Context(), "account", sheet.Digests[3:4], past); err != nil {
		t.Fatal(err)
	}
	for i, c := range m.sheets["account"].codes {
		if used := i == 3; used != c.usedAt.Equal(past) || used == c.usedAt.IsZero() {
			t.Errorf("code %d was used at %v", i, c.usedAt)
		}
	}
	if _, err := m.Spend(t.Context(), "account", sheet.Digests[3:4], future); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the code again: %v", err)
	}
}
