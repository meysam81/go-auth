package sessiontest

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

func TestMemoryStore_HasEveryCapability(t *testing.T) {
	t.Parallel()
	var s session.Store = NewMemoryStore()
	want := everything()
	if got := capabilitiesOf(s); got != want {
		t.Fatalf("capabilities = %+v, want %+v", got, want)
	}
	if want.SharedTransaction {
		t.Fatal("the memory store has no transactions")
	}
}

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	ctx, id := t.Context(), roundtrip.ID(t, "id-")
	var empty MemoryStore
	if _, err := empty.Get(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Get: %v", err)
	}
	if _, _, err := empty.Lookup(ctx, []keyring.Digest{{1}}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Lookup: %v", err)
	}
	if ok, err := empty.Revoke(ctx, id, id, future); ok || err != nil {
		t.Errorf("Revoke = %v, %v", ok, err)
	}
	if n, err := empty.RevokeSubject(ctx, id, "", future); n != 0 || err != nil {
		t.Errorf("RevokeSubject = %d, %v", n, err)
	}
	if got, err := empty.Rotate(ctx, session.Rotation{Family: id}, future); got.Outcome != session.RotateRefused || err != nil {
		t.Errorf("Rotate = %v, %v", got.Outcome, err)
	}
	if err := empty.Touch(ctx, id, future); err != nil {
		t.Errorf("Touch: %v", err)
	}
	if err := empty.Purge(ctx, id, future); err != nil {
		t.Errorf("Purge: %v", err)
	}
	var fresh MemoryStore
	p := newProbe(t, &fresh, memoryHarness())
	p.unchanged(t, "a family in the zero store", p.live(t, future))
}

// A caller that edits its own slice, or one it was given, changes nothing.
func TestMemoryStore_DeepCopies(t *testing.T) {
	t.Parallel()
	m := NewMemoryStore()
	p := newProbe(t, m, memoryHarness())
	f := p.live(t, future)
	in, row := cloneRecord(f.rec), cloneRow(f.rows[0])
	in.Family, in.State = roundtrip.ID(t, "fam-"), session.StatePending
	row.Family, row.Digest, row.State, row.Successor = in.Family, p.digest(t), session.TokenPending, p.sealed(t)
	want := fam{rec: cloneRecord(in), rows: []session.TokenRow{cloneRow(row)}}
	if err := m.Create(p.ctx, in, row, future); err != nil {
		t.Fatal(err)
	}
	spoil := func(r session.Record, w session.TokenRow) {
		r.Methods[0] = "spoiled"
		r.Proofs[0].Kind = amr.NoInput
		r.Proofs[1].ID[0] ^= 1
		r.Attrs[0] ^= 1
		w.Digest[0] ^= 1
		w.Successor[0] ^= 1
	}
	spoil(in, row)
	p.unchanged(t, "after the caller edited what it passed", want)
	got, gotRow, err := m.Lookup(p.ctx, []keyring.Digest{want.rows[0].Digest})
	if err != nil {
		t.Fatal(err)
	}
	spoil(got, gotRow)
	p.unchanged(t, "after the caller edited what Lookup returned", want)
	if got, err = m.Get(p.ctx, want.rec.Family); err != nil {
		t.Fatal(err)
	}
	spoil(got, cloneRow(want.rows[0]))
	p.unchanged(t, "after the caller edited what Get returned", want)
}

// No database can hold these as text, so a store that accepts one behaves
// otherwise than the next.
func TestMemoryStore_UnstorableSubjectRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		why, subject string
		ok           bool
	}{
		{"empty", "", false},
		{"255 bytes", strings.Repeat("a", 255), true},
		{"256 bytes", strings.Repeat("a", 256), false},
		{"128 characters of 256 bytes", strings.Repeat("\u00e9", 128), false},
		{"invalid UTF-8", "a\xffb", false},
		{"a NUL byte", "a\x00b", false},
	} {
		t.Run(tc.why, func(t *testing.T) {
			t.Parallel()
			m := NewMemoryStore()
			p := newProbe(t, m, memoryHarness())
			f := p.build(t, future)
			f.rec.Subject = tc.subject
			calls := []struct {
				name string
				call func() error
			}{
				{"Create", func() error { return m.Create(p.ctx, f.rec, f.rows[0], future) }},
				{"Rekey", func() error { _, err := m.Rekey(p.ctx, p.rekeyOf(t, &f, future), future); return err }},
				{"Revoke", func() error { _, err := m.Revoke(p.ctx, tc.subject, f.rec.Family, future); return err }},
				{"RevokeSubject", func() error { _, err := m.RevokeSubject(p.ctx, tc.subject, "", future); return err }},
				{"List", func() error { _, err := m.List(p.ctx, tc.subject, future); return err }},
				{"Purge", func() error { return m.Purge(p.ctx, tc.subject, future) }},
			}
			for _, c := range calls {
				err := c.call()
				if (err == nil) != tc.ok {
					t.Errorf("%s: error = %v, want none %v", c.name, err, tc.ok)
				}
				if err != nil && slices.ContainsFunc(sentinels, func(s error) bool { return errors.Is(err, s) }) {
					t.Errorf("%s: %v matches a sentinel", c.name, err)
				}
			}
			if !tc.ok && len(m.families)+len(m.tokens)+len(m.purged) != 0 {
				t.Error("a refused call wrote something")
			}
		})
	}
}

func TestMemoryStore_ListIsOldestFirst(t *testing.T) {
	t.Parallel()
	m := NewMemoryStore()
	p := newProbe(t, m, memoryHarness())
	want := make([]string, 0, 8)
	for i := range cap(want) {
		f := p.live(t, future.Add(time.Duration(i)*time.Second))
		want = append(want, f.rec.Family)
	}
	got, err := m.List(p.ctx, p.subject, future.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for i := range got {
		if got[i].Family != want[i] {
			t.Fatalf("family %d is not the one created then", i)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%d families, want %d", len(got), len(want))
	}
}
