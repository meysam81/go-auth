package sqltest

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

// A clock carries nanoseconds and a zone; a column keeps neither.
func TestTimes_PrecisionAndZone(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("+05:45", 5*3600+45*60)
	at := func(hour int) time.Time { return time.Date(2026, 1, 2, hour, 4, 5, 123456789, zone) }
	check := func(t *testing.T, field string, got, in time.Time) {
		t.Helper()
		if want := in.Truncate(time.Microsecond); !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("%s = %v, want %v in UTC", field, got, want.UTC())
		}
	}
	each(t, func(t *testing.T, d db) {
		s, ctx := newStores(t, d.migrated(t, options{}).handle(t)), t.Context()
		if err := s.flows.Put(ctx, "flow", store.Flow{Kind: "k", ExpiresAt: at(2)}, at(1)); err != nil {
			t.Fatal(err)
		}
		f, err := s.flows.Take(ctx, "flow", "k", at(1))
		if err != nil {
			t.Fatal(err)
		}
		check(t, "ExpiresAt", f.ExpiresAt, at(2))

		a := arg{subject: "s", id: []byte{1}, at: at(1)}
		c := a.credential()
		c.LastUsedAt, c.CloneSuspectedAt = at(2), at(3)
		if err = s.creds.Insert(ctx, c); err != nil {
			t.Fatal(err)
		}
		got := one(t, s, "s")
		check(t, "CreatedAt", got.CreatedAt, at(1))
		check(t, "LastUsedAt", got.LastUsedAt, at(2))
		check(t, "CloneSuspectedAt", got.CloneSuspectedAt, at(3))
		a.at = at(4)
		if applied, recordErr := s.creds.RecordAssertion(ctx, a.update()); !applied || recordErr != nil {
			t.Fatalf("RecordAssertion = (%v, %v)", applied, recordErr)
		}
		if err = s.creds.MarkCloneSuspected(ctx, "s", a.id, at(5)); err != nil {
			t.Fatal(err)
		}
		got = one(t, s, "s")
		check(t, "LastUsedAt after an assertion", got.LastUsedAt, at(4))
		check(t, "CloneSuspectedAt after a mark", got.CloneSuspectedAt, at(5))
		credentialTimes(t, s, at, check)
	})
}

// The remainder below a microsecond is dropped, so a flow expires early and never late
// (CWE-613).
func TestExpiry_AtStoredPrecision(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 1, 2, 3, 4, 5, 123456999, time.UTC)
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t))
		for name, tc := range map[string]struct {
			now    time.Time
			usable bool
		}{
			"one microsecond before":       {expires.Add(-time.Microsecond), true},
			"inside the dropped remainder": {expires.Add(-time.Nanosecond), false},
			"at expiry":                    {expires, false},
		} {
			if err := s.flows.Put(t.Context(), name, store.Flow{Kind: "k", ExpiresAt: expires}, t0); err != nil {
				t.Fatal(err)
			}
			_, err := s.flows.Take(t.Context(), name, "k", tc.now)
			if usable := err == nil; usable != tc.usable || !usable && !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: Take = %v, want usable %v", name, err, tc.usable)
			}
			credentialExpiry(t, s, name, expires, tc.now, tc.usable)
		}
	})
}
