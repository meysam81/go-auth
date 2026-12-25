package sqltest

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

// bench runs one benchmark on both databases, with one connection. SQLite runs with
// the settings of the tests, so the figures are those of the statements and not of the
// disk.
func bench(b *testing.B, run func(b *testing.B, s stores)) {
	b.Helper()
	for _, d := range []db{onSQLite, onPostgres} {
		b.Run(d.name, func(b *testing.B) {
			s := newStores(b, d.migrated(b, options{}).handle(b))
			b.ReportAllocs()
			b.ResetTimer()
			run(b, s)
		})
	}
}

// numbered returns an id that no other n has.
func numbered(n int) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }

func BenchmarkFlowPutTake(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		f := store.Flow{Kind: "k", Payload: make([]byte, 512), ExpiresAt: t0.Add(time.Hour)}
		for b.Loop() {
			id, err := store.NewFlowID()
			if err != nil {
				b.Fatal(err)
			}
			if err = s.flows.Put(b.Context(), id, f, t0); err != nil {
				b.Fatal(err)
			}
			if _, err = s.flows.Take(b.Context(), id, "k", t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

var benchArg = arg{subject: "s", id: []byte{1}, handle: []byte{1}, at: t0}

func BenchmarkRecordAssertion(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		if err := s.creds.Insert(b.Context(), benchArg.credential()); err != nil {
			b.Fatal(err)
		}
		a := benchArg
		for b.Loop() {
			if applied, err := s.creds.RecordAssertion(b.Context(), a.update()); err != nil || !applied {
				b.Fatal(applied, err)
			}
			a.prev++
		}
	})
}

func BenchmarkList(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for n := range 5 {
			a := benchArg
			a.id = numbered(n)
			if err := s.creds.Insert(b.Context(), a.credential()); err != nil {
				b.Fatal(err)
			}
		}
		for b.Loop() {
			if list, err := s.creds.List(b.Context(), "s", rpID); err != nil || len(list) != 5 {
				b.Fatal(len(list), err)
			}
		}
	})
}

func BenchmarkInsert(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchArg
		for n := 0; b.Loop(); n++ {
			a.id = numbered(n)
			if err := s.creds.Insert(b.Context(), a.credential()); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkEnsureHeld(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for b.Loop() {
			if _, err := s.handles.Ensure(b.Context(), "s", benchArg.handle); err != nil {
				b.Fatal(err)
			}
		}
	})
}
