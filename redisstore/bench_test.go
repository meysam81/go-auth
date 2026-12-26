package redisstore

import (
	"strconv"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

// Every figure is one round trip or more to the server of the run.

func BenchmarkFlowPutTake(b *testing.B) {
	s := newStores(b)
	f := flow(b, at.Add(time.Hour))
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		id := strconv.Itoa(i)
		if err := s.flows.Put(b.Context(), id, f, at); err != nil {
			b.Fatal(err)
		}
		if _, err := s.flows.Take(b.Context(), id, f.Kind, at); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHit(b *testing.B) {
	s := newStores(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.counts.Hit(b.Context(), "k", time.Hour, at); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPeek(b *testing.B) {
	s := newStores(b)
	if _, err := s.counts.Hit(b.Context(), "k", time.Hour, at); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.counts.Peek(b.Context(), "k", at); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCreateActivate(b *testing.B) {
	s := newStores(b)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.active(b, "u"+strconv.Itoa(i%1000), at)
	}
}

func BenchmarkLookup(b *testing.B) {
	s := newStores(b)
	f := s.active(b, "u", at)
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := s.sessions.Lookup(b.Context(), f.digests); err != nil {
			b.Fatal(err)
		}
	}
}

// Get is what a request that carries an access token costs.
func BenchmarkGet(b *testing.B) {
	s := newStores(b)
	f := s.active(b, "u", at)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.sessions.Get(b.Context(), f.rec.Family); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRotateActivate(b *testing.B) {
	s := newStores(b)
	f := s.active(b, "u", at)
	head := f.head()
	b.ReportAllocs()
	for gen := uint64(1); b.Loop(); gen++ {
		r := f.rotation(b, head, gen, at)
		if got, err := s.sessions.Rotate(b.Context(), r, at); err != nil || got.Outcome != session.RotateRotated {
			b.Fatal(got.Outcome, err)
		}
		head = r.Next.Digest
		if ok, err := s.sessions.Activate(b.Context(), session.Activation{Family: f.rec.Family, Digest: head, Fingerprint: "fp"}, at); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}

func BenchmarkReplay(b *testing.B) {
	s := newStores(b)
	f := s.active(b, "u", at)
	s.rotate(b, f, at)
	r := f.rotation(b, f.digests[0], 1, at)
	b.ReportAllocs()
	for b.Loop() {
		if got, err := s.sessions.Rotate(b.Context(), r, at); err != nil || got.Outcome != session.RotateReplayed {
			b.Fatal(got.Outcome, err)
		}
	}
}

func BenchmarkTouch(b *testing.B) {
	s := newStores(b)
	f := s.active(b, "u", at)
	b.ReportAllocs()
	for seen := at; b.Loop(); seen = seen.Add(tick) {
		if err := s.sessions.Touch(b.Context(), f.rec.Family, seen); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRevokeSubject(b *testing.B) {
	for _, n := range []int{1, 100, 1_000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := newStores(b)
			keys := make([]string, 0, n)
			for range n {
				keys = append(keys, s.sessions.familyKey(s.active(b, "u", at).rec.Family))
			}
			b.ReportAllocs()
			for b.Loop() {
				if got, err := s.sessions.RevokeSubject(b.Context(), "u", "", at); got != n || err != nil {
					b.Fatal(got, err)
				}
				b.StopTimer()
				s.eval(b, `for i = 1, #KEYS do redis.call('HSET', KEYS[i], 'state', 2) end return 1`, keys)
				b.StartTimer()
			}
		})
	}
}

// The figure does not grow with the rows.
func BenchmarkRekeyRows(b *testing.B) {
	for _, n := range []int{1, 2_880, 100_000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := newStores(b)
			f := s.active(b, "u", at)
			s.rows(b, f, 0, n, at)
			b.ReportAllocs()
			for gen := uint64(1); b.Loop(); gen++ {
				if ok, err := s.sessions.Rekey(b.Context(), f.rekeying(b, gen, at, at), at); !ok || err != nil {
					b.Fatal(ok, err)
				}
			}
		})
	}
}
