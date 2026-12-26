package redisstore

import (
	"maps"
	"os"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

// longest returns the longest run of a script since the slow log was emptied.
func (s *server) longest(t testing.TB) time.Duration {
	t.Helper()
	entries, err := s.admin.SlowLogGet(t.Context(), 1_000).Result()
	if err != nil {
		t.Fatal(err)
	}
	var out time.Duration
	for _, e := range entries {
		if len(e.Args) > 0 && (e.Args[0] == "evalsha" || e.Args[0] == "eval") {
			out = max(out, e.Duration)
		}
	}
	return out
}

// timed runs call and returns the longest script the server ran for it, and how long
// the call took.
func (s *server) timed(t testing.TB, call func()) (script, whole time.Duration) {
	t.Helper()
	ctx := t.Context()
	old, err := s.admin.ConfigGet(ctx, "slowlog-log-slower-than").Result()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.admin.ConfigSet(ctx, "slowlog-log-slower-than", "0").Err(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.admin.ConfigSet(ctx, "slowlog-log-slower-than", old["slowlog-log-slower-than"]).Err(); err != nil {
			t.Error(err)
		}
	}()
	if err := s.admin.SlowLogReset(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	call()
	whole = time.Since(start)
	return s.longest(t), whole
}

// session.Rotating allows a family a million refreshes. A re-key of such a family,
// and its purge, are the same few commands as for a family of ten. The test writes a
// hash of several hundred megabytes, so it runs only when it is asked for.
//
// It decides on answers and on the commands the server ran, never on time. The
// times it prints are the measurement.
func TestRekey_AtTheRefreshBound(t *testing.T) { //nolint:paralleltest // it reads the counters of the server
	if os.Getenv("GOAUTH_TEST_REDIS_BOUND") != "1" {
		t.Skip("GOAUTH_TEST_REDIS_BOUND=1 runs it")
	}
	s := newStores(t)
	s.load(t)
	const rows, recent = 1_000_000, 20_000
	cut := at.Add(time.Minute)
	// write makes a family with so many rows before the cut and so many at it.
	write := func(older, atCut, earlier int) (*family, []byte, []byte) {
		f := s.active(t, name(t, "sub-"), at)
		var old, last []byte
		if older > 0 {
			old = s.rows(t, f, 0, older, at)
		}
		last = s.rows(t, f, older, older+atCut, cut)
		if earlier > 0 {
			s.cuts(t, f, earlier, cut.Add(time.Minute))
		}
		return f, old, last
	}
	rekey := func(what string, f *family, old, last []byte) map[string]int {
		k := f.rekeying(t, 1, cut, cut)
		if !s.held(t, last) {
			t.Fatalf("%s: the last row is not there before the re-key", what)
		}
		var script, whole time.Duration
		ran := s.work(t, func() {
			script, whole = s.timed(t, func() {
				if ok, err := s.sessions.Rekey(t.Context(), k, cut); !ok || err != nil {
					t.Fatalf("%s: Rekey = %v, %v", what, ok, err)
				}
			})
		})
		if s.held(t, last) {
			t.Errorf("%s: a row rotated at the cut is still found", what)
		}
		s.rotates(t, "a taken row", f.rotation(t, last, 1, cut), cut, session.RotateUnknown)
		if old != nil && !s.held(t, old) {
			t.Errorf("%s: a row rotated before the cut is gone", what)
		}
		t.Logf("Redis %s, cluster %v, %s: longest script %v, whole call %v", s.version, s.isCluster, what, script, whole)
		return ran
	}
	purge := func(what string, f *family) map[string]int {
		var script, whole time.Duration
		ran := s.work(t, func() {
			script, whole = s.timed(t, func() {
				if err := s.sessions.Purge(t.Context(), f.rec.Subject, cut); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			})
		})
		s.purged(t, f.rec.Subject, f)
		t.Logf("Redis %s, cluster %v, purge of %s: longest script %v, whole call %v", s.version, s.isCluster, what, script, whole)
		return ran
	}
	f, _, last := write(0, 10, 0)
	small := rekey("10 rotated rows", f, nil, last)
	smallPurge := purge("10 rotated rows", f)

	f, _, last = write(0, rows, 0)
	if got := rekey("1,000,000 rotated rows, all recent", f, nil, last); !maps.Equal(got, small) {
		t.Errorf("the server ran %v, for ten rows %v", got, small)
	}
	if got := purge("1,000,000 rotated rows", f); !maps.Equal(got, smallPurge) {
		t.Errorf("the purge ran %v, for ten rows %v", got, smallPurge)
	}

	f, old, last := write(rows-recent, recent, 0)
	if got := rekey("1,000,000 rotated rows, 20,000 recent", f, old, last); !maps.Equal(got, small) {
		t.Errorf("the server ran %v, for ten rows %v", got, small)
	}
	purge("1,000,000 rotated rows, 20,000 recent", f)

	f, _, last = write(0, 10, earlierCuts)
	got := rekey("10,000 earlier re-keys above the cut", f, nil, last)
	want := maps.Clone(small)
	want["hget"] += earlierCuts     // each lowered cut is read once, and
	want["hset"] += earlierCuts - 1 // written once; no row is of this epoch, so none is added
	if !maps.Equal(got, want) {
		t.Errorf("the server ran %v, want one read and one write for each lowered cut beside %v", got, small)
	}
	purge("10,000 earlier re-keys", f)
}
