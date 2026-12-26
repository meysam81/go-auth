package redisstore

import (
	"encoding/base64"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// earlierCuts is how many earlier re-keys one call lowers.
const earlierCuts = 10_000

func TestRekey_HeldDigest_ErrDuplicate(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f, other := s.active(t, name(t, "sub-"), at), s.active(t, name(t, "sub-"), at)
	k := f.rekeying(t, 1, at, at)
	k.Next.Digest = other.head()
	if ok, err := s.sessions.Rekey(t.Context(), k, at); ok || !only(err, store.ErrDuplicate) {
		t.Errorf("Rekey to a digest of another family = %v, %v", ok, err)
	}
	if _, _, err := s.sessions.Lookup(t.Context(), f.digests); err != nil {
		t.Errorf("the token of the family after it: %v", err)
	}
}

func TestRekey_WithoutRotationLeavesNoField(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	key := s.sessions.familyKey(f.rec.Family)
	before := len(s.hash(t, key))
	for range 50 {
		s.rekey(t, f, at, at)
	}
	if after := len(s.hash(t, key)); after != before {
		t.Errorf("50 re-keys took the family from %d fields to %d", before, after)
	}
}

// After one rotation, the re-keys that follow without another one note no cut:
// the family stays as large as it is, however often a session is re-keyed.
func TestRekey_WithoutRotationAfterOneLeavesNoField(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	q := f.rotation(t, f.head(), 1, at)
	got, err := s.sessions.Rotate(t.Context(), q, at)
	if err != nil || got.Outcome != session.RotateRotated {
		t.Fatalf("Rotate = %d, %v", got.Outcome, err)
	}
	f.digests = append(f.digests, q.Next.Digest)
	if ok, err := s.sessions.Activate(t.Context(), session.Activation{Family: f.rec.Family, Digest: q.Next.Digest, Fingerprint: "fp"}, at); !ok || err != nil {
		t.Fatalf("Activate = %v, %v", ok, err)
	}
	key := s.sessions.familyKey(f.rec.Family)
	rekey := func() {
		r, err := s.sessions.Get(t.Context(), f.rec.Family)
		if err != nil {
			t.Fatal(err)
		}
		// The cut lies after the rotation, so the rotated row stays.
		k := f.rekeying(t, r.Generation, at, at.Add(tick))
		if ok, err := s.sessions.Rekey(t.Context(), k, at); !ok || err != nil {
			t.Fatalf("Rekey = %v, %v", ok, err)
		}
		f.digests = append(f.digests, k.Next.Digest)
	}
	rekey()
	before := len(s.hash(t, key))
	for range 50 {
		rekey()
	}
	if after := len(s.hash(t, key)); after != before {
		t.Errorf("50 re-keys without a rotation took the family from %d fields to %d", before, after)
	}
}

// A clock that went back brings a cut below those of earlier re-keys, and each is
// lowered to it: the rows it takes include those of earlier epochs.
func TestRekey_EarlierClockAtTheBound(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	key := s.sessions.familyKey(f.rec.Family)
	cut := at.Add(-time.Hour)
	s.cuts(t, f, earlierCuts+1, at)
	below := strconv.FormatInt(cut.Add(-tick).UnixMicro(), 10)
	s.eval(t, `return redis.call('HSET', KEYS[1], 'k:0', ARGV[1])`, []string{key}, below)
	k := f.rekeying(t, 1, at, cut)
	if ok, err := s.sessions.Rekey(t.Context(), k, at); !ok || err != nil {
		t.Fatalf("Rekey below %d earlier cuts = %v, %v", earlierCuts, ok, err)
	}
	h, want := s.hash(t, key), strconv.FormatInt(cut.UnixMicro(), 10)
	for n := 1; n <= earlierCuts; n++ {
		if got := h["k:"+strconv.Itoa(n)]; got != want {
			t.Fatalf("the cut %d is %s, want %s", n, got, want)
		}
	}
	if h["k:0"] != below || h["epoch"] != strconv.Itoa(earlierCuts+1) {
		t.Errorf("the cut below it is %s, want %s unchanged; the epoch is %s", h["k:0"], below, h["epoch"])
	}
}

func TestRekey_EarlierClockBeyondTheBound(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	s.rotate(t, f, at)
	s.cuts(t, f, earlierCuts+1, at)
	before := s.image(t)
	k := f.rekeying(t, 2, at, at.Add(-tick))
	ok, err := s.sessions.Rekey(t.Context(), k, at)
	infrastructure(t, "Rekey below more earlier cuts than one call lowers", err)
	if ok || err == nil || !strings.Contains(err.Error(), "CLOCK") {
		t.Errorf("Rekey = %v, %v, want an error that names the clock", ok, err)
	}
	s.unchanged(t, "Rekey", before)
	if _, _, err := s.sessions.Lookup(t.Context(), digests{f.head()}); err != nil {
		t.Errorf("the token of the family after it: %v", err)
	}
	// The clock has caught up.
	k.DropRotatedSince = at
	if ok, err := s.sessions.Rekey(t.Context(), k, at); !ok || err != nil {
		t.Errorf("the same call with a later cut = %v, %v", ok, err)
	}
}

// commandStats returns how often the server ran each command, in scripts too, but for
// those a client sends for itself.
func (s *server) commandStats(t testing.TB) map[string]int {
	t.Helper()
	info, err := s.admin.Info(t.Context(), "commandstats").Result()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for line := range strings.SplitSeq(info, "\n") {
		cmd, rest, ok := strings.Cut(strings.TrimSpace(line), ":calls=")
		if !ok {
			continue
		}
		count, _, _ := strings.Cut(rest, ",")
		n, err := strconv.Atoi(count)
		if err != nil {
			t.Fatal(err)
		}
		// A client asks about its cluster, and greets on a new connection, when it likes.
		cmd = strings.TrimPrefix(cmd, "cmdstat_")
		if first, _, _ := strings.Cut(cmd, "|"); cmd != "info" && !slices.Contains(ofClient, first) {
			out[cmd] = n
		}
	}
	return out
}

// work returns the commands the server ran for call.
func (s *server) work(t testing.TB, call func()) map[string]int {
	t.Helper()
	before := s.commandStats(t)
	call()
	out := map[string]int{}
	for cmd, n := range s.commandStats(t) {
		if n != before[cmd] {
			out[cmd] = n - before[cmd]
		}
	}
	return out
}

// rows writes rotated rows from..to-1 as rotations leave them, rotated at the
// instant, and makes the last one prev. It returns the digest of the last.
func (s *stores) rows(t testing.TB, f *family, from, to int, rotated time.Time) []byte {
	t.Helper()
	v, err := instant(rotated)
	if err != nil {
		t.Fatal(err)
	}
	var last any
	const page = 10_000
	for i := from; i < to; i += page {
		last = s.eval(t, `local d
for i = tonumber(ARGV[1]), tonumber(ARGV[2]) do
  d = redis.sha1hex(i) .. string.format('%016d', i)
  redis.call('HSET', KEYS[1], 'g:' .. d, i, 'c:' .. d, ARGV[3], 'r:' .. d, ARGV[3])
end
redis.call('HSET', KEYS[1], 'prev', d)
return d`, []string{s.sessions.familyKey(f.rec.Family)}, i, min(i+page, to)-1, v)
	}
	text, ok := last.(string)
	if !ok {
		t.Fatalf("no row was written: %v", last)
	}
	digest, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.admin.Set(t.Context(), s.sessions.indexKey(text), f.rec.Family, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	return digest
}

// A script that looks for the rows it takes holds the server for a time that grows
// with every refresh of one family (CWE-407). The server's own count of the commands
// it ran is the same for a family of any size.
func TestRekey_WorkDoesNotGrowWithTheFamily(t *testing.T) { //nolint:paralleltest // it reads the counters of the server
	s := newStores(t)
	s.load(t)
	run := func(rows, earlier int) map[string]int {
		f := s.active(t, name(t, "sub-"), at)
		s.rows(t, f, 0, rows, at)
		if earlier > 0 {
			s.cuts(t, f, earlier, at.Add(-time.Hour))
		}
		k := f.rekeying(t, 1, at, at)
		return s.work(t, func() {
			if ok, err := s.sessions.Rekey(t.Context(), k, at); !ok || err != nil {
				t.Fatalf("Rekey of %d rows after %d re-keys = %v, %v", rows, earlier, ok, err)
			}
		})
	}
	small, large := run(10, 0), run(100_000, 0)
	if !maps.Equal(small, large) || small["evalsha"] != 1 {
		t.Errorf("for 10 rotated rows the server ran %v, for 100,000 %v", small, large)
	}
	// With earlier re-keys it reads the last cut once, and no row is of this epoch.
	one, many := run(10, 1), run(10, 100_000)
	if !maps.Equal(one, many) || one["evalsha"] != 1 {
		t.Errorf("after one earlier re-key the server ran %v, after 100,000 %v", one, many)
	}
}

func (s *stores) held(t testing.TB, d []byte) bool {
	t.Helper()
	_, _, err := s.sessions.Lookup(t.Context(), digests{d})
	if err != nil && !only(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// The last rotated row goes with its field prev, or an erasure would look for a row
// that is not there.
func TestRekey_PrevGoesWithItsRow(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	key := s.sessions.familyKey(f.rec.Family)
	s.rotate(t, f, at)
	s.rekey(t, f, at, at.Add(tick)) // keeps the row
	if h := s.hash(t, key); h["prev"] != digestText(f.digests[0]) || !s.held(t, f.digests[0]) {
		t.Errorf("prev is %q after a re-key that keeps the row", h["prev"])
	}
	s.rekey(t, f, at, at)
	h := s.hash(t, key)
	if _, ok := h["prev"]; ok || s.held(t, f.digests[0]) {
		t.Error("prev is still there after a re-key that takes the row")
	}
	for field := range h {
		if strings.HasSuffix(field, ":"+digestText(f.digests[0])) {
			t.Errorf("the field %s of the row is left", field)
		}
	}
	if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(time.Hour)); n != 0 || err != nil {
		t.Errorf("EraseSuccessors after it = %d, %v", n, err)
	}
}

// A re-key takes the rows rotated at or after its cut, and no other. A row it left
// is a token that ends the family when it comes back; one it took is unknown.
func TestRekey_TakesTheRowsOfItsWindow(t *testing.T) {
	t.Parallel()
	open(t)
	cut := at.Add(time.Minute)
	for name, tc := range map[string]struct {
		rotated time.Time
		kept    bool
	}{
		"a microsecond before the cut": {cut.Add(-tick), true},
		"at the cut":                   {cut, false},
		"a microsecond after it":       {cut.Add(tick), false},
	} {
		for _, epochs := range []int{0, 1, 2} { // earlier re-keys, each after a rotation of its own
			t.Run(name+"/"+strconv.Itoa(epochs), func(t *testing.T) {
				t.Parallel()
				s := newStores(t)
				f := s.active(t, "u", at)
				var older digests
				for range epochs {
					older = append(older, f.head())
					s.rotate(t, f, at)
					s.rekey(t, f, at, at.Add(tick))
				}
				taken := f.head()
				s.rotate(t, f, tc.rotated)
				older = append(older, taken)
				s.rotate(t, f, tc.rotated) // so that the row is not the last rotated one
				s.rekey(t, f, cut.Add(time.Hour), cut)
				last := len(older) - 1
				for i, d := range older {
					if want := i < last || tc.kept; s.held(t, d) != want {
						t.Errorf("Lookup finds the row %d of %d: %v, want %v", i, last, !want, want)
					}
				}
				late := cut.Add(2 * time.Hour)
				want := session.RotateUnknown
				if tc.kept {
					want = session.RotateReuseDetected
				}
				s.rotates(t, "the row", f.rotation(t, taken, 1, late), late, want)
				if !tc.kept && epochs > 0 {
					s.rotates(t, "a row of an earlier epoch", f.rotation(t, older[0], 1, late), late, session.RotateReuseDetected)
				}
			})
		}
	}
}

// After the clock went back, a later re-key with a lower cut takes the rows of
// earlier epochs too, as a store that deletes rows does.
func TestRekey_EarlierClockTakesTheSameRows(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, "u", at)
	turned := make(digests, 0, 4)
	for i := range 4 { // rotated at +0s, +10s, +20s, +30s, a re-key that keeps them after each
		now := at.Add(time.Duration(i) * 10 * time.Second)
		turned = append(turned, f.head())
		s.rotate(t, f, now)
		s.rekey(t, f, now, now.Add(tick))
	}
	s.rekey(t, f, at.Add(15*time.Second), at.Add(10*time.Second+tick))
	for i, want := range []bool{true, true, false, false} {
		if got := s.held(t, turned[i]); got != want {
			t.Errorf("the row rotated at +%ds is found: %v, want %v", i*10, got, want)
		}
	}
	// A cut above the lowered ones brings nothing back.
	s.rekey(t, f, at.Add(time.Hour), at.Add(time.Hour))
	for i, want := range []bool{true, true, false, false} {
		if got := s.held(t, turned[i]); got != want {
			t.Errorf("after a later re-key the row rotated at +%ds is found: %v, want %v", i*10, got, want)
		}
	}
}

// The sealed successor of a row that is gone is a usable token at rest (CWE-522).
func TestRekey_ErasesTheSuccessorItTakes(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	key := s.sessions.familyKey(f.rec.Family)
	successors := func() (n int) {
		for field := range s.hash(t, key) {
			if strings.HasPrefix(field, "x:") {
				n++
			}
		}
		return n
	}
	s.rotate(t, f, at)
	s.begin(t, f, at) // the current row holds one too
	if n := successors(); n != 2 {
		t.Fatalf("the family holds %d successors before the re-key, want 2", n)
	}
	s.rekey(t, f, at, at)
	if n := successors(); n != 0 {
		t.Errorf("%d successors are left", n)
	}
}

// Random calls, the clock going both ways, answer as the memory store of the suite
// does: every outcome, and a lookup of every token so far.
func TestStore_AgreesWithTheMemoryStore(t *testing.T) {
	t.Parallel()
	open(t)
	const seeds, groups = 200, 8
	var mu sync.Mutex
	calls, back := 0, 0
	t.Run("Seeds", func(t *testing.T) { // it ends when every group has
		for group := range uint64(groups) {
			t.Run(strconv.FormatUint(group, 10), func(t *testing.T) {
				t.Parallel()
				for seed := group; seed < seeds; seed += groups {
					c, b := newStores(t).agrees(t, seed)
					mu.Lock()
					calls, back = calls+c, back+b
					mu.Unlock()
				}
			})
		}
	})
	t.Logf("%d calls, %d with an earlier clock than the one before", calls, back)
	if back < calls/5 {
		t.Errorf("the clock went back in %d of %d calls: the comparison proves too little", back, calls)
	}
}

func (s *stores) agrees(t *testing.T, seed uint64) (calls, back int) {
	t.Helper()
	ctx, r := t.Context(), rand.New(rand.NewPCG(seed, 42))
	model := sessiontest.NewMemoryStore()
	rec, row := record(t, name(t, "sub-"), at)
	f := &family{rec: rec, digests: digests{row.Digest}}
	for _, st := range []session.Store{s.sessions, model} {
		if err := st.Create(ctx, rec, row, at); err != nil {
			t.Fatal(err)
		}
		if ok, err := st.Activate(ctx, session.Activation{Family: rec.Family, Digest: row.Digest}, at); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	gen, now := uint64(1), at
	for range 60 {
		step := time.Duration(r.IntN(9_000)-3_000) * time.Millisecond
		if step < 0 {
			back++
		}
		now = now.Add(step)
		calls++
		presented := f.digests[len(f.digests)-1-min(r.IntN(4)*r.IntN(2), len(f.digests)-1)]
		switch r.IntN(4) {
		case 0, 1:
			q := f.rotation(t, presented, gen, now)
			q.Grace = time.Duration(r.IntN(10)) * time.Second
			got, err := s.sessions.Rotate(ctx, q, now)
			want, modelErr := model.Rotate(ctx, q, now)
			if err != nil || modelErr != nil || got.Outcome != want.Outcome || got.Generation != want.Generation ||
				string(got.Successor) != string(want.Successor) || string(got.SuccessorDigest) != string(want.SuccessorDigest) {
				t.Fatalf("seed %d, call %d: Rotate = outcome %d, generation %d, %v; the memory store %d, %d, %v",
					seed, calls, got.Outcome, got.Generation, err, want.Outcome, want.Generation, modelErr)
			}
			if got.Outcome == session.RotateRotated && r.IntN(5) > 0 {
				a := session.Activation{Family: rec.Family, Digest: q.Next.Digest, Fingerprint: "fp"}
				ok, err := s.sessions.Activate(ctx, a, now)
				wanted, modelErr := model.Activate(ctx, a, now)
				if ok != wanted || err != nil || modelErr != nil {
					t.Fatalf("seed %d, call %d: Activate = %v, %v; the memory store %v, %v", seed, calls, ok, err, wanted, modelErr)
				}
				f.digests = append(f.digests, q.Next.Digest)
			}
		case 2:
			k := f.rekeying(t, gen, now, now.Add(-time.Duration(r.IntN(12_000))*time.Millisecond))
			ok, err := s.sessions.Rekey(ctx, k, now)
			wanted, modelErr := model.Rekey(ctx, k, now)
			if ok != wanted || err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: Rekey = %v, %v; the memory store %v, %v", seed, calls, ok, err, wanted, modelErr)
			}
			if ok {
				f.digests = append(f.digests, k.Next.Digest)
			}
		default:
			n, err := s.sessions.EraseSuccessors(ctx, now)
			wanted, modelErr := model.EraseSuccessors(ctx, now)
			if n != wanted || err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: EraseSuccessors = %d, %v; the memory store %d, %v", seed, calls, n, err, wanted, modelErr)
			}
		}
		for i, d := range f.digests {
			_, got, err := s.sessions.Lookup(ctx, digests{d})
			_, want, modelErr := model.Lookup(ctx, digests{d})
			if (err == nil) != (modelErr == nil) || got.State != want.State || got.Generation != want.Generation || !got.RotatedAt.Equal(want.RotatedAt) || string(got.Successor) != string(want.Successor) {
				t.Fatalf("seed %d, call %d: Lookup of the token %d = state %d, generation %d, %v; the memory store %d, %d, %v",
					seed, calls, i, got.State, got.Generation, err, want.State, want.Generation, modelErr)
			}
		}
		held, err := model.Get(ctx, rec.Family)
		if err != nil {
			t.Fatal(err)
		}
		if gen = held.Generation; held.State != session.StateActive {
			break
		}
	}
	return calls, back
}
