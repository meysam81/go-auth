package redisstore

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/redis/go-redis/v9"
)

// The digest of a next token is random: one that is held is a broken generator, and
// writing it would hand one family the token of another.
func TestRotate_HeldNextDigestIsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f, other := s.active(t, name(t, "sub-"), at), s.active(t, name(t, "sub-"), at)
	r := f.rotation(t, f.head(), 1, at)
	r.Next.Digest = other.head()
	before := s.image(t)
	got, err := s.sessions.Rotate(t.Context(), r, at)
	infrastructure(t, "Rotate to a held digest", err)
	if !nothing(got) {
		t.Errorf("it answered %v", got)
	}
	s.unchanged(t, "Rotate", before)
}

// No skew and no pending time are settings of their own: an instance alone, and a
// rotation that replaces the one before it at once.
func TestRotate_ZeroSkewAndPendingTime(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	s.begin(t, f, at)
	r := f.rotation(t, f.head(), 1, at)
	r.Skew, r.PendingFor = 0, 0
	s.rotates(t, "beside a rotation in flight", r, at, session.RotateRotated)
	f.digests = append(f.digests, r.Next.Digest)
	s.activate(t, f, at)
	old := f.rotation(t, f.digests[0], 1, at)
	old.Skew, old.PendingFor = 0, 0
	s.rotates(t, "a microsecond before the rotation", old, at.Add(-tick), session.RotateRefused)
	s.rotates(t, "a microsecond before the window closes", old, at.Add(10*time.Second-tick), session.RotateReplayed)
	s.rotates(t, "at its close", old, at.Add(10*time.Second), session.RotateReuseDetected)
}

// What the clock of the instance that replaces a token does decide, by the table of
// session.Rotator. With a grace window, the reuse of that token is refused and ends
// nothing while the clock of the caller is before the window, and ends the session once
// the window has closed. Without one it ends the session at once.
func TestRotate_ReuseOfATokenThatAClockAheadReplaced(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	replaced := at.Add(time.Hour) // by the clock of the instance that is ahead
	for _, tc := range []struct {
		why   string
		grace time.Duration
		now   time.Time
		want  session.RotateOutcome
	}{
		{"a minute later", 10 * time.Second, at.Add(time.Minute), session.RotateRefused},
		{"a microsecond before the window", 10 * time.Second, replaced.Add(-7*time.Second - tick), session.RotateRefused},
		{"in the window", 10 * time.Second, replaced, session.RotateReplayed},
		{"at its close", 10 * time.Second, replaced.Add(12 * time.Second), session.RotateReuseDetected},
		{"a minute later, without a window", 0, at.Add(time.Minute), session.RotateReuseDetected},
	} {
		f := s.active(t, name(t, "sub-"), at)
		s.rotate(t, f, replaced)
		r := f.rotation(t, f.digests[0], 1, tc.now)
		r.Grace = tc.grace
		s.rotates(t, tc.why, r, tc.now, tc.want)
		want := session.StateActive
		if tc.want == session.RotateReuseDetected {
			want = session.StateRevoked
		}
		if got := s.get(t, f.rec.Family).State; got != want {
			t.Errorf("%s: the session is in state %d, want %d", tc.why, got, want)
		}
	}
}

// A rotation that was begun and not finished within its window stays what it was, on
// this store as on the memory store of the suite: the pending token is found, one who
// presents it is refused and the session goes on, and it can still be activated. The
// key that leads to it must therefore last as long as the session.
func TestPending_PastItsWindowIsKnownLikeInTheMemoryStore(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	for why, st := range map[string]session.RotatingStore{"this store": s.sessions, "the memory store": sessiontest.NewMemoryStore()} {
		f := s.lasting(t, st, name(t, "sub-"), at, 12*time.Hour)
		r := f.rotation(t, f.head(), 1, at)
		if got, err := st.Rotate(t.Context(), r, at); got.Outcome != session.RotateRotated || err != nil {
			t.Fatalf("%s: Rotate = outcome %d, %v", why, got.Outcome, err)
		}
		s.pass(t, 2*time.Hour) // for the server
		late := at.Add(2 * time.Hour)
		state := func(want session.TokenState) {
			t.Helper()
			rec, row, err := st.Lookup(t.Context(), digests{r.Next.Digest})
			if err != nil || row.State != want || rec.State != session.StateActive {
				t.Errorf("%s: the token is in state %d, its session in state %d, %v; want %d and active", why, row.State, rec.State, err, want)
			}
		}
		state(session.TokenPending)
		if got, err := st.Rotate(t.Context(), f.rotation(t, r.Next.Digest, 2, late), late); got.Outcome != session.RotateRefused || err != nil {
			t.Errorf("%s: Rotate of the pending token = outcome %d, %v, want it refused", why, got.Outcome, err)
		}
		state(session.TokenPending)
		a := session.Activation{Family: f.rec.Family, Digest: r.Next.Digest, Fingerprint: "fp"}
		if ok, err := st.Activate(t.Context(), a, late); !ok || err != nil {
			t.Errorf("%s: Activate after the window = %v, %v, want true", why, ok, err)
		}
		state(session.TokenCurrent)
	}
}

// The stated residual: a rotation that takes the place of one that was never activated
// deletes its row and leaves its index key. The key leads to nothing and ends with the
// session, so each refresh that does not finish costs one small key until then.
func TestRotate_ReplacedPendingTokensLeaveTheirIndexKeys(t *testing.T) {
	t.Parallel()
	const begun = 50
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	fam, before := s.expiry(t, s.sessions.familyKey(f.rec.Family)), s.instant(t)
	pending := make(digests, 0, begun)
	for i := range begun {
		pending = append(pending, s.begin(t, f, at.Add(time.Duration(i)*5*time.Second)))
	}
	took := s.instant(t) - before
	rows := 0
	for field := range s.hash(t, s.sessions.familyKey(f.rec.Family)) {
		if strings.HasPrefix(field, "g:") {
			rows++
		}
	}
	keys := slices.DeleteFunc(s.keys(t), func(k string) bool { return !strings.HasPrefix(k, s.sessions.indexKey("")) })
	if rows != 2 || len(keys) != begun+1 {
		t.Errorf("%d rows and %d index keys, want 2 and %d", rows, len(keys), begun+1)
	}
	for i, d := range pending {
		if last := i == begun-1; s.held(t, d) != last {
			t.Errorf("the pending token %d is found: %v", i, !last)
		}
		if end := s.expiry(t, s.sessions.indexKey(digestText(d))); end < fam || end > fam+took {
			t.Errorf("the index key of the pending token %d ends %v after the session", i, end-fam)
		}
	}
	size, err := s.admin.MemoryUsage(t.Context(), keys[0]).Result()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Redis %s: an index key with a name of %d bytes takes %d bytes", s.version, len(keys[0]), size)
}

// A re-key drops the pending row and the current one, so the next refresh begins at once:
// the deadline alone does not bound the keys that unfinished refreshes leave. No time
// passes in the cycles below, and each leaves two index keys, that of the pending token
// and that of the token the re-key replaced.
func TestRotate_AReKeyLetsTheNextRefreshBeginAtOnce(t *testing.T) {
	t.Parallel()
	const cycles = 20
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	for i := range cycles {
		r := f.rotation(t, f.head(), uint64(i+1), at)
		s.rotates(t, "a refresh straight after a re-key", r, at, session.RotateRotated)
		k := f.rekeying(t, uint64(i+1), at, at)
		if ok, err := s.sessions.Rekey(t.Context(), k, at); !ok || err != nil {
			t.Fatalf("Rekey = %v, %v", ok, err)
		}
		f.digests = append(f.digests, k.Next.Digest)
	}
	keys := slices.DeleteFunc(s.keys(t), func(k string) bool { return !strings.HasPrefix(k, s.sessions.indexKey("")) })
	if len(keys) != 2*cycles+1 {
		t.Errorf("%d index keys after %d cycles, want %d", len(keys), cycles, 2*cycles+1)
	}
}

func TestRotate_ReplayWritesNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	first := f.rotation(t, f.head(), 1, at)
	s.rotates(t, "the head", first, at, session.RotateRotated)
	f.digests = append(f.digests, first.Next.Digest)
	s.activate(t, f, at)
	before := s.image(t)
	for range 3 {
		got := s.rotates(t, "the old token", f.rotation(t, f.digests[0], 1, at), at.Add(time.Second), session.RotateReplayed)
		if string(got.Successor) != string(first.Successor) || string(got.SuccessorDigest) != string(first.Next.Digest) || got.Generation != 2 {
			t.Errorf("a replay answers generation %d, or another successor", got.Generation)
		}
	}
	s.unchanged(t, "three replays", before)
}

// Lua writes a number of seven digits as it is and one of fifteen rounded. The
// generation is compared and counted, and stays exact.
func TestRotate_GenerationsPastAMillion(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	for _, gen := range []uint64{1_000_000, 999_999_999_999_999} {
		s.eval(t, `return redis.call('HSET', KEYS[1], 'gen', ARGV[1], ARGV[2], ARGV[1])`,
			[]string{s.sessions.familyKey(f.rec.Family)}, gen, "g:"+digestText(f.head()))
		s.rotate(t, f, at)
		old := f.digests[len(f.digests)-2]
		got := s.rotates(t, "the old token", f.rotation(t, old, gen, at), at.Add(time.Second), session.RotateReplayed)
		if got.Generation != gen+1 {
			t.Errorf("a replay answers generation %d, want %d", got.Generation, gen+1)
		}
		if _, row, err := s.sessions.Lookup(t.Context(), digests{f.head()}); err != nil || row.Generation != gen+1 {
			t.Errorf("Lookup answers generation %d, %v, want %d", row.Generation, err, gen+1)
		}
		s.rekey(t, f, at, at.Add(time.Minute))
		if g := s.get(t, f.rec.Family).Generation; g != gen+2 {
			t.Errorf("after a re-key the generation is %d, want %d", g, gen+2)
		}
	}
}

// successors writes n families that each hold one successor of a token rotated at the
// instant, without the calls that make them.
func (s *stores) successors(t testing.TB, n int, rotated time.Time) {
	t.Helper()
	v, err := instant(rotated)
	if err != nil {
		t.Fatal(err)
	}
	const page = 1_000
	for i := 0; i < n; i += page {
		// Every key carries the hash tag of KEYS[1]; the script is the test's own.
		s.eval(t, `for i = tonumber(ARGV[1]), tonumber(ARGV[2]) do
  redis.call('HSET', KEYS[1] .. i, 'prev', 'd', 'r:d', ARGV[3], 'x:d', 's') redis.call('PEXPIRE', KEYS[1] .. i, 600000)
end return 1`, []string{s.sessions.familyKey("")}, i, min(i+page, n)-1, v)
	}
}

func TestEraseSuccessors_EveryPage(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	const families = 3_000
	s.successors(t, families, at)
	w := &watch{}
	n, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick))
	if n != families || err != nil {
		t.Errorf("EraseSuccessors = %d, %v, want %d", n, err, families)
	}
	scans := 0
	for _, cmd := range w.names() {
		if cmd == "scan" {
			scans++
		}
	}
	if scans < 2 {
		t.Errorf("it took %d pages, and the test needs more than one", scans)
	}
	if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick)); n != 0 || err != nil {
		t.Errorf("a second call = %d, %v, want nothing left", n, err)
	}
}

func TestEraseSuccessors_LeavesOtherPrefixes(t *testing.T) {
	t.Parallel()
	s, other := newStores(t), newStores(t)
	s.successors(t, 3, at)
	other.successors(t, 3, at)
	before := other.image(t)
	if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick)); n != 3 || err != nil {
		t.Errorf("EraseSuccessors = %d, %v, want 3", n, err)
	}
	other.unchanged(t, "an erasure under another prefix", before)
}

// wrapped is a client that is none of the three types.
type wrapped struct{ redis.UniversalClient }

// A scan asks the one node it reaches. Over a client whose nodes are unknown it could
// ask the wrong one, find nothing and call that success.
func TestEraseSuccessors_UnknownClientIsRefused(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	o := s.over(wrapped{s.shared})
	w := &watch{}
	n, err := o.sessions.EraseSuccessors(w.in(t.Context()), at)
	infrastructure(t, "EraseSuccessors", err)
	if n != 0 || len(w.names()) != 0 {
		t.Errorf("EraseSuccessors = %d, and sent %v", n, w.names())
	}
	if _, err := o.sessions.Get(t.Context(), f.rec.Family); err != nil {
		t.Errorf("another method over such a client: %v", err)
	}
}

func TestEraseSuccessors_StopsAtAFault(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.successors(t, 5, at)
	families := 0
	w := &watch{fail: func(cmd redis.Cmder) bool {
		if scriptOf(cmd) == eraseScript {
			families++
		}
		return families > 2
	}}
	n, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick))
	infrastructure(t, "EraseSuccessors", err)
	if n != 2 || !errors.Is(err, errStopped) {
		t.Errorf("EraseSuccessors = %d, %v, want the 2 it erased beside the error", n, err)
	}
	w = &watch{each: func(n int, _ redis.Cmder) {
		if n == 0 {
			s.eval(t, `redis.call('DEL', KEYS[1]) return redis.call('SET', KEYS[1], 'x')`, []string{s.sessions.familyKey("0")})
		}
	}}
	_, err = s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick))
	infrastructure(t, "EraseSuccessors over a key of another type", err)
	if err == nil || !strings.Contains(err.Error(), "WRONGTYPE") {
		t.Errorf("over a key of another type: %v", err)
	}
}

// A second rotation of a token that carries no successor clears the sealed
// successor the first one left: it names a token that no longer exists.
func TestRotate_WithoutASuccessorClearsTheOldOne(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	first := f.rotation(t, f.head(), 1, at)
	s.rotates(t, "the first", first, at, session.RotateRotated)
	late := at.Add(time.Minute) // the first pending successor is given up
	second := f.rotation(t, f.head(), 1, late)
	second.Successor, second.Grace = nil, 0
	s.rotates(t, "the second", second, late, session.RotateRotated)
	_, row, err := s.sessions.Lookup(t.Context(), []keyring.Digest{f.head()})
	if err != nil {
		t.Fatal(err)
	}
	if len(row.Successor) != 0 {
		t.Errorf("the token still holds a successor of %d bytes", len(row.Successor))
	}
}
