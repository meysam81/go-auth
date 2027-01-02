package redisstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// patience is how long a test waits for a step that must come.
const patience = 30 * time.Second

func await(t testing.TB, what string, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(patience):
		t.Fatalf("%s did not come within %v", what, patience)
	}
}

// at the command of that number, once, f runs.
func between(n int, f func()) *watch {
	return &watch{before: map[int]func(redis.Cmder){n: func(redis.Cmder) { f() }}}
}

// marked reports whether a purge of the subject has begun and not ended.
func (s *stores) marked(t testing.TB, subject string) bool {
	t.Helper()
	in, err := s.admin.SIsMember(t.Context(), s.sessions.purgingKey(), subject).Result()
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// purged requires that nothing of the subject is left but its tombstone and the
// index keys that resolve to nothing.
func (s *stores) purged(t testing.TB, subject string, fams ...*family) {
	t.Helper()
	if s.marked(t, subject) {
		t.Error("the subject is still marked as being purged")
	}
	keys := append(make([]string, 0, 1+len(fams)), s.sessions.subjectKey(subject))
	for _, f := range fams {
		keys = append(keys, s.sessions.familyKey(f.rec.Family))
		for _, d := range f.digests {
			if s.held(t, d) {
				t.Error("a token of the subject is found")
			}
		}
	}
	if n, err := s.admin.Exists(t.Context(), keys...).Result(); n != 0 || err != nil {
		t.Errorf("%d keys of the subject are left, %v", n, err)
	}
	if n, err := s.admin.Exists(t.Context(), s.sessions.purgedKey(subject)).Result(); n != 1 || err != nil {
		t.Errorf("the tombstone: %d, %v", n, err)
	}
}

// subject has a family in each state a purge can meet: pending, active, with a
// rotation in flight, and with a replay open.
func (s *stores) everyState(t testing.TB, subject string) []*family {
	t.Helper()
	pending, active := s.pending(t, subject, at), s.active(t, subject, at)
	inFlight, replayable := s.active(t, subject, at), s.active(t, subject, at)
	inFlight.digests = append(inFlight.digests, s.begin(t, inFlight, at))
	s.rotate(t, replayable, at)
	return []*family{pending, active, inFlight, replayable}
}

type credentials struct{}

func (credentials) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

func manager(t testing.TB) *session.Manager {
	t.Helper()
	return managerOf(t, 12*time.Hour, time.Hour)
}

func managerOf(t testing.TB, lifetime, idle time.Duration) *session.Manager {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: ring(t), Audit: audit.Discard(), Policy: amr.Standard(),
		Lifetime: lifetime, Idle: idle, Deadline: 5 * time.Second, TouchEvery: time.Minute,
		Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1_000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// unusable requires that no family opens anything and that nobody signs in as the
// subject.
func (s *stores) unusable(t *testing.T, m *session.Manager, subject string, fams []*family) {
	t.Helper()
	ctx, later := t.Context(), at.Add(time.Second)
	for i, f := range fams {
		if _, err := s.sessions.Get(ctx, f.rec.Family); !only(err, store.ErrNotFound) {
			t.Errorf("family %d: Get: %v", i, err)
		}
		if _, err := m.VerifyFamily(ctx, s.sessions, credentials{}, f.rec.Family, subject, later); !errors.Is(err, session.ErrInvalidSession) {
			t.Errorf("family %d: the manager admits it: %v", i, err)
		}
		for j, d := range f.digests {
			if s.held(t, d) {
				t.Errorf("family %d: Lookup finds the token %d", i, j)
			}
			got, err := s.sessions.Rotate(ctx, f.rotation(t, d, uint64(j+1), later), later)
			// A completed purge leaves a family of no state, which is refused as well.
			if got.Outcome != session.RotateRefused || err != nil {
				t.Errorf("family %d: Rotate of the token %d = outcome %d, %v", i, j, got.Outcome, err)
			}
			a := session.Activation{Family: f.rec.Family, Digest: d, Fingerprint: "fp"}
			if ok, err := s.sessions.Activate(ctx, a, later); ok || err != nil {
				t.Errorf("family %d: Activate of the token %d = %v, %v", i, j, ok, err)
			}
		}
		for gen := range uint64(3) {
			if ok, err := s.sessions.Rekey(ctx, f.rekeying(t, gen+1, later, later), later); ok || err != nil {
				t.Errorf("family %d: Rekey = %v, %v", i, ok, err)
			}
		}
	}
	r, row := record(t, subject, later)
	if err := s.sessions.Create(ctx, r, row, later); !only(err, session.ErrPurged) {
		t.Errorf("Create: %v", err)
	}
}

// The process dies between the two scripts of a purge. Whoever was signed in is
// signed out, nobody signs in again, and a repeat erases the rest (CWE-459, CWE-613).
func TestPurge_StoppedAfterTheFirstScript(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	subject := name(t, "sub-")
	fams := s.everyState(t, subject)
	other := s.active(t, name(t, "sub-"), at)
	s.stopPurge(t, subject, at)
	if !s.marked(t, subject) {
		t.Fatal("the subject is not marked as being purged")
	}
	s.unusable(t, m, subject, fams)
	if !s.held(t, other.head()) {
		t.Error("another subject is signed out")
	}
	s.rotate(t, other, at)
	s.active(t, other.rec.Subject, at)
	if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
		t.Fatalf("Purge again: %v", err)
	}
	s.purged(t, subject, fams...)
	s.unusable(t, m, subject, fams)
}

func TestPurge_StoppedTwice(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	subject := name(t, "sub-")
	fams := s.everyState(t, subject)
	for range 2 {
		s.stopPurge(t, subject, at)
		s.unusable(t, m, subject, fams)
	}
	if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
		t.Fatal(err)
	}
	s.purged(t, subject, fams...)
}

// The answer of the second script is lost: the call fails, and nothing is left.
func TestPurge_LostReplyOfTheSecondScript(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	s.load(t)
	b, p := s.broken(t)
	subject := name(t, "sub-")
	fams := s.everyState(t, subject)
	p.drop(true, 1)
	infrastructure(t, "a purge whose second answer is lost", b.sessions.Purge(t.Context(), subject, at))
	if got := p.commands(); !p.spent() || len(got) != 2 {
		t.Fatalf("the call sent %v, and the answer was lost %v", got, p.spent())
	}
	s.purged(t, subject, fams...)
	s.unusable(t, m, subject, fams)
	before := s.image(t)
	if err := b.sessions.Purge(t.Context(), subject, at.Add(tick)); err != nil {
		t.Errorf("Purge again: %v", err)
	}
	after := s.image(t)
	tomb := s.sessions.purgedKey(subject)
	if before[tomb] == after[tomb] {
		t.Error("the instant of the tombstone did not move")
	}
	delete(before, tomb)
	delete(after, tomb)
	if len(before) != len(after) {
		t.Errorf("a repeated purge changed more than the tombstone: %d keys, %d before", len(after), len(before))
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("a repeated purge changed %s", strings.TrimPrefix(k, s.prefix))
		}
	}
}

// Someone signs in between the two scripts. The tombstone is there already, so the
// set of the subject cannot grow, and one round is enough.
func TestPurge_SetCannotGrow(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	f := s.active(t, subject, at)
	r, row := record(t, subject, at)
	var created error
	w := between(1, func() { created = s.sessions.Create(t.Context(), r, row, at) })
	if err := s.sessions.Purge(w.in(t.Context()), subject, at); err != nil {
		t.Fatal(err)
	}
	if !only(created, session.ErrPurged) {
		t.Errorf("a Create between the two scripts: %v, want session.ErrPurged", created)
	}
	if w.count() != 2 {
		t.Errorf("the purge ran %d scripts, want 2", w.count())
	}
	s.purged(t, subject, f)
}

// A mark that stayed would keep a purge open for ever, and the subject's id with it.
func TestPurge_MarkEndsWithThePurge(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	other := name(t, "sub-")
	s.stopPurge(t, other, at)
	purge := func(why, subject string) {
		t.Helper()
		if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		if s.marked(t, subject) {
			t.Errorf("%s: the mark is left", why)
		}
		if !s.marked(t, other) {
			t.Errorf("%s: the mark of another subject is gone", why)
		}
	}
	purge("a subject without a family", name(t, "sub-"))
	one := name(t, "sub-")
	s.active(t, one, at)
	purge("a subject with one family", one)
	purge("a subject purged before", one)

	many := name(t, "sub-")
	const families = 1_000
	expires, err := instant(at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	s.eval(t, `for i = 1, tonumber(ARGV[1]) do
  redis.call('HSET', KEYS[2] .. i, 'subject', ARGV[3], 'state', 2) redis.call('ZADD', KEYS[1], ARGV[2], i)
end return 1`, []string{s.sessions.subjectKey(many), s.sessions.familyKey("")}, families, expires, many)
	purge("a subject with 1,000 families", many)
	if left := s.keys(t); slices.ContainsFunc(left, func(k string) bool {
		return strings.HasPrefix(k, s.sessions.familyKey("")) && !strings.Contains(k, "fam-")
	}) {
		t.Error("a family of the 1,000 is left")
	}

	for _, n := range []int{0, 1} { // the second purge runs whole before each script of the first
		twice := name(t, "sub-")
		f := s.active(t, twice, at)
		w := between(n, func() { purge("a purge inside another", twice) })
		if err := s.sessions.Purge(w.in(t.Context()), twice, at); err != nil {
			t.Fatal(err)
		}
		if s.marked(t, twice) {
			t.Error("two purges of one subject leave the mark")
		}
		s.purged(t, twice, f)
	}
}

// ttl answers -1 for a key without a lifetime, and -2 for one that is not there.
func (s *stores) ttl(t testing.TB, key string) int64 {
	t.Helper()
	v, ok := s.eval(t, `return redis.call('PTTL', KEYS[1])`, []string{key}).(int64)
	if !ok {
		t.Fatal("PTTL answers no number")
	}
	return v
}

// A tombstone that expires lets a purged subject back, and a mark that expires makes
// the families of a purge that was stopped usable again (CWE-613).
func TestPurge_TombstoneAndMarkNeverExpire(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject, other := name(t, "sub-"), name(t, "sub-")
	s.active(t, other, at)
	s.stopPurge(t, other, at) // keeps the set of marks in being
	s.active(t, subject, at)
	check := func(when string) {
		t.Helper()
		for what, key := range map[string]string{"the tombstone": s.sessions.purgedKey(subject), "the set of marks": s.sessions.purgingKey()} {
			if got := s.ttl(t, key); got != -1 {
				t.Errorf("%s: PTTL of %s is %d, want -1", when, what, got)
			}
		}
	}
	s.stopPurge(t, subject, at)
	check("after a purge that was stopped")
	s.stopPurge(t, subject, at)
	check("after a second one")
	for _, when := range []string{"after the purge that completes it", "after a purge of the purged subject"} {
		if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
			t.Fatal(err)
		}
		check(when)
	}
	r, row := record(t, subject, at)
	if err := s.sessions.Create(t.Context(), r, row, at); !only(err, session.ErrPurged) {
		t.Fatalf("Create of a purged subject: %v", err)
	}
	if _, err := s.sessions.RevokeSubject(t.Context(), subject, "", at); err != nil {
		t.Fatal(err)
	}
	check("after a refused Create and a RevokeSubject")
}

// Deleting a family of a million rows holds the server for seconds, in which nobody
// signs in (CWE-407); unlinking it does not. The server tells what it ran.
func TestPurge_UnlinksAndNeverDeletes(t *testing.T) { //nolint:paralleltest // it watches every command of the server
	s := newStores(t)
	s.load(t)
	subject := name(t, "sub-")
	fams := []*family{s.pending(t, subject, at), s.active(t, subject, at), s.active(t, subject, at)}
	s.begin(t, fams[2], at)

	lines := s.monitor(t, s.prefix, func() {
		if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
			t.Fatal(err)
		}
	})
	want := append(make([]string, 0, 7+len(fams)),
		"zrange "+s.sessions.subjectKey(subject), "sadd "+s.sessions.purgingKey(), "set "+s.sessions.purgedKey(subject),
		"exists "+s.sessions.purgedKey(subject), "zrange "+s.sessions.subjectKey(subject), "srem "+s.sessions.purgingKey(), "unlink "+s.sessions.subjectKey(subject),
	)
	for _, f := range fams {
		want = append(want, "unlink "+s.sessions.familyKey(f.rec.Family))
	}
	var inside, outside []string
	for _, l := range lines {
		if l.lua {
			inside = append(inside, l.args[0]+" "+l.args[1])
		} else {
			outside = append(outside, l.args[0])
		}
	}
	slices.Sort(want)
	slices.Sort(inside)
	if !slices.Equal(inside, want) {
		t.Errorf("the scripts ran\n%s\nwant\n%s", strings.Join(inside, "\n"), strings.Join(want, "\n"))
	}
	if len(outside) != 2 || slices.ContainsFunc(outside, func(c string) bool { return c != "evalsha" }) {
		t.Errorf("the call sent %v, want its two scripts", outside)
	}
}

// The family rotates and activates just before the script of a revoke arrives. The
// keys of the revoke follow from the family id, however many tokens it holds, so it
// needs no second try.
func TestRevoke_OneScriptUnderRotation(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	w := between(0, func() { s.rotate(t, f, at) })
	ok, err := s.sessions.Revoke(w.in(t.Context()), f.rec.Subject, f.rec.Family, at)
	if !ok || err != nil || w.count() != 1 {
		t.Errorf("Revoke = %v, %v, after %d scripts, want true after one", ok, err, w.count())
	}
	if len(f.digests) != 2 {
		t.Fatal("the rotation did not run")
	}
	for i, d := range f.digests {
		s.rotates(t, "a later rotation", f.rotation(t, d, uint64(i+1), at), at, session.RotateRefused)
	}
}

// A sealed successor opens to a token. No row of an ended family keeps one: not the
// current, not the last rotated, and not a pending one that was stored with it.
func TestRevoke_ErasesEverySuccessor(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx := t.Context()
	for how, end := range map[string]func(f *family) error{
		"Revoke":        func(f *family) error { _, err := s.sessions.Revoke(ctx, f.rec.Subject, f.rec.Family, at); return err },
		"RevokeSubject": func(f *family) error { _, err := s.sessions.RevokeSubject(ctx, f.rec.Subject, "", at); return err },
		"a reuse": func(f *family) error {
			late := at.Add(time.Hour)
			got, err := s.sessions.Rotate(ctx, f.rotation(t, f.digests[0], 1, late), late)
			if err == nil && got.Outcome != session.RotateReuseDetected {
				err = errors.New("no reuse was detected")
			}
			return err
		},
	} {
		f := s.active(t, name(t, "sub-"), at)
		s.rotate(t, f, at)
		pending := s.begin(t, f, at)
		key := s.sessions.familyKey(f.rec.Family)
		s.eval(t, `return redis.call('HSET', KEYS[1], ARGV[1], 's')`, []string{key}, "x:"+digestText(pending))
		if err := end(f); err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		for field := range s.hash(t, key) {
			if strings.HasPrefix(field, "x:") || field == "attrs" {
				t.Errorf("%s leaves the field %s", how, field)
			}
		}
	}
}

// Families that keep appearing past the hold, as a server that lost it would let
// them, end the call and not the revoke alone: an error, and nothing half done.
func TestRevokeSubject_GivesUpAfterThreeRounds(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	fams := []*family{s.active(t, subject, at)}
	w := &watch{each: func(_ int, cmd redis.Cmder) {
		if scriptOf(cmd) == revokeSubjectScript {
			fams = append(fams, s.member(t, subject, at))
		}
	}}
	n, err := s.sessions.RevokeSubject(w.in(t.Context()), subject, "", at)
	infrastructure(t, "RevokeSubject", err)
	if n != 0 || w.count() != 6 || len(fams) != 4 {
		t.Errorf("RevokeSubject = %d after %d scripts, with %d families; want 0 after 6, with 4", n, w.count(), len(fams))
	}
	for i, f := range fams {
		if got := s.get(t, f.rec.Family).State; got != session.StateActive {
			t.Errorf("the family %d is in state %d", i, got)
		}
	}
	if n, err = s.sessions.RevokeSubject(t.Context(), subject, "", at); n != 4 || err != nil {
		t.Errorf("RevokeSubject after it = %d, %v, want 4", n, err)
	}
}

// Someone who signs in without pause cannot keep "sign out everywhere" from ending
// (CWE-613). Whatever was created before the call is not live after it.
func TestRevokeSubject_EndsWhileSignInsContinue(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	raceClient(t)
	ctx, subject := t.Context(), name(t, "sub-")
	const callers = 16
	var (
		stop    atomic.Bool
		mu      sync.Mutex
		created []*family
		busy    = make(chan struct{})
		wg      sync.WaitGroup
	)
	started := sync.OnceFunc(func() { close(busy) })
	for range callers {
		wg.Go(func() {
			for !stop.Load() {
				r, row := record(t, subject, at)
				if err := s.sessions.Create(ctx, r, row, at); err != nil {
					continue // held: the revoke is waiting for the set
				}
				mu.Lock()
				created = append(created, &family{rec: r, digests: digests{row.Digest}})
				if len(created) >= callers {
					started()
				}
				mu.Unlock()
			}
		})
	}
	await(t, "the first sign-ins", busy)
	mu.Lock()
	before := slices.Clone(created)
	mu.Unlock()
	w := &watch{}
	n, err := s.sessions.RevokeSubject(w.in(ctx), subject, "", at)
	stop.Store(true)
	wg.Wait()
	if err != nil || n < len(before) || w.count() > 2*rounds {
		t.Fatalf("RevokeSubject = %d, %v, after %d scripts, with %d families before it", n, err, w.count(), len(before))
	}
	for _, f := range before {
		if got := s.get(t, f.rec.Family).State; got != session.StateRevoked {
			t.Fatalf("a family created before the call is in state %d", got)
		}
	}
}

// One sign-in and one revoke of the subject, in both orders: the sign-in that came
// first is ended with the rest, and the one that came second lives.
func TestRevokeSubject_CreateInFlight(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	var inside *family
	w := between(1, func() { inside = s.pending(t, subject, at) })
	if n, err := s.sessions.RevokeSubject(w.in(ctx), subject, "", at); n != 1 || err != nil || w.count() != 4 {
		t.Errorf("RevokeSubject around a Create = %d, %v, after %d scripts, want 1 after a second round", n, err, w.count())
	}
	if got := s.get(t, inside.rec.Family).State; got != session.StateRevoked {
		t.Errorf("the family created inside the call is in state %d", got)
	}
	if err := s.admin.Del(ctx, s.sessions.holdKey(subject)).Err(); err != nil { // the hold ends before the next sign-in
		t.Fatal(err)
	}
	r, row := record(t, subject, at)
	w = between(0, func() {
		if n, err := s.sessions.RevokeSubject(ctx, subject, "", at); n != 0 || err != nil {
			t.Errorf("RevokeSubject before the Create = %d, %v", n, err)
		}
	})
	if err := s.sessions.Create(w.in(ctx), r, row, at); err != nil {
		t.Errorf("Create after a revoke: %v", err)
	}
	if got := s.get(t, r.Family).State; got != session.StatePending {
		t.Errorf("the family created after the call is in state %d", got)
	}
}

// One sign-in and one purge, in both orders: nothing of the subject is left.
func TestPurge_RacesCreate(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx := t.Context()
	for _, n := range []int{0, 1} {
		subject := name(t, "sub-")
		r, row := record(t, subject, at)
		var created error
		w := between(n, func() { created = s.sessions.Create(ctx, r, row, at) })
		if err := s.sessions.Purge(w.in(ctx), subject, at); err != nil {
			t.Fatal(err)
		}
		if n == 0 && created != nil || n == 1 && !only(created, session.ErrPurged) {
			t.Errorf("a Create before the script %d of a purge: %v", n, created)
		}
		s.purged(t, subject, &family{rec: r, digests: digests{row.Digest}})
	}
	subject := name(t, "sub-")
	r, row := record(t, subject, at)
	w := between(0, func() {
		if err := s.sessions.Purge(ctx, subject, at); err != nil {
			t.Error(err)
		}
	})
	if err := s.sessions.Create(w.in(ctx), r, row, at); !only(err, session.ErrPurged) {
		t.Errorf("a Create after a purge: %v", err)
	}
	s.purged(t, subject, &family{rec: r, digests: digests{row.Digest}})
}

// The index keys of a purged family stay until they expire. They name no subject and
// lead to no session, nor to a family that takes the id again.
func TestPurge_IndexKeysResolveToNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	s.rotate(t, f, at)
	if err := s.sessions.Purge(t.Context(), f.rec.Subject, at); err != nil {
		t.Fatal(err)
	}
	r, row := record(t, name(t, "sub-"), at)
	r.Family, row.Family = f.rec.Family, f.rec.Family
	if err := s.sessions.Create(t.Context(), r, row, at); err != nil {
		t.Fatal(err)
	}
	for _, d := range f.digests {
		v, err := s.admin.Get(t.Context(), s.sessions.indexKey(digestText(d))).Result()
		if err != nil || v != f.rec.Family {
			t.Errorf("the index key holds %q, %v; the test needs it to be there", v, err)
		}
		if s.held(t, d) {
			t.Error("a token of the purged family is found in the family that has its id now")
		}
	}
}

func TestList_SkipsPurgedAndExpiredMembers(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	long := s.active(t, subject, at)
	short := s.active(t, subject, at.Add(-time.Hour)) // expires an hour earlier
	s.pending(t, subject, at)
	gone := s.active(t, subject, at)
	if err := s.admin.Unlink(t.Context(), s.sessions.familyKey(gone.rec.Family)).Err(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now  time.Time
		want []string
	}{
		{at, []string{short.rec.Family, long.rec.Family}},
		{short.rec.ExpiresAt, []string{long.rec.Family}},
		{long.rec.ExpiresAt, nil},
	} {
		got, err := s.sessions.List(t.Context(), subject, tc.now)
		var ids []string
		for _, r := range got {
			ids = append(ids, r.Family)
			if r.Attrs != nil {
				t.Error("List answers attributes")
			}
		}
		if err != nil || !slices.Equal(ids, tc.want) {
			t.Errorf("List at %v = %v, %v, want %v", tc.now, ids, err, tc.want)
		}
	}
	if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
		t.Fatal(err)
	}
	if got, err := s.sessions.List(t.Context(), subject, at); len(got) != 0 || err != nil {
		t.Errorf("List of a purged subject = %d families, %v", len(got), err)
	}
}

// List reads the subject's set and then the sessions, in two trips. A sign-in that
// replaces a session between them leaves it with a set that has not the new one and a
// session that has ended: the package documentation says that it can answer none,
// although the subject was signed in all the time. A revoke does not rely on it.
func TestList_ReplacementBetweenItsTripsGivesNone(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	old := s.active(t, subject, at)
	var next *family
	w := between(1, func() {
		next = s.active(t, subject, at)
		if ok, err := s.sessions.Revoke(t.Context(), subject, old.rec.Family, at); !ok || err != nil {
			t.Error(ok, err)
		}
	})
	if got, err := s.sessions.List(w.in(ctx), subject, at); len(got) != 0 || err != nil {
		t.Errorf("List across a replacement = %d sessions, %v; the documentation says none", len(got), err)
	}
	if got, err := s.sessions.List(ctx, subject, at); len(got) != 1 || err != nil || got[0].Family != next.rec.Family {
		t.Errorf("List after it = %d sessions, %v, want the new one", len(got), err)
	}
	if n, err := s.sessions.RevokeSubject(ctx, subject, "", at); n != 1 || err != nil {
		t.Errorf("RevokeSubject = %d, %v, want 1", n, err)
	}
}

// List answers the families in the order the other stores give them: the oldest
// first, whatever each one's expiry.
func TestList_OrderOfTheOtherStores(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	model := sessiontest.NewMemoryStore()
	older, olderRow := record(t, subject, at)
	newer, newerRow := record(t, subject, at.Add(time.Second))
	older.ExpiresAt = at.Add(48 * time.Hour)
	newer.ExpiresAt = at.Add(24 * time.Hour)
	families := func(st interface {
		session.Store
		session.Lister
	}) []string {
		t.Helper()
		for _, f := range []struct {
			r   session.Record
			row session.TokenRow
		}{{older, olderRow}, {newer, newerRow}} {
			if err := st.Create(ctx, f.r, f.row, f.r.CreatedAt); err != nil {
				t.Fatal(err)
			}
			a := session.Activation{Family: f.r.Family, Digest: f.row.Digest}
			if ok, err := st.Activate(ctx, a, f.r.CreatedAt); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
		records, err := st.List(ctx, subject, at.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, 0, len(records))
		for _, r := range records {
			ids = append(ids, r.Family)
		}
		return ids
	}
	if got, want := families(s.sessions), families(model); !slices.Equal(got, want) {
		t.Errorf("List = %v, the memory store %v", got, want)
	}
}
