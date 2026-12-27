package redisstore

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// revocable is what both the store and the memory store of the suite do.
type revocable interface {
	session.RotatingStore
	session.Lister
	session.Purger
}

// A session of these tests lives a month. A clock that is wrong by more than that,
// either way, sees it as long over, or not begun.
const (
	month = 30 * 24 * time.Hour
	wrong = month + 24*time.Hour
	day   = 24 * time.Hour // what the set of a subject outlives its sessions by: the package comment says so
)

// lasting makes an active family that lives for life from now.
func (s *stores) lasting(t testing.TB, st session.Store, subject string, now time.Time, life time.Duration) *family {
	t.Helper()
	r, row := record(t, subject, now)
	r.ExpiresAt = now.Add(life)
	if err := st.Create(t.Context(), r, row, now); err != nil {
		t.Fatal(err)
	}
	f := &family{rec: r, digests: digests{row.Digest}}
	if ok, err := st.Activate(t.Context(), session.Activation{Family: r.Family, Digest: row.Digest, Fingerprint: "fp"}, now); !ok || err != nil {
		t.Fatalf("Activate = %v, %v", ok, err)
	}
	return f
}

// signIns runs check on a subject that signed in once by each of the clocks, on this
// store and on the memory store.
func signIns(t *testing.T, clocks []time.Duration, check func(t *testing.T, st revocable, subject string, fams []*family)) {
	t.Helper()
	s := newStores(t)
	for why, st := range map[string]revocable{"Redis": s.sessions, "Memory": sessiontest.NewMemoryStore()} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			subject := name(t, "sub-")
			fams := make([]*family, 0, len(clocks))
			for _, off := range clocks {
				fams = append(fams, s.lasting(t, st, subject, at.Add(off), month))
			}
			check(t, st, subject, fams)
		})
	}
}

// revokedAll: a revoke of the whole subject ends every session.
func revokedAll(t *testing.T, st revocable, subject string, fams []*family) {
	t.Helper()
	n, err := st.RevokeSubject(t.Context(), subject, "", at.Add(time.Second))
	if err != nil || n != len(fams) {
		t.Errorf("RevokeSubject = %d, %v, want %d", n, err, len(fams))
	}
	for i, f := range fams {
		if r, err := st.Get(t.Context(), f.rec.Family); err != nil || r.State != session.StateRevoked {
			t.Errorf("the session of sign-in %d is in state %d, %v, not revoked", i, r.State, err)
		}
	}
}

// purgedAll: a purged subject keeps no usable session.
func purgedAll(t *testing.T, st revocable, subject string, fams []*family) {
	t.Helper()
	if err := st.Purge(t.Context(), subject, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, f := range fams {
		if _, _, err := st.Lookup(t.Context(), f.digests); !errors.Is(err, store.ErrNotFound) {
			got, rotateErr := st.Rotate(t.Context(), f.rotation(t, f.head(), 1, at.Add(2*time.Second)), at.Add(2*time.Second))
			t.Errorf("after Purge the token of sign-in %d still looks up (%v) and Rotate answers outcome %d, %v", i, err, got.Outcome, rotateErr)
		}
	}
}

// One sign-in handled by an instance whose clock is wrong must not take a live session
// out of reach of a later revoke or purge of the whole subject (CWE-613). The sign-in
// that would forget a session is the one whose clock is ahead of the others.

var (
	ahead  = []time.Duration{0, wrong}
	behind = []time.Duration{-wrong, 0}
	jumps  = []time.Duration{0, wrong, 0, -wrong, 0, 2 * wrong, 0}
)

func TestRevokeSubject_AfterASignInByAClockAhead(t *testing.T) {
	t.Parallel()
	signIns(t, ahead, revokedAll)
}

func TestRevokeSubject_AfterASignInByAClockBehind(t *testing.T) {
	t.Parallel()
	signIns(t, behind, revokedAll)
}

func TestRevokeSubject_AfterAClockThatJumps(t *testing.T) {
	t.Parallel()
	signIns(t, jumps, revokedAll)
}

func TestPurge_AfterASignInByAClockAhead(t *testing.T) {
	t.Parallel()
	signIns(t, ahead, purgedAll)
}

func TestPurge_AfterASignInByAClockBehind(t *testing.T) {
	t.Parallel()
	signIns(t, behind, purgedAll)
}

func TestPurge_AfterAClockThatJumps(t *testing.T) {
	t.Parallel()
	signIns(t, jumps, purgedAll)
}

// The smallest clock error that once did it: the remaining life of the session and
// the margin of a minute.
func TestRevokeSubject_AfterASignInASecondPastTheMargin(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	victim := s.lasting(t, s.sessions, subject, at, time.Hour)
	s.lasting(t, s.sessions, subject, at.Add(time.Hour+margin+tick), time.Hour)
	list, err := s.sessions.List(t.Context(), subject, at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	listed := slices.ContainsFunc(list, func(r session.Record) bool { return r.Family == victim.rec.Family })
	n, err := s.sessions.RevokeSubject(t.Context(), subject, "", at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !listed || n != 2 {
		t.Errorf("the live session is listed: %v; RevokeSubject ended %d of 2", listed, n)
	}
}

// pass lets d of the server's time pass: every key ends d earlier, and those whose
// time that takes are gone.
func (s *stores) pass(t testing.TB, d time.Duration) {
	t.Helper()
	for _, key := range s.keys(t) {
		if end := s.expiry(t, key); end > 0 {
			if ok, err := s.admin.PExpireAt(t.Context(), key, time.UnixMilli((end - d).Milliseconds())).Result(); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
	}
}

// step moves the clock of the server forward to the instant to, and back. A server
// reclaims the keys that its clock passed in any order, so this is the worst one: every
// key that ended is gone, but for those of the sessions and of their tokens.
func (s *stores) step(t testing.TB, to time.Duration) {
	t.Helper()
	for _, key := range s.keys(t) {
		if strings.HasPrefix(key, s.sessions.familyKey("")) || strings.HasPrefix(key, s.sessions.indexKey("")) {
			continue
		}
		if end := s.expiry(t, key); end > 0 && end < to {
			s.expire(t, key)
		}
	}
}

// A step of the server's clock that is shorter than a day drops no set whose sessions
// come back when the clock does: a revoke and a purge of the whole subject miss none
// (CWE-613). The case that matters is a session near its end, which a short step passes.
func TestServerClock_AStepShorterThanADayHidesNoSession_CWE613(t *testing.T) {
	t.Parallel()
	open(t)
	const short = 10 * time.Minute
	for why, c := range map[string]struct {
		lives []time.Duration // of the sessions, in the order they begin
		age   time.Duration   // that has passed since
	}{
		"a short session":          {lives: []time.Duration{short}},
		"the longest one last":     {lives: []time.Duration{short, time.Hour, month}},
		"the longest one first":    {lives: []time.Duration{month, short}},
		"a long one near its end":  {lives: []time.Duration{month}, age: month - short},
		"two of them near the end": {lives: []time.Duration{month, month - time.Minute}, age: month - short},
	} {
		for _, d := range []time.Duration{time.Second, short + margin + time.Second, time.Hour, day - time.Hour, day - time.Second} {
			t.Run(why+"/"+d.String(), func(t *testing.T) {
				t.Parallel()
				s := newStores(t)
				for _, ends := range []func(*testing.T, revocable, string, []*family){revokedAll, purgedAll} {
					subject := name(t, "sub-")
					fams := make([]*family, 0, len(c.lives))
					for _, life := range c.lives {
						fams = append(fams, s.lasting(t, s.sessions, subject, at, life))
					}
					if c.age > 0 {
						s.pass(t, c.age)
					}
					s.step(t, s.instant(t)+d)
					if l, err := s.sessions.List(t.Context(), subject, at.Add(time.Second)); err != nil || len(l) != len(fams) {
						t.Errorf("List = %d sessions, %v, want %d", len(l), err, len(fams))
					}
					ends(t, s.sessions, subject, fams)
				}
			})
		}
	}
}

// The set of a subject ends a day after the last of its sessions, whoever signs in: not
// earlier, or a shorter step of the server's clock would hide one, and not later, since
// its key holds the subject's id.
func TestSubjectSet_OutlivesTheLongestSessionByADay(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	begin, last := s.instant(t), time.Duration(0)
	for i, c := range []struct{ life, off time.Duration }{
		{life: time.Hour},
		{life: time.Minute},
		{life: day + 2*time.Hour},
		{life: month},
		{life: time.Hour, off: wrong},
		{life: month, off: -wrong},
		{life: month + time.Hour, off: time.Hour},
		{life: 2 * month, off: -time.Hour},
		{life: time.Minute},
	} {
		f := s.lasting(t, s.sessions, subject, at.Add(c.off), c.life)
		last = max(last, s.expiry(t, s.sessions.familyKey(f.rec.Family)))
		took := s.instant(t) - begin
		if set := s.expiry(t, s.sessions.subjectKey(subject)); set < last+day || set > last+day+took {
			t.Errorf("after sign-in %d the set ends %v after the last session, want %v", i+1, set-last, day)
		}
	}
}

// The day that the set stays when no session is left: it names sessions that are gone,
// which nobody finds, and which the next sign-in forgets. Purge does not wait for it.
func TestSubjectSet_OutlivesItsSessionsEmpty(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	key := s.sessions.subjectKey(subject)
	const n = 3
	over := func() {
		t.Helper()
		for range n {
			f := s.active(t, subject, at)
			s.expire(t, s.sessions.familyKey(f.rec.Family), s.sessions.indexKey(digestText(f.head())))
		}
	}
	size := func(why string, want int64) {
		t.Helper()
		if got, err := s.admin.ZCard(ctx, key).Result(); err != nil || got != want {
			t.Errorf("%s: the set holds %d, %v, want %d", why, got, err, want)
		}
	}
	over()
	size("the sessions are over", n)
	if l, err := s.sessions.List(ctx, subject, at); err != nil || len(l) != 0 {
		t.Errorf("List = %d sessions, %v", len(l), err)
	}
	if ended, err := s.sessions.RevokeSubject(ctx, subject, "", at); err != nil || ended != 0 {
		t.Errorf("RevokeSubject = %d, %v", ended, err)
	}
	later := at.Add(day)
	f := s.active(t, subject, later)
	size("a sign-in", 1)
	if l, err := s.sessions.List(ctx, subject, later); err != nil || len(l) != 1 || l[0].Family != f.rec.Family {
		t.Errorf("List after a sign-in = %v, %v", l, err)
	}
	over()
	if err := s.sessions.Purge(ctx, subject, later); err != nil {
		t.Fatal(err)
	}
	if held, err := s.admin.Exists(ctx, key).Result(); err != nil || held != 0 {
		t.Errorf("after Purge the set is there: %d, %v", held, err)
	}
}

// A set that an earlier build wrote ends with its sessions. A sign-in extends it, to a
// day past the session that begins, if that is later: one whose session ends more than a
// day before the set leaves it as it is.
func TestSubjectSet_OfAnEarlierBuildIsExtendedByTheNextSignIn(t *testing.T) {
	t.Parallel()
	for life, extended := range map[time.Duration]bool{month: true, month - day + time.Hour: true, month - day - time.Hour: false} {
		s := newStores(t)
		subject := name(t, "sub-")
		key := s.sessions.subjectKey(subject)
		old := s.expiry(t, s.sessions.familyKey(s.lasting(t, s.sessions, subject, at, month).rec.Family))
		if ok, err := s.admin.PExpireAt(t.Context(), key, time.UnixMilli(old.Milliseconds())).Result(); !ok || err != nil {
			t.Fatal(ok, err)
		}
		begin := s.instant(t)
		f := s.lasting(t, s.sessions, subject, at, life)
		took := s.instant(t) - begin
		want := old
		if extended {
			want = s.expiry(t, s.sessions.familyKey(f.rec.Family)) + day
		}
		if set := s.expiry(t, key); set < want || set > want+took {
			t.Errorf("after a sign-in for %v the set ends %v after the old session, want %v", life, set-old, want-old)
		}
	}
}

// A refresh token whose index key ends before its session is unknown when it comes
// back, and its reuse ends nothing (RFC 9700, section 4.14.2). So the index key of a
// token lives as long as the family key, whatever the clock of the instance that
// rotates or re-keys shows, and none of these calls moves the end of the family key.
func TestIndexKeys_LiveAsLongAsTheFamilyWhoeverRotates(t *testing.T) {
	t.Parallel()
	open(t)
	for why, clock := range map[string][]time.Duration{
		"right":                     {0},
		"ahead by the margin":       {margin},
		"ahead by 61 seconds":       {margin + time.Second},
		"ahead by an hour":          {time.Hour},
		"ahead by 29 days":          {29 * day},
		"ahead until the last tick": {month - tick},
		"behind by an hour":         {-time.Hour},
		"behind by 400 days":        {-400 * day},
		"jumping":                   {29 * day, -time.Hour, margin + time.Second, 0, -400 * day, month - tick, time.Hour},
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			f := s.lasting(t, s.sessions, name(t, "sub-"), at, month)
			key := s.sessions.familyKey(f.rec.Family)
			fam, before := s.expiry(t, key), s.instant(t)
			for _, off := range clock {
				now := at.Add(off)
				s.rotate(t, f, now)
				s.rekey(t, f, now, now)
				s.rotate(t, f, now)
			}
			took := s.instant(t) - before
			if end := s.expiry(t, key); end != fam {
				t.Errorf("the calls moved the end of the family key by %v", end-fam)
			}
			for i, d := range f.digests {
				if index := s.expiry(t, s.sessions.indexKey(digestText(d))); index < fam || index > fam+took {
					t.Errorf("the index key of token %d ends %v after the family key, want 0", i, index-fam)
				}
			}
		})
	}
}

// The lifetime of a family key is set once, by Create. A script that writes a family
// afterwards writes fields only: a key that it re-stamped by the clock of its caller
// could end before its record, or outlive the set that RevokeSubject and Purge read.
func TestFamilyKey_EndIsSetOnceByCreate(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx := t.Context()
	f := s.active(t, name(t, "sub-"), at)
	key := s.sessions.familyKey(f.rec.Family)
	end := s.expiry(t, key)
	same := func(what string) {
		t.Helper()
		if got := s.expiry(t, key); got != end {
			t.Fatalf("%s moved the end of the family key by %v", what, got-end)
		}
	}
	later := at.Add(time.Hour)
	s.rotate(t, f, later)
	same("Rotate and Activate")
	if err := s.sessions.Touch(ctx, f.rec.Family, later.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	same("Touch")
	if ok, err := s.sessions.SetAttrs(ctx, f.rec.Family, s.get(t, f.rec.Family).AttrsRev, keyring.Sealed("v"), 1, later); !ok || err != nil {
		t.Fatal(ok, err)
	}
	same("SetAttrs")
	if n, err := s.sessions.EraseSuccessors(ctx, later.Add(time.Hour)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	same("EraseSuccessors")
	if ok, err := s.sessions.Revoke(ctx, f.rec.Subject, f.rec.Family, later); !ok || err != nil {
		t.Fatal(ok, err)
	}
	same("Revoke")
}

// Random sign-ins, lists, revokes and purges of a subject, by a clock that drifts and
// jumps both ways, answer as the memory store of the suite does.
func TestSubject_AgreesWithTheMemoryStore(t *testing.T) {
	t.Parallel()
	calls := 0
	for seed := range uint64(30) {
		calls += newStores(t).subjectAgrees(t, seed)
	}
	t.Logf("%d calls agree", calls)
}

func (s *stores) subjectAgrees(t *testing.T, seed uint64) (calls int) {
	t.Helper()
	ctx, r := t.Context(), rand.New(rand.NewPCG(seed, 11))
	model := sessiontest.NewMemoryStore()
	subject, now := name(t, "sub-"), at
	var ids []string
	for range 60 {
		calls++
		// No instant comes twice: List orders by it.
		now = now.Add(time.Duration(r.IntN(600)-300)*time.Second + time.Millisecond)
		if r.IntN(4) == 0 {
			now = at.Add(time.Duration(r.IntN(5)-2)*wrong + time.Duration(calls)*time.Millisecond)
		}
		switch op := r.IntN(20); {
		case op < 11:
			rec, row := record(t, subject, now)
			// Hours at least: the server drops a key by its own clock, which runs on.
			rec.ExpiresAt = now.Add(time.Duration(1+r.IntN(24*40)) * time.Hour)
			err, modelErr := s.sessions.Create(ctx, rec, row, now), model.Create(ctx, rec, row, now)
			if err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: Create = %v; the memory store %v", seed, calls, err, modelErr)
			}
			a := session.Activation{Family: rec.Family, Digest: row.Digest, Fingerprint: "fp"}
			if r.IntN(5) > 0 {
				ok, err := s.sessions.Activate(ctx, a, now)
				wanted, modelErr := model.Activate(ctx, a, now)
				if !ok || !wanted || err != nil || modelErr != nil {
					t.Fatalf("seed %d, call %d: Activate = %v, %v; the memory store %v, %v", seed, calls, ok, err, wanted, modelErr)
				}
			}
			ids = append(ids, rec.Family)
		case op < 16:
			got, err := s.sessions.List(ctx, subject, now)
			want, modelErr := model.List(ctx, subject, now)
			same := slices.EqualFunc(got, want, func(a, b session.Record) bool { return a.Family == b.Family })
			if !same || err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: List = %d sessions, %v; the memory store %d, %v", seed, calls, len(got), err, len(want), modelErr)
			}
		case op < 19:
			except := ""
			if len(ids) > 0 && r.IntN(2) == 0 {
				except = ids[r.IntN(len(ids))]
			}
			n, err := s.sessions.RevokeSubject(ctx, subject, except, now)
			wanted, modelErr := model.RevokeSubject(ctx, subject, except, now)
			if n != wanted || err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: RevokeSubject = %d, %v; the memory store %d, %v", seed, calls, n, err, wanted, modelErr)
			}
		default:
			err, modelErr := s.sessions.Purge(ctx, subject, now), model.Purge(ctx, subject, now)
			if err != nil || modelErr != nil {
				t.Fatalf("seed %d, call %d: Purge = %v; the memory store %v", seed, calls, err, modelErr)
			}
			subject = name(t, "sub-")
		}
		for i, id := range ids {
			got, err := s.sessions.Get(ctx, id)
			want, modelErr := model.Get(ctx, id)
			if got.State != want.State || errors.Is(err, store.ErrNotFound) != errors.Is(modelErr, store.ErrNotFound) {
				t.Fatalf("seed %d, call %d: Get of session %d = state %d, %v; the memory store %d, %v", seed, calls, i, got.State, err, want.State, modelErr)
			}
		}
	}
	return calls
}
