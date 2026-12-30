package redisstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// sealed counts the families that hold a successor still.
func (s *stores) sealed(t *testing.T, n int) int {
	t.Helper()
	v := s.eval(t, `local held = 0
for i = 0, tonumber(ARGV[1]) - 1 do held = held + redis.call('HEXISTS', KEYS[1] .. i, 'x:d') end return held`, []string{s.sessions.familyKey("")}, n)
	held, ok := v.(int64)
	if !ok {
		t.Fatalf("the count is %v", v)
	}
	return int(held)
}

// pages is how many trips a scan of the server takes at the size EraseSuccessors asks for,
// and some more: other tests write keys meanwhile.
func (s *stores) pages(t *testing.T) int {
	t.Helper()
	n, err := open(t).admin.DBSize(t.Context()).Result()
	if err != nil {
		t.Fatal(err)
	}
	return int(n)/1000 + 200
}

// A sweep has to run at least once a minute, or the live token of a family stays readable
// for whoever holds the database and the ring. One that its deadline cuts off goes on where
// it stopped, so sweeps of which none is ever finished still reach every family (CWE-459).
//
// The deadline is stood in for by a number of commands, so that no clock decides.
func TestEraseSuccessors_CutOffRunsReachEveryFamily_CWE459(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ families, budget int }{
		"inside one page": {100, 60}, "one command at a time": {20, 1}, "over many pages": {3_000, 700},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			s.load(t)
			s.successors(t, tc.families, at)
			// One pass and what the last run of it has left over.
			most := (tc.families+s.pages(t))/tc.budget + 2
			runs, erased := 0, 0
			for ; runs < most && s.sealed(t, tc.families) > 0; runs++ {
				w := &watch{stop: tc.budget}
				n, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick))
				infrastructure(t, "a sweep that is cut off", err)
				if !errors.Is(err, errStopped) {
					t.Fatalf("run %d was not cut off: %v", runs+1, err)
				}
				erased += n
			}
			if left := s.sealed(t, tc.families); left != 0 || erased != tc.families {
				t.Errorf("after %d runs of %d commands %d of %d successors are left, and %d were erased", runs, tc.budget, left, tc.families, erased)
			}
		})
	}
}

// The same with a real deadline that is always shorter than a pass, over families that
// rotate again while the sweeps run.
func TestEraseSuccessors_FamiliesThatRotateMeanwhileAreReached_CWE459(t *testing.T) {
	t.Parallel()
	const families, budget = 300, 90
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	perPass := (families+s.pages(t))/budget + 2
	for run := range 3 * perPass {
		if run%perPass == 0 { // each of them has a new successor
			s.successors(t, families, at)
		}
		w := &watch{stop: budget}
		if _, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); !errors.Is(err, errStopped) {
			t.Fatalf("run %d: %v", run+1, err)
		}
		if (run+1)%perPass == 0 {
			if left := s.sealed(t, families); left != 0 {
				t.Fatalf("%d successors are left after %d runs", left, perPass)
			}
		}
	}
}

// A run that is given the time finishes what an earlier one left and then goes over all
// families: those it had passed can have a successor to erase by now.
func TestEraseSuccessors_AWholeRunAfterACutOffReachesAll_CWE459(t *testing.T) {
	t.Parallel()
	const families = 50
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	// Cut off at the script of a family, however many pages the scan of this server takes.
	begun := 0
	w := &watch{fail: func(cmd redis.Cmder) bool {
		if scriptOf(cmd) == eraseScript {
			begun++
		}
		return begun > families/2
	}}
	if done, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); !errors.Is(err, errStopped) || done == 0 {
		t.Fatalf("the first run was not cut off among the families: erased %d, %v", done, err)
	}
	s.sessions.place.left = s.sessions.place.left[:min(len(s.sessions.place.left), 5)]
	s.successors(t, families, at)
	n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick))
	if err != nil || n != families || s.sealed(t, families) != 0 {
		t.Errorf("EraseSuccessors = %d, %v, and %d are left", n, err, s.sealed(t, families))
	}
	if s.sessions.place.cursor != "" || len(s.sessions.place.left) != 0 {
		t.Errorf("a finished run leaves the position %q with %d keys", s.sessions.place.cursor, len(s.sessions.place.left))
	}
}

// A family whose fields nobody can read is reported and holds up no other.
func TestEraseSuccessors_ADamagedFamilyHoldsUpNoOther(t *testing.T) {
	t.Parallel()
	const families = 40
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	s.eval(t, `redis.call('DEL', KEYS[1]) return redis.call('SET', KEYS[1], 'x')`, []string{s.sessions.familyKey("7")})
	s.eval(t, `return redis.call('HSET', KEYS[1], 'r:d', 'no instant')`, []string{s.sessions.familyKey("23")})
	failed := 0
	for range 3 { // one for each of the two, and one that ends the pass
		_, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick))
		infrastructure(t, "a sweep over a damaged family", err)
		if err == nil || !strings.Contains(err.Error(), "WRONGTYPE") && !strings.Contains(err.Error(), "compare") {
			t.Fatalf("a sweep over a damaged family: %v", err)
		}
		failed++
	}
	s.eval(t, `redis.call('HDEL', KEYS[2], 'x:d') return redis.call('DEL', KEYS[1])`, []string{s.sessions.familyKey("7"), s.sessions.familyKey("23")})
	if left := s.sealed(t, families); left != 0 {
		t.Errorf("%d successors are left after %d runs", left, failed)
	}
}

// answered is an error the server sends.
type answered string

func (e answered) Error() string { return string(e) }
func (answered) RedisError()     {}

// A server that is busy with a long script, that loads its data or whose slot moves answers
// every call with an error for a while. It says nothing about the page or the family of the
// call, so the place stays: given up, a sweep would begin again each time and never reach
// the rest (CWE-459).
func TestEraseSuccessors_ATransientAnswerKeepsThePlace_CWE459(t *testing.T) {
	t.Parallel()
	const families, budget = 40, 25
	for _, reply := range []answered{
		"BUSY Redis is busy running a script.", "LOADING Redis is loading the dataset in memory", "TRYAGAIN Multiple keys request during rehashing of slot",
		"CLUSTERDOWN The cluster is down", "READONLY You can't write against a read only replica.", "OOM command not allowed when used memory > 'maxmemory'.",
	} {
		s := newStores(t)
		s.load(t)
		s.successors(t, families, at)
		w := &watch{stop: budget}
		if _, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); !errors.Is(err, errStopped) {
			t.Fatal(err)
		}
		place := func() (string, int) { return s.sessions.place.cursor, len(s.sessions.place.left) }
		for _, name := range []string{"evalsha", "scan"} {
			if name == "scan" { // the page is done, and more of them follow
				s.sessions.place.cursor, s.sessions.place.left = "17", nil
			}
			cursor, left := place()
			if name == "evalsha" && left == 0 {
				continue // the page of this server ended with the budget
			}
			_, err := s.sessions.EraseSuccessors((&watch{refuse: func(cmd redis.Cmder) error {
				if cmd.Name() == name {
					return reply
				}
				return nil
			}}).in(t.Context()), at.Add(tick))
			infrastructure(t, string(reply), err)
			if c, l := place(); c != cursor || l != left {
				t.Errorf("%s to %s: the place is %q with %d keys, and was %q with %d", reply, name, c, l, cursor, left)
			}
		}
		s.sessions.place.forget(s.sessions.place.node)
		if _, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick)); err != nil || s.sealed(t, families) != 0 {
			t.Errorf("%s: after it %d are left, %v", reply, s.sealed(t, families), err)
		}
	}
}

// Of two runs at once one holds the place and keeps it: what the other does, wherever it
// is cut off, takes nothing back of what was passed.
func TestEraseSuccessors_TwoAtOnceKeepThePlace_CWE459(t *testing.T) {
	t.Parallel()
	const families, budget = 100, 60
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	inside := false
	w := &watch{stop: budget, before: map[int]func(redis.Cmder){budget - 1: func(redis.Cmder) {
		inside = true
		other := &watch{stop: 2}
		if _, err := s.sessions.EraseSuccessors(other.in(context.WithoutCancel(t.Context())), at.Add(tick)); !errors.Is(err, errStopped) {
			t.Errorf("the run inside: %v", err)
		}
		// It begins at the first page: with the keys of the run around it, one of the two
		// would take away a key that the other had not looked at.
		if first := other.names(); len(first) == 0 || first[0] != "scan" {
			t.Errorf("the run inside sends %v, want a scan first", first)
		}
	}}}
	_, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick))
	if !errors.Is(err, errStopped) || !inside {
		t.Fatalf("the run around it: %v, overlapped %t", err, inside)
	}
	left := s.sealed(t, families)
	w = &watch{stop: budget}
	if _, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); err != nil && !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if after := s.sealed(t, families); after > max(0, left-budget/2) {
		t.Errorf("the run after them erased %d of %d", left-after, left)
	}
}

// A place on another node, or one the server does not know, is given up and the pass
// begins again: it would hold every later sweep back.
func TestEraseSuccessors_BeginsAgainWhereThePlaceIsNone(t *testing.T) {
	t.Parallel()
	const families = 10
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	s.sessions.place.node, s.sessions.place.cursor, s.sessions.place.left = "elsewhere:1", "12345", []string{s.sessions.familyKey("none")}
	w := &watch{}
	if n, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); n != families || err != nil {
		t.Errorf("after another node: %d, %v", n, err)
	}
	if first := w.names(); len(first) == 0 || first[0] != "scan" {
		t.Errorf("the calls are %v, want the scan first", first)
	}
	s.successors(t, families, at)
	s.sessions.place.cursor = "no cursor"
	_, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick))
	infrastructure(t, "a cursor the server refuses", err)
	if err == nil {
		t.Fatal("the server takes any cursor, and the test shows nothing")
	}
	if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick)); n != families || err != nil {
		t.Errorf("after a cursor the server refused: %d, %v", n, err)
	}
}

// The position is of the store and not of the server, so each instance has its own, and
// the instant of the call decides also for what an earlier one left.
func TestEraseSuccessors_LeftOverIsJudgedByTheNewInstant(t *testing.T) {
	t.Parallel()
	const families = 20
	s := newStores(t)
	s.load(t)
	s.successors(t, families, at)
	w := &watch{fail: func(cmd redis.Cmder) bool { return scriptOf(cmd) == eraseScript }}
	if _, err := s.sessions.EraseSuccessors(w.in(t.Context()), at.Add(tick)); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(-time.Hour)); n != 0 || err != nil || s.sealed(t, families) != families {
		t.Errorf("before any was rotated: %d, %v", n, err)
	}
}
