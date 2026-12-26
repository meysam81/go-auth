package redisstore

import (
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

type attemptCount = attempt.Count

var warm sync.Once

// raceClient is the shared client with its connections open.
func raceClient(t testing.TB) redis.UniversalClient {
	t.Helper()
	c := open(t).shared
	warm.Do(func() { hold(t, c) })
	return c
}

func flowHarness(t *testing.T, c redis.UniversalClient) flowtest.Harness {
	t.Helper()
	fresh := func(t *testing.T) *FlowStore {
		t.Helper()
		s, err := NewFlowStore(config(t, c))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return flowtest.Harness{
		New:    func(t *testing.T) store.FlowStore { t.Helper(); return fresh(t) },
		Seam:   func(t *testing.T, between func()) store.FlowStore { t.Helper(); return seamFlows{fresh(t), between} },
		Atomic: []string{"Put", "Take"},
	}
}

func counterHarness(t *testing.T, c redis.UniversalClient) attempttest.Harness {
	t.Helper()
	fresh := func(t *testing.T) *Counter {
		t.Helper()
		s, err := NewCounter(config(t, c))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return attempttest.Harness{
		New:          func(t *testing.T) attempt.Counter { t.Helper(); return fresh(t) },
		Capabilities: attempttest.Capabilities{Peek: true},
		Seam:         func(t *testing.T, between func()) attempt.Counter { t.Helper(); return seamCounts{fresh(t), between} },
		Atomic:       []string{"Hit"},
	}
}

func sessionHarness(t *testing.T, c redis.UniversalClient) sessiontest.Harness {
	t.Helper()
	fresh := func(t *testing.T) *SessionStore {
		t.Helper()
		s, err := NewSessionStore(config(t, c))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return sessiontest.Harness{
		New:          func(t *testing.T) session.Store { t.Helper(); return fresh(t) },
		NewSubject:   func(t *testing.T) string { t.Helper(); return name(t, "Subject-") },
		Capabilities: sessiontest.Capabilities{Rotate: true, Touch: true, List: true, Purge: true, Attrs: true},
		Seam:         func(t *testing.T, between func()) session.Store { t.Helper(); return seamSessions{fresh(t), between} },
		// Create, Lookup, RevokeSubject, Purge and EraseSuccessors take more than one step: a
		// competing call runs between them.
		Atomic: []string{"Activate", "Rekey", "Revoke", "Rotate", "Touch", "SetAttrs"},
	}
}

func TestFlowStore_PassesSuite(t *testing.T) {
	t.Parallel()
	flowtest.Suite(flowHarness(t, raceClient(t)))(t)
}

func TestCounter_PassesSuite(t *testing.T) {
	t.Parallel()
	attempttest.Suite(counterHarness(t, raceClient(t)))(t)
}

// Its subtest RevokeWinsAgainstARotationLoop is the attack of a holder who rotates
// without pause so that no revoke finds the family at rest (CWE-613).
func TestSessionStore_PassesSuite(t *testing.T) {
	t.Parallel()
	sessiontest.Suite(sessionHarness(t, raceClient(t)))(t)
}
