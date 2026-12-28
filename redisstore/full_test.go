package redisstore

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

// configure sets one setting of the server until the test ends. A test that cannot
// put it back fails, because every later test would run on another server.
func (s *server) configure(t testing.TB, setting, value string) {
	t.Helper()
	ctx := t.Context()
	old, err := s.admin.ConfigGet(ctx, setting).Result()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.admin.ConfigSet(contextOf(t), setting, old[setting]).Err(); err != nil {
			t.Errorf("%s was not put back: %v", setting, err)
		}
	})
	if err := s.admin.ConfigSet(ctx, setting, value).Err(); err != nil {
		t.Fatal(err)
	}
}

// fill makes the server refuse writes for want of memory: it holds twice what it may,
// so nothing that a call frees lets the next one through.
func (s *stores) fill(t testing.TB) {
	t.Helper()
	ctx, block, prefix := t.Context(), random(t, 1<<16), config(t, s.shared).Prefix // of a keyspace that is not looked at
	for range 256 {
		if err := s.admin.Set(ctx, name(t, prefix), block, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	info, err := s.admin.Info(ctx, "memory").Result()
	if err != nil {
		t.Fatal(err)
	}
	used, err := strconv.Atoi(infoField(info, "used_memory"))
	if err != nil {
		t.Fatal(err)
	}
	s.configure(t, "maxmemory", strconv.Itoa(used/2))
	if err := s.admin.Set(ctx, prefix, "x", time.Hour).Err(); err == nil || !strings.HasPrefix(err.Error(), "OOM") {
		t.Fatalf("a write to the full server: %v, want OOM", err)
	}
}

// Whoever fills the server with flows and counts must not be able to stop a revoke
// (CWE-770). What grants or counts is refused before it starts.
func TestFullServer_StillRevokes(t *testing.T) { //nolint:paralleltest // it fills the server
	s := newStores(t)
	s.load(t)
	all := calls(t, s, s, at)
	for _, c := range all {
		c.prepare(t)
	}
	reused := s.active(t, name(t, "sub-"), at)
	s.rotate(t, reused, at)
	late := at.Add(time.Hour)
	reuse := reused.rotation(t, reused.digests[0], 1, late)
	s.fill(t)
	refused := 0
	for _, c := range all {
		before := s.image(t)
		got, err := c.run(t.Context(), at)
		if c.full {
			if err != nil || !c.good(got) {
				t.Errorf("%s on a full server = %v, %v", c.name, got, err)
			}
			continue
		}
		refused++
		infrastructure(t, c.name, err)
		if err == nil || !strings.Contains(err.Error(), "OOM") || !nothing(got) {
			t.Errorf("%s on a full server = %v, %v, want it refused for want of memory", c.name, got, err)
		}
		s.unchanged(t, c.name, before)
	}
	if refused != 6 {
		t.Errorf("a full server refuses %d methods, want Put, Hit, Create, Activate, Rekey and SetAttrs", refused)
	}
	s.rotates(t, "a reuse on a full server", reuse, late, session.RotateReuseDetected)
	if got := s.get(t, reused.rec.Family).State; got != session.StateRevoked {
		t.Errorf("the family of a reused token is in state %d", got)
	}
}

// A server that takes no write refuses the re-key of a step-up, and then the session
// ends: nobody can tell from the error whether the new token was written. The person can
// not sign in again either before the server has room. Until then the revoke is what
// still works.
func TestFullServer_AStepUpEndsTheSession(t *testing.T) { //nolint:paralleltest // it fills the server
	s, m := newStores(t), manager(t)
	ctx, subject := t.Context(), name(t, "sub-")
	first, err := mint(ctx, m, s.sessions, subject, at)
	if err != nil {
		t.Fatal(err)
	}
	s.fill(t)
	_, err = stepUp(ctx, m, s.sessions, first.Session.Family, subject, at)
	infrastructure(t, "a step-up on a full server", err)
	if err == nil || !strings.Contains(err.Error(), "OOM") {
		t.Errorf("a step-up on a full server: %v, want it refused for want of memory", err)
	}
	if got := s.get(t, first.Session.Family).State; got != session.StateRevoked {
		t.Errorf("the session is in state %d after the step-up, want it revoked", got)
	}
	if _, err = m.Verify(ctx, s.sessions, credentials{}, first.Token, at); !errors.Is(err, session.ErrInvalidSession) {
		t.Errorf("the token the client still holds: %v, want it refused", err)
	}
	if _, err = mint(ctx, m, s.sessions, subject, at); err == nil || !strings.Contains(err.Error(), "OOM") {
		t.Errorf("a sign-in on a full server: %v, want it refused for want of memory", err)
	}
}
