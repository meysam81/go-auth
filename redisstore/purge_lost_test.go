package redisstore

import (
	"testing"
	"time"
)

// A server that takes over after a failover, or that starts from an older snapshot, lacks
// what the first script of a purge wrote, and the subject signs in before the second one
// runs. A Purge that reported success would leave that session active and in no set, where
// neither a RevokeSubject nor the next Purge finds it (CWE-613). So it fails, as often as
// that happens, and one that loses nothing erases every session, the new ones included.
func TestPurge_FirstScriptLostByTheServer_CWE613(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	written := func(subject string, _ []*family) []string {
		return []string{s.sessions.purgedKey(subject), s.sessions.purgingKey()}
	}
	for what, tc := range map[string]struct {
		lost  func(subject string, before []*family) []string
		opens func(t testing.TB, subject string, now time.Time) *family
	}{
		"both writes": {written, s.active},
		"both writes and every session before them": {func(subject string, before []*family) []string {
			keys := append(written(subject, before), s.sessions.subjectKey(subject))
			for _, f := range before {
				keys = append(keys, s.sessions.familyKey(f.rec.Family))
			}
			return keys
		}, s.active},
		// By hand, or by an eviction that CheckServer refuses. The mark still refuses the
		// session that begins.
		"the tombstone alone": {func(subject string, _ []*family) []string { return []string{s.sessions.purgedKey(subject)} }, s.pending},
	} {
		subject := name(t, "sub-")
		fams := []*family{s.active(t, subject, at)}
		for range 2 {
			w := between(1, func() {
				if err := s.admin.Del(t.Context(), tc.lost(subject, fams)...).Err(); err != nil {
					t.Fatal(err)
				}
				fams = append(fams, tc.opens(t, subject, at))
			})
			infrastructure(t, "a purge that lost "+what, s.sessions.Purge(w.in(t.Context()), subject, at))
			if w.count() != 2 {
				t.Fatalf("the purge that lost %s ran %d scripts, want 2", what, w.count())
			}
		}
		if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
			t.Errorf("Purge again after one that lost %s: %v", what, err)
		}
		s.purged(t, subject, fams...)
	}
}
