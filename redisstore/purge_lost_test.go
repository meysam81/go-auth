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
		// Without an error nothing would refuse the next sign-in of a subject that is purged.
		"both writes while nobody signs in": {written, nil},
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
				if tc.opens != nil {
					fams = append(fams, tc.opens(t, subject, at))
				}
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

// The same loss while two purges of the subject overlap: the one that lost its first script
// finds the tombstone that the other wrote after the sign-in. If it took that for its own, it
// would remove the mark and the set, and when the other stops halfway no later Purge would
// find the session that began in between (CWE-613).
func TestPurge_FirstScriptLostWhileAnotherPurgeBegins_CWE613(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	fams := []*family{s.active(t, subject, at)}
	w := between(1, func() {
		if err := s.admin.Del(t.Context(), s.sessions.purgedKey(subject), s.sessions.purgingKey()).Err(); err != nil {
			t.Fatal(err)
		}
		fams = append(fams, s.active(t, subject, at))
		s.stopPurge(t, subject, at)
	})
	infrastructure(t, "a purge that finds the tombstone of another", s.sessions.Purge(w.in(t.Context()), subject, at))
	if !s.marked(t, subject) {
		t.Error("the mark of the purge that stopped is gone")
	}
	if err := s.sessions.Purge(t.Context(), subject, at); err != nil {
		t.Errorf("Purge again: %v", err)
	}
	s.purged(t, subject, fams...)
}

// Only a session that began fails a purge. One that the first script answered and that is
// revoked, has expired or has left the set before the second script does not.
func TestPurge_ASessionThatGoesMeanwhileFailsNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	fams := []*family{s.active(t, subject, at), s.active(t, subject, at), s.active(t, subject, at), s.pending(t, subject, at)}
	w := between(1, func() {
		if ok, err := s.sessions.Revoke(t.Context(), subject, fams[0].rec.Family, at); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if err := s.admin.Del(t.Context(), s.sessions.familyKey(fams[1].rec.Family)).Err(); err != nil {
			t.Fatal(err)
		}
		if err := s.admin.ZRem(t.Context(), s.sessions.subjectKey(subject), fams[1].rec.Family, fams[2].rec.Family).Err(); err != nil {
			t.Fatal(err)
		}
	})
	if err := s.sessions.Purge(w.in(t.Context()), subject, at); err != nil {
		t.Errorf("Purge = %v", err)
	}
	if w.count() != 2 {
		t.Fatalf("the purge ran %d scripts, want 2", w.count())
	}
	s.purged(t, subject, fams...)

	gone := name(t, "sub-") // every session of it has gone, and the set with them
	last := s.active(t, gone, at)
	w = between(1, func() {
		if err := s.admin.Del(t.Context(), s.sessions.subjectKey(gone), s.sessions.familyKey(last.rec.Family)).Err(); err != nil {
			t.Fatal(err)
		}
	})
	if err := s.sessions.Purge(w.in(t.Context()), gone, at); err != nil {
		t.Errorf("Purge of a subject without a set = %v", err)
	}
	s.purged(t, gone, last)
}
