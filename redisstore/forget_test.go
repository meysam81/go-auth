package redisstore

import (
	"slices"
	"testing"
	"time"
)

// A sign-in forgets the sessions that the server has dropped and no other, also when
// dropped and live ones lie side by side among those that the clock of the caller calls
// over: a live one that left the set would escape RevokeSubject and Purge (CWE-613).
func TestSubjectSet_ForgetsOnlyWhatTheServerDropped_CWE613(t *testing.T) {
	t.Parallel()
	for why, dropped := range map[string][]bool{
		"the first one is dropped": {true, false, false, true, false, true},
		"the first one is live":    {false, true, true, false, true, false},
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			subject := name(t, "sub-")
			var live []*family
			var want []string
			for i, gone := range dropped {
				// The set answers its members in the order in which they end.
				f := s.lasting(t, s.sessions, subject, at, time.Duration(i+1)*time.Hour)
				if gone {
					s.expire(t, s.sessions.familyKey(f.rec.Family), s.sessions.indexKey(digestText(f.head())))
					continue
				}
				live, want = append(live, f), append(want, f.rec.Family)
			}
			// By a clock this far ahead every one of them is over.
			f := s.lasting(t, s.sessions, subject, at.Add(wrong), month)
			live, want = append(live, f), append(want, f.rec.Family)
			got, err := s.admin.ZRange(t.Context(), s.sessions.subjectKey(subject), 0, -1).Result()
			slices.Sort(got)
			slices.Sort(want)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("the set holds %d sessions, %v, want the %d that the server has", len(got), err, len(want))
			}
			revokedAll(t, s.sessions, subject, live)
		})
	}
}
