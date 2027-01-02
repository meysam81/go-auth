package oidcrp

import (
	"context"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Random histories of get, refetch, failed and heavy reads, eviction and clock steps.
// Invariants: a refetch never hands a caller a verdict (no error, and no document or the
// one it tried) while the last completed read of the place failed; and one provider asks
// one place early at most once a minute.
func TestCache_OutageModel(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	down := errors.New("down")
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 7))
		d := newDocuments(2 * time.Minute)
		now := instant
		failed := map[place]bool{}
		asked := map[floorKey]time.Time{}
		type sign struct {
			provider string
			at       place
			doc      *document
		}
		var open []sign
		read := func(at place, outcome int, reads *int) fetchDocument {
			return func(context.Context) (*document, error) {
				*reads++
				failed[at] = outcome == 0
				switch outcome {
				case 0:
					return nil, down
				case 1:
					return &document{metadata: metadata{issuer: strings.Repeat("a", maxShare)}}, nil
				}
				return &document{}, nil
			}
		}
		for step := range 200 {
			provider := "p" + strconv.Itoa(r.IntN(3))
			at := place{kind: keysDocument, url: "u" + strconv.Itoa(r.IntN(3))}
			outcome, reads := r.IntN(4), 0
			switch r.IntN(6) {
			case 0, 1:
				doc, err := d.get(t.Context(), provider, at, now, read(at, outcome, &reads))
				if err == nil {
					open = append(open, sign{provider, at, doc})
				}
			case 2, 3:
				if len(open) == 0 {
					continue
				}
				s := open[r.IntN(len(open))]
				doc, err := d.refetch(t.Context(), s.provider, s.at, s.doc, now, read(s.at, outcome, &reads))
				if err == nil && (doc == nil || doc == s.doc) && failed[s.at] {
					t.Fatalf("seed %d step %d: a verdict for %s %s while its last read failed", seed, step, s.provider, s.at.url)
				}
				if reads > 0 {
					key := floorKey{s.provider, s.at}
					if last, ok := asked[key]; ok && apart(now, last) < refetchFloor {
						t.Fatalf("seed %d step %d: asked again after %s", seed, step, apart(now, last))
					}
					asked[key] = now
				}
			case 4:
				now = now.Add(time.Duration(r.IntN(200)-40) * time.Second)
				// A floor a minute away from the clock is over, also if the clock comes back.
				for key, last := range asked {
					if apart(now, last) >= refetchFloor {
						delete(asked, key)
					}
				}
			case 5: // pressure: the provider drives out its own
				_, _ = d.get(t.Context(), provider, place{url: "fill" + strconv.Itoa(r.IntN(50))}, now, padded(maxShare/2)) //nolint:errcheck // what it reads is not asked for
			}
		}
	}
}
