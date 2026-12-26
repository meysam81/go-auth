package redisstore

import (
	"bytes"
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// call is one method of a store on a record of its own, with arguments that
// succeed once prepare has run.
type call struct {
	name    string // type and method
	prepare func(t testing.TB)
	run     func(ctx context.Context, now time.Time) (any, error)
	good    func(got any) bool // whether the answer is that of a success
	writes  []*script          // in the order they are sent
	full    bool               // whether a full server runs it
	timed   bool               // whether it takes an instant
}

// found is what Lookup answers.
type found struct {
	Record session.Record
	Row    session.TokenRow
}

func done(got any) bool { return got == nil }
func yes(got any) bool  { return got == true }

// calls lists every method of the three stores. The records are written through
// healthy, and the calls go through s.
func calls(t testing.TB, healthy, s *stores, now time.Time) []call {
	t.Helper()
	none := func(testing.TB) {}
	id, key, f := name(t, "flow-"), name(t, "key-"), flow(t, now.Add(time.Hour))
	hit := func(t testing.TB) {
		t.Helper()
		if _, err := healthy.counts.Hit(t.Context(), key, time.Hour, now); err != nil {
			t.Fatal(err)
		}
	}
	taken := name(t, "flow-")
	list := []call{
		{
			name: "FlowStore.Put", prepare: none, writes: []*script{putScript}, timed: true, good: done,
			run: func(ctx context.Context, now time.Time) (any, error) { return nil, s.flows.Put(ctx, id, f, now) },
		},
		{
			name: "FlowStore.Take", writes: []*script{takeScript}, timed: true, full: true,
			prepare: func(t testing.TB) {
				t.Helper()
				if err := healthy.flows.Put(t.Context(), taken, f, now); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx context.Context, now time.Time) (any, error) { return s.flows.Take(ctx, taken, f.Kind, now) },
			good: func(got any) bool {
				g, ok := got.(store.Flow)
				return ok && g.Kind == f.Kind && bytes.Equal(g.Payload, f.Payload) && g.ExpiresAt.Equal(f.ExpiresAt)
			},
		},
		{
			name: "Counter.Hit", prepare: hit, writes: []*script{hitScript}, timed: true,
			run: func(ctx context.Context, now time.Time) (any, error) { return s.counts.Hit(ctx, key, time.Hour, now) },
			good: func(got any) bool {
				c, ok := got.(attempt.Count)
				return ok && c.N == 2 && c.ResetAt.Equal(now.Add(time.Hour))
			},
		},
		{
			name: "Counter.Peek", prepare: hit, timed: true, full: true,
			run: func(ctx context.Context, now time.Time) (any, error) { return s.counts.Peek(ctx, key, now) },
			good: func(got any) bool {
				c, ok := got.(attempt.Count)
				return ok && c.N > 0 && c.ResetAt.Equal(now.Add(time.Hour))
			},
		},
		{
			name: "Counter.Reset", prepare: hit, full: true, good: done,
			run: func(ctx context.Context, _ time.Time) (any, error) { return nil, s.counts.Reset(ctx, key) },
		},
	}
	return slices.Concat(list, sessionCalls(t, healthy, s, now))
}

func sessionCalls(t testing.TB, healthy, s *stores, now time.Time) []call {
	t.Helper()
	type made struct {
		subject string
		rec     session.Record
		row     session.TokenRow
	}
	build := func() made {
		subject := name(t, "sub-")
		r, row := record(t, subject, now)
		return made{subject, r, row}
	}
	pending := func(m made) func(testing.TB) {
		return func(t testing.TB) {
			t.Helper()
			if err := healthy.sessions.Create(t.Context(), m.rec, m.row, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	live := func(m made) func(testing.TB) {
		return func(t testing.TB) {
			t.Helper()
			pending(m)(t)
			healthy.activate(t, &family{rec: m.rec, digests: digests{m.row.Digest}}, now)
		}
	}
	id := func(m made) *family { return &family{rec: m.rec, digests: digests{m.row.Digest}} }

	create, activate, get, lookup, rekey, revoke, everywhere := build(), build(), build(), build(), build(), build(), build()
	rotate, erase, touch, list, purge, attrs := build(), build(), build(), build(), build(), build()
	k := id(rekey).rekeying(t, 1, now, now.Add(-time.Minute))
	r := id(rotate).rotation(t, rotate.row.Digest, 1, now)
	value := newSealed(t)
	return []call{
		{
			name: "SessionStore.Create", prepare: func(testing.TB) {}, writes: []*script{createScript}, timed: true, good: done,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return nil, s.sessions.Create(ctx, create.rec, create.row, now)
			},
		},
		{
			name: "SessionStore.Activate", prepare: pending(activate), writes: []*script{activateScript}, timed: true, good: yes,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return s.sessions.Activate(ctx, session.Activation{Family: activate.rec.Family, Digest: activate.row.Digest}, now)
			},
		},
		{
			name: "SessionStore.Get", prepare: live(get), full: true,
			run:  func(ctx context.Context, _ time.Time) (any, error) { return s.sessions.Get(ctx, get.rec.Family) },
			good: func(got any) bool { g, ok := got.(session.Record); return ok && g.Subject == get.subject },
		},
		{
			name: "SessionStore.Lookup", prepare: live(lookup), full: true,
			run: func(ctx context.Context, _ time.Time) (any, error) {
				r, row, err := s.sessions.Lookup(ctx, digests{lookup.row.Digest})
				return found{r, row}, err
			},
			good: func(got any) bool {
				g, ok := got.(found)
				return ok && g.Record.Subject == lookup.subject && g.Row.State == session.TokenCurrent
			},
		},
		{
			name: "SessionStore.Rekey", prepare: live(rekey), writes: []*script{rekeyScript}, timed: true, good: yes,
			run: func(ctx context.Context, now time.Time) (any, error) { return s.sessions.Rekey(ctx, k, now) },
		},
		{
			name: "SessionStore.Touch", prepare: live(touch), writes: []*script{touchScript}, timed: true, full: true, good: done,
			run: func(ctx context.Context, now time.Time) (any, error) {
				if !now.IsZero() {
					now = now.Add(time.Second)
				}
				return nil, s.sessions.Touch(ctx, touch.rec.Family, now)
			},
		},
		{
			name: "SessionStore.SetAttrs", prepare: live(attrs), writes: []*script{setAttrsScript}, timed: true, good: yes,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return s.sessions.SetAttrs(ctx, attrs.rec.Family, 1, value, 8, now)
			},
		},
		{
			name: "SessionStore.Rotate", prepare: live(rotate), writes: []*script{rotateScript}, timed: true, full: true,
			run: func(ctx context.Context, now time.Time) (any, error) { return s.sessions.Rotate(ctx, r, now) },
			good: func(got any) bool {
				g, ok := got.(session.RotateResult)
				return ok && g.Outcome == session.RotateRotated
			},
		},
		{
			name: "SessionStore.EraseSuccessors", writes: []*script{eraseScript}, timed: true, full: true,
			prepare: func(t testing.TB) {
				t.Helper()
				live(erase)(t)
				healthy.rotate(t, id(erase), now)
			},
			run: func(ctx context.Context, now time.Time) (any, error) {
				if !now.IsZero() {
					now = now.Add(time.Second)
				}
				return s.sessions.EraseSuccessors(ctx, now)
			},
			good: func(got any) bool { n, ok := got.(int); return ok && n >= 1 },
		},
		{
			name: "SessionStore.Revoke", prepare: live(revoke), writes: []*script{revokeScript}, timed: true, full: true, good: yes,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return s.sessions.Revoke(ctx, revoke.subject, revoke.rec.Family, now)
			},
		},
		{
			name: "SessionStore.RevokeSubject", prepare: live(everywhere), writes: []*script{revokeSubjectScript}, timed: true, full: true,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return s.sessions.RevokeSubject(ctx, everywhere.subject, "", now)
			},
			good: func(got any) bool { return got == 1 },
		},
		{
			name: "SessionStore.List", prepare: live(list), timed: true, full: true,
			run: func(ctx context.Context, now time.Time) (any, error) { return s.sessions.List(ctx, list.subject, now) },
			good: func(got any) bool {
				g, ok := got.([]session.Record)
				return ok && len(g) == 1 && g[0].Family == list.rec.Family
			},
		},
		{
			name: "SessionStore.Purge", prepare: live(purge), writes: []*script{purgeBeginScript, purgeEndScript}, timed: true, full: true, good: done,
			run: func(ctx context.Context, now time.Time) (any, error) {
				return nil, s.sessions.Purge(ctx, purge.subject, now)
			},
		},
	}
}

// nothing reports whether an answer grants nothing.
func nothing(got any) bool { return got == nil || reflect.ValueOf(got).IsZero() }

// refusal is an answer that changes nothing.
type refusal struct {
	name, why string // the method, and why it refuses
	// set writes the records of s and returns the call.
	set  func(t *testing.T, s *stores) func(ctx context.Context) (any, error)
	want error // the sentinel, or errAny for an infrastructure error, or nil for an answer
	got  any   // the answer beside no error
}

type anyError struct{}

func (anyError) Error() string { return "an error that matches no sentinel" }

var errAny = anyError{}

// ended leaves a family of each kind that is not live.
func (s *stores) revoked(t testing.TB, now time.Time) *family {
	t.Helper()
	f := s.active(t, name(t, "sub-"), now)
	if ok, err := s.sessions.Revoke(t.Context(), f.rec.Subject, f.rec.Family, now); !ok || err != nil {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	return f
}

// stopPurge begins a purge of the subject and stops it after its first script.
func (s *stores) stopPurge(t testing.TB, subject string, now time.Time) {
	t.Helper()
	w := &watch{stop: 1}
	infrastructure(t, "a purge that is stopped", s.sessions.Purge(w.in(t.Context()), subject, now))
	if w.count() != 1 {
		t.Fatalf("the purge was stopped after %d scripts, want 1", w.count())
	}
}

func (s *stores) purging(t testing.TB, now time.Time) *family {
	t.Helper()
	f := s.active(t, name(t, "sub-"), now)
	s.stopPurge(t, f.rec.Subject, now)
	return f
}

func refusals() []refusal {
	return slices.Concat(recordRefusals(), sessionRefusals(), rotateRefusals())
}

func recordRefusals() []refusal {
	put := func(t *testing.T, s *stores) (string, store.Flow) {
		t.Helper()
		id, f := name(t, "flow-"), flow(t, at.Add(time.Hour))
		if err := s.flows.Put(t.Context(), id, f, at); err != nil {
			t.Fatal(err)
		}
		return id, f
	}
	take := func(why string, kind string, now time.Time, uses int) refusal {
		return refusal{"FlowStore.Take", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id, f := put(t, s)
			for range uses {
				if _, err := s.flows.Take(t.Context(), id, f.Kind, at); err != nil {
					t.Fatal(err)
				}
			}
			return func(ctx context.Context) (any, error) { return s.flows.Take(ctx, id, kind, now) }
		}, store.ErrNotFound, nil}
	}
	hit := func(t *testing.T, s *stores) {
		t.Helper()
		if _, err := s.counts.Hit(t.Context(), "k", time.Hour, at); err != nil {
			t.Fatal(err)
		}
	}
	broken := func(field string) func(*testing.T, *stores) func(context.Context) (any, error) {
		return func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			hit(t, s)
			s.eval(t, `return redis.call('HDEL', KEYS[1], ARGV[1])`, []string{s.counts.attemptKey("k")}, field)
			return func(ctx context.Context) (any, error) { return s.counts.Hit(ctx, "k", time.Hour, at) }
		}
	}
	return []refusal{
		{"FlowStore.Put", "a flow under the id", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id, f := put(t, s)
			return func(ctx context.Context) (any, error) { return nil, s.flows.Put(ctx, id, f, at.Add(time.Hour-tick)) }
		}, store.ErrDuplicate, nil},
		{"FlowStore.Put", "a consumed flow under the id", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id, f := put(t, s)
			if _, err := s.flows.Take(t.Context(), id, f.Kind, at); err != nil {
				t.Fatal(err)
			}
			return func(ctx context.Context) (any, error) { return nil, s.flows.Put(ctx, id, f, at) }
		}, store.ErrDuplicate, nil},
		{"FlowStore.Take", "no flow", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			return func(ctx context.Context) (any, error) { return s.flows.Take(ctx, "none", "test.v1", at) }
		}, store.ErrNotFound, nil},
		take("another kind", "test.v2", at, 0),
		take("a used flow", "test.v1", at, 1),
		take("an expired flow", "test.v1", at.Add(time.Hour), 0),
		{"Counter.Hit", "a count without a number", broken("n"), errAny, nil},
		{"Counter.Hit", "a count without a close", broken("reset_at"), errAny, nil},
		{"Counter.Peek", "a window that has closed", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			hit(t, s)
			return func(ctx context.Context) (any, error) { return s.counts.Peek(ctx, "k", at.Add(time.Hour)) }
		}, nil, attempt.Count{}},
		{"Counter.Reset", "an unknown key", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			hit(t, s)
			return func(ctx context.Context) (any, error) { return nil, s.counts.Reset(ctx, "other") }
		}, nil, nil},
	}
}

func sessionRefusals() []refusal {
	expired := at.Add(12 * time.Hour)
	create := func(why string, want error, change func(t *testing.T, s *stores, f *family, r *session.Record, row *session.TokenRow)) refusal {
		return refusal{"SessionStore.Create", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			f := s.active(t, name(t, "sub-"), at)
			r, row := record(t, name(t, "sub-"), at)
			change(t, s, f, &r, &row)
			return func(ctx context.Context) (any, error) { return nil, s.sessions.Create(ctx, r, row, at) }
		}, want, nil}
	}
	activate := func(why string, now time.Time, f func(t *testing.T, s *stores) (*family, session.Activation)) refusal {
		return refusal{"SessionStore.Activate", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			_, a := f(t, s)
			return func(ctx context.Context) (any, error) { return s.sessions.Activate(ctx, a, now) }
		}, nil, false}
	}
	of := func(f *family) session.Activation { return session.Activation{Family: f.rec.Family, Digest: f.head()} }
	rekey := func(why string, now time.Time, want error, set func(t *testing.T, s *stores) (*family, session.Rekey)) refusal {
		return refusal{"SessionStore.Rekey", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			_, k := set(t, s)
			return func(ctx context.Context) (any, error) { return s.sessions.Rekey(ctx, k, now) }
		}, want, false}
	}
	keyed := func(t *testing.T, f *family) (*family, session.Rekey) {
		t.Helper()
		k := f.rekeying(t, 1, at, at)
		return f, k
	}
	revoke := func(why string, set func(t *testing.T, s *stores) (string, string)) refusal {
		return refusal{"SessionStore.Revoke", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			subject, id := set(t, s)
			return func(ctx context.Context) (any, error) { return s.sessions.Revoke(ctx, subject, id, at) }
		}, nil, false}
	}
	touch := func(why string, seen time.Time, f func(s *stores, t *testing.T) *family) refusal {
		return refusal{"SessionStore.Touch", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id := f(s, t).rec.Family
			return func(ctx context.Context) (any, error) { return nil, s.sessions.Touch(ctx, id, seen) }
		}, nil, nil}
	}
	attrs := func(why string, now time.Time, rev uint64, f func(s *stores, t *testing.T) *family) refusal {
		return refusal{"SessionStore.SetAttrs", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id, value := f(s, t).rec.Family, newSealed(t)
			return func(ctx context.Context) (any, error) { return s.sessions.SetAttrs(ctx, id, rev, value, 9, now) }
		}, nil, false}
	}
	get := func(why string, f func(s *stores, t *testing.T) *family) refusal {
		return refusal{"SessionStore.Get", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			id := f(s, t).rec.Family
			return func(ctx context.Context) (any, error) { return s.sessions.Get(ctx, id) }
		}, store.ErrNotFound, nil}
	}
	lookup := func(why string, d func(s *stores, t *testing.T) digests) refusal {
		return refusal{"SessionStore.Lookup", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			asked := d(s, t)
			return func(ctx context.Context) (any, error) {
				r, row, err := s.sessions.Lookup(ctx, asked)
				return found{r, row}, err
			}
		}, store.ErrNotFound, nil}
	}
	live := func(s *stores, t *testing.T) *family { t.Helper(); return s.active(t, name(t, "sub-"), at) }
	pending := func(s *stores, t *testing.T) *family { t.Helper(); return s.pending(t, name(t, "sub-"), at) }
	revoked := func(s *stores, t *testing.T) *family { t.Helper(); return s.revoked(t, at) }
	purging := func(s *stores, t *testing.T) *family { t.Helper(); return s.purging(t, at) }
	unknown := func(_ *stores, t *testing.T) *family {
		t.Helper()
		return &family{rec: session.Record{Family: name(t, "fam-"), Subject: name(t, "sub-")}, digests: digests{newDigest(t)}}
	}
	return []refusal{
		create("a purged subject", session.ErrPurged, func(t *testing.T, s *stores, f *family, r *session.Record, _ *session.TokenRow) {
			t.Helper()
			if err := s.sessions.Purge(t.Context(), f.rec.Subject, at); err != nil {
				t.Fatal(err)
			}
			r.Subject = f.rec.Subject
		}),
		create("a subject that is being purged", session.ErrPurged, func(t *testing.T, s *stores, f *family, r *session.Record, _ *session.TokenRow) {
			t.Helper()
			s.stopPurge(t, f.rec.Subject, at)
			r.Subject = f.rec.Subject
		}),
		create("a held subject", errAny, func(t *testing.T, s *stores, _ *family, r *session.Record, _ *session.TokenRow) {
			t.Helper()
			s.hold(t, r.Subject, at.Add(tick))
		}),
		create("a held family id", store.ErrDuplicate, func(_ *testing.T, _ *stores, f *family, r *session.Record, row *session.TokenRow) {
			r.Family, row.Family = f.rec.Family, f.rec.Family
		}),
		create("a held digest", store.ErrDuplicate, func(_ *testing.T, _ *stores, f *family, _ *session.Record, row *session.TokenRow) {
			row.Digest = f.head()
		}),
		create("a family that is not pending", errAny, func(_ *testing.T, _ *stores, _ *family, r *session.Record, _ *session.TokenRow) {
			r.State = session.StateActive
		}),
		create("a token that is not pending", errAny, func(_ *testing.T, _ *stores, _ *family, _ *session.Record, row *session.TokenRow) {
			row.State = session.TokenCurrent
		}),
		create("a token of another family", errAny, func(_ *testing.T, _ *stores, f *family, _ *session.Record, row *session.TokenRow) {
			row.Family = f.rec.Family
		}),

		activate("an unknown family", at, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := unknown(s, t)
			return f, of(f)
		}),
		activate("another digest", at, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := pending(s, t)
			return f, session.Activation{Family: f.rec.Family, Digest: newDigest(t)}
		}),
		activate("a late mint", at.Add(5*time.Second), func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := pending(s, t)
			return f, of(f)
		}),
		activate("no pending token", at, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := live(s, t)
			return f, of(f)
		}),
		activate("a revoked family", at, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := pending(s, t)
			if _, err := s.sessions.Revoke(t.Context(), f.rec.Subject, f.rec.Family, at); err != nil {
				t.Fatal(err)
			}
			return f, of(f)
		}),
		activate("a rotation of an expired family", expired, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := live(s, t)
			return f, session.Activation{Family: f.rec.Family, Digest: s.begin(t, f, expired.Add(-tick)), Fingerprint: "fp"}
		}),
		activate("a subject that is being purged", at, func(t *testing.T, s *stores) (*family, session.Activation) {
			t.Helper()
			f := pending(s, t)
			s.stopPurge(t, f.rec.Subject, at)
			return f, of(f)
		}),

		get("an unknown family", unknown),
		get("a subject that is being purged", purging),
		lookup("an unknown digest", func(s *stores, t *testing.T) digests { t.Helper(); live(s, t); return digests{newDigest(t)} }),
		lookup("no digest", func(s *stores, t *testing.T) digests { t.Helper(); live(s, t); return nil }),
		lookup("a family that was purged", func(s *stores, t *testing.T) digests {
			t.Helper()
			f := live(s, t)
			if err := s.sessions.Purge(t.Context(), f.rec.Subject, at); err != nil {
				t.Fatal(err)
			}
			return f.digests
		}),
		lookup("a row a re-key took", func(s *stores, t *testing.T) digests {
			t.Helper()
			f := live(s, t)
			s.rotate(t, f, at)
			s.rotate(t, f, at)
			s.rekey(t, f, at, at)
			return f.digests[:3]
		}),
		lookup("a subject that is being purged", func(s *stores, t *testing.T) digests { t.Helper(); return purging(s, t).digests }),

		rekey("an unknown family", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) { t.Helper(); return keyed(t, unknown(s, t)) }),
		rekey("a pending family", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) { t.Helper(); return keyed(t, pending(s, t)) }),
		rekey("a revoked family", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) { t.Helper(); return keyed(t, revoked(s, t)) }),
		rekey("an expired family", expired, nil, func(t *testing.T, s *stores) (*family, session.Rekey) { t.Helper(); return keyed(t, live(s, t)) }),
		rekey("a subject that is being purged", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			return keyed(t, purging(s, t))
		}),
		rekey("another subject", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			f, k := keyed(t, live(s, t))
			k.Subject = name(t, "sub-")
			return f, k
		}),
		rekey("an older generation", at, nil, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			f, k := keyed(t, live(s, t))
			s.rotate(t, f, at)
			return f, k
		}),
		rekey("a held digest", at, store.ErrDuplicate, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			f, k := keyed(t, live(s, t))
			k.Next.Digest = f.head()
			return f, k
		}),
		rekey("more earlier re-keys above the cut than one call lowers", at, errAny, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			f := live(s, t)
			s.cuts(t, f, 10_001, at)
			k := f.rekeying(t, 1, at, at.Add(-tick))
			return f, k
		}),
		rekey("a family without a lifetime", at, errAny, func(t *testing.T, s *stores) (*family, session.Rekey) {
			t.Helper()
			return keyed(t, s.persist(t, live(s, t)))
		}),

		revoke("an unknown family", func(t *testing.T, s *stores) (string, string) {
			t.Helper()
			f := unknown(s, t)
			return f.rec.Subject, f.rec.Family
		}),
		revoke("another subject", func(t *testing.T, s *stores) (string, string) {
			t.Helper()
			return name(t, "sub-"), live(s, t).rec.Family
		}),
		revoke("a revoked family", func(t *testing.T, s *stores) (string, string) {
			t.Helper()
			f := revoked(s, t)
			return f.rec.Subject, f.rec.Family
		}),
		{"SessionStore.RevokeSubject", "no live family", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			f := revoked(s, t)
			return func(ctx context.Context) (any, error) { return s.sessions.RevokeSubject(ctx, f.rec.Subject, "", at) }
		}, nil, 0},
		{"SessionStore.RevokeSubject", "only the family to keep", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			f := live(s, t)
			return func(ctx context.Context) (any, error) {
				return s.sessions.RevokeSubject(ctx, f.rec.Subject, f.rec.Family, at)
			}
		}, nil, 0},

		touch("a pending family", at.Add(time.Hour), pending),
		touch("a revoked family", at.Add(time.Hour), revoked),
		touch("an unknown family", at.Add(time.Hour), unknown),
		touch("the same instant", at, live),
		touch("an earlier instant", at.Add(-tick), live),
		{"SessionStore.List", "families that are not live", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			f := revoked(s, t)
			s.pending(t, f.rec.Subject, at)
			s.active(t, f.rec.Subject, at)
			return func(ctx context.Context) (any, error) { return s.sessions.List(ctx, f.rec.Subject, expired) }
		}, nil, []session.Record(nil)},
		{"SessionStore.Purge", "a zero instant", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			f := live(s, t)
			return func(ctx context.Context) (any, error) { return nil, s.sessions.Purge(ctx, f.rec.Subject, time.Time{}) }
		}, errAny, nil},
		attrs("a pending family", at, 1, pending),
		attrs("a revoked family", at, 1, revoked),
		attrs("an unknown family", at, 1, unknown),
		attrs("an expired family", expired, 1, live),
		attrs("another revision", at, 2, live),
	}
}

func rotateRefusals() []refusal {
	rotate := func(why string, want session.RotateOutcome, now time.Time, set func(t *testing.T, s *stores) session.Rotation) refusal {
		return refusal{"SessionStore.Rotate", why, func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			r := set(t, s)
			return func(ctx context.Context) (any, error) {
				got, err := s.sessions.Rotate(ctx, r, now)
				return got.Outcome, err
			}
		}, nil, want}
	}
	head := func(t *testing.T, f *family) session.Rotation { t.Helper(); return f.rotation(t, f.head(), 1, at) }
	live := func(t *testing.T, s *stores) *family { t.Helper(); return s.active(t, name(t, "sub-"), at) }
	return []refusal{
		rotate("a revoked family", session.RotateRefused, at, func(t *testing.T, s *stores) session.Rotation { t.Helper(); return head(t, s.revoked(t, at)) }),
		rotate("a pending family", session.RotateRefused, at, func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			return head(t, s.pending(t, name(t, "sub-"), at))
		}),
		rotate("an expired family", session.RotateRefused, at.Add(12*time.Hour), func(t *testing.T, s *stores) session.Rotation { t.Helper(); return head(t, live(t, s)) }),
		rotate("a subject that is being purged", session.RotateRefused, at, func(t *testing.T, s *stores) session.Rotation { t.Helper(); return head(t, s.purging(t, at)) }),
		rotate("an unknown token", session.RotateUnknown, at, func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			return live(t, s).rotation(t, newDigest(t), 1, at)
		}),
		rotate("a row a re-key took", session.RotateUnknown, at, func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			s.rotate(t, f, at)
			s.rotate(t, f, at)
			s.rekey(t, f, at, at)
			return f.rotation(t, f.digests[0], 1, at)
		}),
		rotate("the pending token", session.RotateRefused, at, func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			return f.rotation(t, s.begin(t, f, at), 2, at)
		}),
		rotate("another rotation in flight", session.RotateRetry, at.Add(5*time.Second-tick), func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			s.begin(t, f, at)
			return head(t, f)
		}),
		rotate("a rotated token before its window", session.RotateRefused, at.Add(-7*time.Second-tick), func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			s.rotate(t, f, at)
			return f.rotation(t, f.digests[0], 1, at)
		}),
		rotate("a replay", session.RotateReplayed, at.Add(12*time.Second-tick), func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			s.rotate(t, f, at)
			return f.rotation(t, f.digests[0], 1, at)
		}),
		rotate("a replay whose successor was erased", session.RotateRefused, at, func(t *testing.T, s *stores) session.Rotation {
			t.Helper()
			f := live(t, s)
			s.rotate(t, f, at)
			if n, err := s.sessions.EraseSuccessors(t.Context(), at.Add(tick)); n != 1 || err != nil {
				t.Fatalf("EraseSuccessors = %d, %v", n, err)
			}
			return f.rotation(t, f.digests[0], 1, at)
		}),
		{"SessionStore.Rotate", "a held next digest", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			r := head(t, live(t, s))
			r.Next.Digest = live(t, s).head()
			return func(ctx context.Context) (any, error) { return s.sessions.Rotate(ctx, r, at) }
		}, errAny, nil},
		{"SessionStore.Rotate", "a family without a lifetime", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			r := head(t, s.persist(t, live(t, s)))
			return func(ctx context.Context) (any, error) { return s.sessions.Rotate(ctx, r, at) }
		}, errAny, nil},
		{"SessionStore.EraseSuccessors", "no successor rotated before the instant", func(t *testing.T, s *stores) func(context.Context) (any, error) {
			t.Helper()
			s.rotate(t, live(t, s), at)
			live(t, s)
			return func(ctx context.Context) (any, error) { return s.sessions.EraseSuccessors(ctx, at) }
		}, nil, 0},
	}
}

// hold writes the hold of a subject, as a RevokeSubject that met a new family does.
func (s *stores) hold(t testing.TB, subject string, until time.Time) {
	t.Helper()
	v, err := instant(until)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.admin.Set(t.Context(), s.sessions.holdKey(subject), v, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
}

// member writes an active family of subject past Create and its checks.
func (s *stores) member(t testing.TB, subject string, now time.Time) *family {
	t.Helper()
	f := s.active(t, name(t, "sub-"), now)
	score, err := instant(f.rec.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	s.eval(t, `redis.call('HSET', KEYS[1], 'subject', ARGV[1]) return redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])`,
		[]string{s.sessions.familyKey(f.rec.Family), s.sessions.subjectKey(subject)}, subject, score, f.rec.Family)
	f.rec.Subject = subject
	return f
}

// cuts writes n earlier re-keys, each at cut.
func (s *stores) cuts(t testing.TB, f *family, n int, cut time.Time) {
	t.Helper()
	v, err := instant(cut)
	if err != nil {
		t.Fatal(err)
	}
	const page = 10_000
	for i := 0; i < n; i += page {
		s.eval(t, `for i = tonumber(ARGV[1]), tonumber(ARGV[2]) do redis.call('HSET', KEYS[1], 'k:' .. i, ARGV[3]) end
redis.call('HSET', KEYS[1], 'epoch', tonumber(ARGV[2]) + 1) return 1`, []string{s.sessions.familyKey(f.rec.Family)}, i, min(i+page, n)-1, v)
	}
}

var _ redis.Hook = hook{}
