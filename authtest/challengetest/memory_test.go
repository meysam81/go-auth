package challengetest

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

func newProbeOf(t *testing.T, s challenge.Store) *probe {
	t.Helper()
	return newProbe(t, s, &Harness{NewSubject: newSubject})
}

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	unknown := challenge.Record{ID: "unknown", Token: keyring.Digest{1}, Subject: "account-1"}
	c := challenge.Counter{Subject: "account-1"}
	for name, call := range map[string]func(s *MemoryStore) error{
		"Create": func(s *MemoryStore) error { return s.Create(ctx, unknown, future) },
		"Find": func(s *MemoryStore) error {
			if _, err := s.Find(ctx, []keyring.Digest{{1}}, future); !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("Find = %w", err)
			}
			return nil
		},
		"Spend": func(s *MemoryStore) error {
			res, err := s.Spend(ctx, challenge.SpendRequest{ID: "unknown", Token: keyring.Digest{1}, PerChallenge: 1}, future)
			return want(res.Outcome == challenge.OutcomeRefused, err)
		},
		"Advance": func(s *MemoryStore) error {
			ok, err := s.Advance(ctx, challenge.Advance{ID: "unknown", Subject: "account-1"}, future)
			return want(!ok, err)
		},
		"Consume": func(s *MemoryStore) error {
			ok, err := s.Consume(ctx, "unknown", keyring.Digest{1}, nil, future)
			return want(!ok, err)
		},
		"Charge": func(s *MemoryStore) error {
			res, err := s.Charge(ctx, []challenge.Charge{charge(c, 1)}, future)
			return want(res.Outcome == challenge.OutcomeSpent, err)
		},
		"Refund": func(s *MemoryStore) error {
			return s.Refund(ctx, []challenge.Receipt{{Counter: c, WindowEnds: future}}, future)
		},
		"Discard": func(s *MemoryStore) error { return s.Discard(ctx, "account-1", future) },
	} {
		var s MemoryStore
		if err := call(&s); err != nil {
			t.Errorf("%s on the zero value: %v", name, err)
		}
	}
}

func want(ok bool, err error) error {
	if err == nil && !ok {
		return errors.New("another answer")
	}
	return err
}

func TestMemoryStore_DeepCopies(t *testing.T) {
	t.Parallel()
	p := newProbeOf(t, NewMemoryStore())
	spoil := func(handle keyring.Digest, methods []amr.Method, proofs []amr.Proof, facts []byte) {
		handle[7] ^= 0xff
		methods[0] = "spoiled"
		proofs[0].ID[0] ^= 0xff
		facts[0] ^= 0xff
	}
	given := p.build(t, challenge.SignIn, "", future)
	kept := cloneRecord(&given)
	if err := p.store.Create(p.ctx, given, future); err != nil {
		t.Fatal(err)
	}
	spoil(given.Token, given.Methods, given.Proofs, given.Facts)
	p.holds(t, "what was given to Create was edited", &kept, future)
	got, err := p.store.Find(p.ctx, []keyring.Digest{kept.Token}, future)
	if err != nil {
		t.Fatal(err)
	}
	spoil(got.Token, got.Methods, got.Proofs, got.Facts)
	p.holds(t, "what Find answered was edited", &kept, future)
	res := p.spend(t, "a live challenge", &kept, plenty, future, challenge.OutcomeSpent)
	kept.Attempts++
	spoil(res.Record.Token, res.Record.Methods, res.Record.Proofs, res.Record.Facts)
	p.holds(t, "what Spend answered was edited", &kept, future)
	a := p.step(t, &kept, future)
	cp := cloneRecord(&kept)
	a.Methods, a.Proofs, a.Facts = cp.Methods, cp.Proofs, cp.Facts
	next := *after(&kept, a)
	next = cloneRecord(&next)
	p.advance(t, "a live challenge", a, future, true)
	spoil(a.Next, a.Methods, a.Proofs, a.Facts)
	p.holds(t, "what was given to Advance was edited", &next, future)
}

// CWE-178: two names that a database may take for one are two here.
func TestMemoryStore_KeysCompareAsBytes(t *testing.T) {
	t.Parallel()
	p := newProbeOf(t, NewMemoryStore())
	keys := [][2]string{ // subject, session
		{"a", "bc"}, {"ab", "c"}, {"abc", "d"}, {"A", "bc"}, {"a ", "bc"}, {"a", "bc "}, {"a", "BC"},
		{"\u00e9", "s"}, {"e\u0301", "s"}, {"a", "b"}, {"a", "bcd"},
	}
	records := make([]challenge.Record, len(keys))
	for i, k := range keys {
		p.subject = k[0]
		records[i] = p.made(t, challenge.StepUp, k[1], future)
		p.take(t, p.session(k[1]), i+1, future)
	}
	for i, k := range keys {
		p.subject = k[0]
		p.holds(t, fmt.Sprintf("%q", k), &records[i], future)
		p.count(t, fmt.Sprintf("%q", k), p.session(k[1]), i+1, future)
	}
}

// Many callers do everything at once; at the end the totals agree.
func TestMemoryStore_StressKeepsItsTotals(t *testing.T) {
	t.Parallel()
	const limit = 7
	s := NewMemoryStore()
	p := newProbeOf(t, s)
	subjects := []string{"account-1", "account-2", "account-3", "account-4"}
	classes := []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.Recovery}
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	var mu sync.Mutex
	net := map[challenge.Counter]int{} // spends less refunds
	var live []challenge.Record
	digests := make([]keyring.Digest, 4096)
	for i := range digests {
		digests[i] = p.digest(t)
	}
	next := func() keyring.Digest {
		mu.Lock()
		defer mu.Unlock()
		d := digests[0]
		digests = digests[1:]
		return d
	}
	count := func(receipts []challenge.Receipt, by int) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range receipts {
			net[r.Counter] += by
		}
	}
	pick := func(r *rand.Rand) (challenge.Record, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(live) == 0 {
			return challenge.Record{}, false
		}
		return live[r.IntN(len(live))], true
	}
	keep := func(r challenge.Record) {
		mu.Lock()
		defer mu.Unlock()
		if live = append(live, r); len(live) > 12 {
			live = live[1:]
		}
	}
	work := func(worker int) error {
		r := rand.New(rand.NewPCG(seed, uint64(worker)))
		var held []challenge.Receipt
		for i := range 2000 / callers {
			subject := subjects[r.IntN(len(subjects))]
			c := charge(challenge.Counter{Subject: subject, Class: challenge.SignIn}, limit)
			rec, ok := pick(r)
			switch op := r.IntN(8); {
			case op < 2 || !ok:
				rec = challenge.Record{
					ID: fmt.Sprintf("%d-%d", worker, i), Token: next(), Subject: subject, Class: classes[r.IntN(len(classes))],
					CreatedAt: future, ExpiresAt: future.Add(life), HardExpiresAt: future.Add(hard),
				}
				if err := s.Create(ctx, rec, future); err != nil {
					return err
				}
				keep(rec)
			case op == 2:
				res, err := s.Spend(ctx, challenge.SpendRequest{ID: rec.ID, Token: rec.Token, PerChallenge: plenty, Charges: []challenge.Charge{c}}, future)
				if err != nil {
					return err
				}
				held = append(held, res.Receipts...)
				count(res.Receipts, 1)
			case op == 3:
				res, err := s.Charge(ctx, []challenge.Charge{c}, future)
				if err != nil {
					return err
				}
				held = append(held, res.Receipts...)
				count(res.Receipts, 1)
			case op == 4 && len(held) > 0:
				if err := s.Refund(ctx, held[:1], future); err != nil {
					return err
				}
				count(held[:1], -1)
				held = held[1:]
			case op == 5:
				a := challenge.Advance{
					ID: rec.ID, Subject: rec.Subject, Class: classes[r.IntN(len(classes))], Token: rec.Token, Next: next(),
					ExpiresAt: future.Add(life), Refund: held[:min(1, len(held))],
				}
				ok, err := s.Advance(ctx, a, future)
				if err != nil {
					return err
				}
				if ok {
					count(a.Refund, -1)
					held = held[len(a.Refund):]
					keep(stepped(rec, &a))
				}
			case op == 6:
				back := held[:min(1, len(held))]
				ok, err := s.Consume(ctx, rec.ID, rec.Token, back, future)
				if err != nil {
					return err
				}
				if ok {
					count(back, -1)
					held = held[len(back):]
				}
			case i%16 == 0:
				if err := s.Discard(ctx, subject, future); err != nil {
					return err
				}
			}
		}
		return nil
	}
	together(t, times(callers, work)...)
	for at, r := range s.records {
		if at != slotOf(r) || strings.Contains(at.session, "\x00") {
			t.Errorf("the record %+v lies in slot %+v", r, at)
		}
	}
	for c, w := range s.counters {
		if w.used != net[c] || w.used < 0 || w.used > limit || !same(w.ends, future.Add(window)) {
			t.Errorf("%+v holds %d until %v, want %d of at most %d", c, w.used, w.ends, net[c], limit)
		}
	}
	if len(s.counters) != len(subjects) {
		t.Errorf("%d counters", len(s.counters))
	}
}

// The helpers of the suite keep what they copy.
func TestCloneRecord_KeepsEveryField(t *testing.T) {
	t.Parallel()
	var r challenge.Record
	roundtrip.Fill(t, &r)
	if at := roundtrip.Diff(cloneRecord(&r), r); at != "" {
		t.Errorf("%s is lost", at)
	}
	if got := cloneRecord(&challenge.Record{ExpiresAt: time.Time{}}); got.Facts != nil || got.Token != nil {
		t.Errorf("%+v", got)
	}
}
