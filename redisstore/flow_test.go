package redisstore

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

// A consumed flow holds its id until it expires; a Take that dropped the key, or gave
// it another lifetime, would let a later Put reuse the id (CWE-294).
func TestTake_KeepsTheKeyAndItsLifetime(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := flow(t, at.Add(time.Hour))
	if err := s.flows.Put(t.Context(), "f", f, at); err != nil {
		t.Fatal(err)
	}
	key := s.flows.flowKey("f")
	before := s.expiry(t, key)
	if _, err := s.flows.Take(t.Context(), "f", f.Kind, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if after := s.expiry(t, key); after != before || after <= 0 {
		t.Errorf("the key expires at %v after the Take, and at %v before", after, before)
	}
	if h := s.hash(t, key); h["used_at"] == "" {
		t.Error("the flow is not marked as used")
	}
}

// The mark of the old flow must not stay on the new one: the ceremony would end
// before it began.
func TestPut_OverExpiredDropsTheUsedMark(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := flow(t, at.Add(time.Hour))
	if err := s.flows.Put(t.Context(), "f", f, at); err != nil {
		t.Fatal(err)
	}
	if _, err := s.flows.Take(t.Context(), "f", f.Kind, at); err != nil {
		t.Fatal(err)
	}
	later := at.Add(time.Hour)
	if err := s.flows.Put(t.Context(), "f", flow(t, later.Add(time.Hour)), later); err != nil {
		t.Fatal(err)
	}
	if h := s.hash(t, s.flows.flowKey("f")); h["used_at"] != "" || len(h) != 3 {
		t.Errorf("the new flow holds %d fields, and used_at %q", len(h), h["used_at"])
	}
	if _, err := s.flows.Take(t.Context(), "f", f.Kind, later); err != nil {
		t.Errorf("Take of the new flow: %v", err)
	}
}

// An expiry before now gives a positive lifetime: a negative one deletes the key.
func TestPut_ExpiredFlowKeepsTheMargin(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	if err := s.flows.Put(t.Context(), "f", flow(t, at.Add(-time.Hour)), at); err != nil {
		t.Fatal(err)
	}
	left, err := s.admin.PTTL(t.Context(), s.flows.flowKey("f")).Result()
	if err != nil || left <= 0 || left > margin {
		t.Errorf("the key lives %v, %v, want the margin of %v", left, err, margin)
	}
	if _, err := s.flows.Take(t.Context(), "f", "test.v1", at); !only(err, store.ErrNotFound) {
		t.Errorf("Take of an expired flow: %v", err)
	}
}

// An id that Put refuses is not found, and nothing is sent for it.
func TestTake_UnstorableIDIsNotFound(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	for _, id := range []string{"", "a\x00", "a\xff", string(make([]byte, 256))} {
		w := &watch{}
		if _, err := s.flows.Take(w.in(t.Context()), id, "test.v1", at); !only(err, store.ErrNotFound) || w.count() != 0 {
			t.Errorf("Take of %q: %v, %d commands", id, err, w.count())
		}
	}
}

// The answer of a Take is lost after the server consumed the flow. The ceremony gets
// an error, and the flow is not there for a second try.
func TestTakeFirst_LostReplyGrantsNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	b, p := s.broken(t)
	ctx, f := t.Context(), flow(t, at.Add(time.Hour))
	id, err := store.NewFlowID()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.flows.Put(ctx, id, f, at); err != nil {
		t.Fatal(err)
	}
	p.drop(true, 0)
	first := store.TakeFirst(ctx, b.flows, id, f.Kind, at)
	got, err := first.Take(ctx, id, f.Kind, at)
	infrastructure(t, "TakeFirst with a lost answer", err)
	if !nothing(got) || !p.spent() {
		t.Errorf("it answered %v, and the answer was lost %v", got, p.spent())
	}
	again := store.TakeFirst(ctx, b.flows, id, f.Kind, at)
	if got, err := again.Take(ctx, id, f.Kind, at); !only(err, store.ErrNotFound) || !nothing(got) {
		t.Errorf("a second try: %v, %v", got, err)
	}
}

// A flow without an expiry is a fault of the store. It is not a free id: a Put over
// it would replace a flow that may be in use.
func TestPut_FlowWithoutAnExpiryIsAFault(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	for _, value := range []string{"", "x"} {
		id := name(t, "flow-")
		fields := []any{"kind", "k", "payload", "p"}
		if value != "" {
			fields = append(fields, "expires_at", value)
		}
		if err := s.admin.HSet(t.Context(), s.flows.flowKey(id), fields...).Err(); err != nil {
			t.Fatal(err)
		}
		before := s.image(t)
		infrastructure(t, "Put over a flow with the expiry "+value, s.flows.Put(t.Context(), id, flow(t, at.Add(time.Hour)), at))
		s.unchanged(t, "Put", before)
	}
}
