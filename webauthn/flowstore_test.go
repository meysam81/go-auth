package webauthn_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// ceremony is one Begin and its Finish, with the flow store and the flow id of
// the Finish left to the test.
type ceremony struct {
	name, kind string
	enrolled   bool // the Finish needs a stored credential
	begin      func(*testing.T, *harness) (webauthn.Begun, error)
	finish     func(*testing.T, *harness, store.FlowStore, string, []byte) error
}

var ceremonies = []ceremony{
	{
		name: "registration", kind: webauthn.KindRegistration,
		begin: func(t *testing.T, h *harness) (webauthn.Begun, error) {
			return h.rp.BeginRegistration(t.Context(), h.flows, h.creds, h.creds, alice, passkey)
		},
		finish: func(t *testing.T, h *harness, flows store.FlowStore, id string, resp []byte) error {
			_, err := h.rp.FinishRegistration(t.Context(), flows, h.creds,
				webauthn.Expect{FlowID: id, Purpose: purpose, Subject: alice.ID}, resp)
			return err
		},
	},
	{
		name: "passkey", kind: webauthn.KindPasskey, enrolled: true,
		begin: func(t *testing.T, h *harness) (webauthn.Begun, error) {
			return h.rp.BeginPasskey(t.Context(), h.flows, signIn)
		},
		finish: func(t *testing.T, h *harness, flows store.FlowStore, id string, resp []byte) error {
			_, err := h.rp.FinishPasskey(t.Context(), flows, h.creds, h.creds,
				webauthn.Expect{FlowID: id, Purpose: signInPurpose}, resp)
			return err
		},
	},
	{
		name: "second factor", kind: webauthn.KindSecondFactor, enrolled: true,
		begin: func(t *testing.T, h *harness) (webauthn.Begun, error) {
			return h.rp.BeginSecondFactor(t.Context(), h.flows, h.creds, h.creds, alice.ID, stepUp)
		},
		finish: func(t *testing.T, h *harness, flows store.FlowStore, id string, resp []byte) error {
			_, err := h.rp.FinishSecondFactor(t.Context(), flows, h.creds,
				webauthn.Expect{FlowID: id, Purpose: stepUpPurpose, Subject: alice.ID}, resp)
			return err
		},
	},
}

// mustBegin runs c's Begin and returns the flow id with a's good answer.
func (c ceremony) mustBegin(t *testing.T, h *harness, a *webauthntest.Authenticator) (id string, resp []byte) {
	t.Helper()
	b, err := c.begin(t, h)
	if err != nil {
		t.Fatalf("begin %s: %v", c.name, err)
	}
	if c.enrolled {
		return b.FlowID, assertion(t, a, b)
	}
	return b.FlowID, respond(t, a, b)
}

// authenticator returns the authenticator that answers c: alice's enrolled one,
// or a new one to register.
func (c ceremony) authenticator(t *testing.T, h *harness) *webauthntest.Authenticator {
	t.Helper()
	a := passkeyAuthenticator(t)
	if c.enrolled {
		h.enroll(t, a, alice)
	}
	return a
}

func (r *flowRecorder) lastPut(t *testing.T) putCall {
	t.Helper()
	puts, _ := r.recorded()
	if len(puts) == 0 {
		t.Fatal("no Put was recorded")
	}
	return puts[len(puts)-1]
}

func (r *flowRecorder) takeCount() int {
	_, takes := r.recorded()
	return len(takes)
}

func isPlain(err error) bool {
	return err != nil && !isSentinel(err) && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrDuplicate)
}

// The kind is stored with every flow, and an application names it to
// store.TakeFirst: changing one fails the ceremonies in flight.
func TestKinds_StoredValues(t *testing.T) {
	t.Parallel()
	want := map[string]string{ //nolint:gosec // G101: flow kinds, not credentials
		"registration":  "webauthn.register",
		"passkey":       "webauthn.passkey",
		"second factor": "webauthn.second_factor",
	}
	for _, c := range ceremonies {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if c.kind != want[c.name] {
				t.Errorf("kind = %q, want %q", c.kind, want[c.name])
			}
			h := newHarness(t, nil)
			c.mustBegin(t, h, c.authenticator(t, h))
			if put := h.flows.lastPut(t); put.flow.Kind != c.kind || !store.ValidFlowID(put.id) {
				t.Errorf("Begin stored a flow of kind %q under %q, want kind %q under a library id", put.flow.Kind, put.id, c.kind)
			}
		})
	}
}

// The attack: a client names a flow of the application's own to a Finish. The
// stored flow is a copy of a genuine one, so only the id's shape stands
// between the client and burning it (CWE-639).
func TestFinish_ApplicationFlowIDMakesNoStoreCall(t *testing.T) {
	t.Parallel()
	offer := store.AppFlowID("offer")
	for _, c := range ceremonies {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			id, resp := c.mustBegin(t, h, c.authenticator(t, h))
			flow := h.flows.lastPut(t).flow
			if err := h.flows.Put(t.Context(), offer, flow, h.clock.Now()); err != nil {
				t.Fatalf("Put: %v", err)
			}
			before := h.flows.takeCount()
			for _, bad := range []string{
				offer, "", id[:42], id + "A", id + "\n",
				id[:42] + ".", id[:42] + "+", id[:42] + "/", id[:42] + "=", id[:42] + "\n",
			} {
				err := c.finish(t, h, h.flows, bad, resp)
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				if got := h.flows.takeCount(); got != before {
					t.Fatalf("flow id %q reached the store", bad)
				}
			}
			if _, err := h.flows.Take(t.Context(), offer, c.kind, h.clock.Now()); err != nil {
				t.Fatalf("the application's own Take after the attack: %v", err)
			}
			if err := c.finish(t, h, h.flows, id, resp); err != nil {
				t.Fatalf("the genuine Finish after the attack: %v", err)
			}
		})
	}
}

// The attack: a flow id seen in one ceremony is posted to another ceremony's
// Finish, to burn a sign-in in progress (CWE-841).
func TestTake_OtherCeremonyLeavesFlowUsable(t *testing.T) {
	t.Parallel()
	for _, victim := range ceremonies {
		for _, attacked := range ceremonies {
			if victim.kind == attacked.kind {
				continue
			}
			t.Run(victim.name+" posted to "+attacked.name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, nil)
				enrolled := passkeyAuthenticator(t)
				h.enroll(t, enrolled, alice)
				answering := func(c ceremony) *webauthntest.Authenticator {
					if c.enrolled {
						return enrolled
					}
					return passkeyAuthenticator(t)
				}
				_, wellFormed := attacked.mustBegin(t, h, answering(attacked))
				id, resp := victim.mustBegin(t, h, answering(victim))

				err := attacked.finish(t, h, h.flows, id, wellFormed)
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				if err = victim.finish(t, h, h.flows, id, resp); err != nil {
					t.Fatalf("the flow's own Finish after the attack: %v", err)
				}
			})
		}
	}
}

// One clock decides a flow's expiry at both ends, however far it is from the
// wall clock: a store or a Begin that read its own would refuse one of these
// or accept a flow past its time (CWE-613).
func TestFinish_ExpiryUsesConfigNow(t *testing.T) {
	t.Parallel()
	const timeout = 5 * time.Minute // the default
	for _, c := range ceremonies {
		for name, begun := range map[string]time.Time{
			"wall clock": time.Now().Truncate(time.Microsecond),
			"2001":       time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC),
			"2100":       time.Date(2100, 2, 3, 4, 5, 6, 0, time.UTC),
		} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, nil)
				h.clock.Set(begun)
				a := c.authenticator(t, h)
				id, resp := c.mustBegin(t, h, a)
				if put := h.flows.lastPut(t); !put.flow.ExpiresAt.Equal(begun.Add(timeout)) || !put.now.Equal(begun) {
					t.Fatalf("Put at %v of a flow expiring %v, want at %v expiring %v", put.now, put.flow.ExpiresAt, begun, begun.Add(timeout))
				}
				h.clock.Set(begun.Add(timeout - time.Microsecond))
				if err := c.finish(t, h, h.flows, id, resp); err != nil {
					t.Fatalf("one microsecond before expiry: %v", err)
				}

				h.clock.Set(begun)
				if !c.enrolled {
					a = c.authenticator(t, h)
				}
				id, resp = c.mustBegin(t, h, a)
				h.clock.Set(begun.Add(timeout))
				requireOnly(t, c.finish(t, h, h.flows, id, resp), webauthn.ErrInvalidCredentials)
			})
		}
	}
}

// A clock that answers the zero time passes every comparison with an expiry
// (CWE-613).
// It is a fault of the service, never a verification result, and burns no flow.
func TestCeremony_ZeroClockIsAnInfrastructureFailure(t *testing.T) {
	t.Parallel()
	for _, c := range ceremonies {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			now := h.clock.Now()
			id, resp := c.mustBegin(t, h, c.authenticator(t, h))

			h.clock.Set(time.Time{})
			if b, err := c.begin(t, h); !isPlain(err) || b.FlowID != "" {
				t.Fatalf("Begin = (%q, %v), want no flow and an error that matches no sentinel", b.FlowID, err)
			}
			refused := h.flows.lastPut(t).id
			if _, err := h.flows.FlowStore.Take(t.Context(), refused, c.kind, now); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("Begin at a zero clock stored a flow: Take error = %v, want store.ErrNotFound", err)
			}
			if err := c.finish(t, h, h.flows, id, resp); !isPlain(err) {
				t.Fatalf("Finish error = %v, want an error that matches no sentinel", err)
			}

			h.clock.Set(now)
			if err := c.finish(t, h, h.flows, id, resp); err != nil {
				t.Fatalf("Finish once the clock answers again: %v", err)
			}
		})
	}
}

// Every Finish runs against the store TakeFirst returns, and an id it has
// taken finishes nothing a second time (replay, CWE-294).
func TestFinish_OnTakeFirstStore(t *testing.T) {
	t.Parallel()
	for _, c := range ceremonies {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			a := c.authenticator(t, h)
			first := func(id string) store.FlowStore {
				return store.TakeFirst(t.Context(), h.flows, id, c.kind, h.clock.Now())
			}

			id, resp := c.mustBegin(t, h, a)
			requireOnly(t, c.finish(t, h, first(id), id, []byte(`{}`)), webauthn.ErrInvalidCredentials)
			if _, err := h.flows.Take(t.Context(), id, c.kind, h.clock.Now()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("Take after a refused Finish error = %v, want store.ErrNotFound: the flow must stay consumed", err)
			}
			err := c.finish(t, h, first(id), id, resp)
			requireOnly(t, err, webauthn.ErrInvalidCredentials)
			if !strings.Contains(err.Error(), "already used") {
				t.Fatalf("second Finish error = %v, want a used flow", err)
			}

			id, resp = c.mustBegin(t, h, a)
			if err = c.finish(t, h, first(id), id, resp); err != nil {
				t.Fatalf("Finish of a good response: %v", err)
			}
		})
	}
}

// The attack: a captured response is replayed after the transaction that
// refused it rolled back and undid the consume (CWE-294). TakeFirst consumes
// before the Finish runs, so a Finish that never reaches the flow, or whose
// writes are rolled back, leaves it spent.
func TestFinish_OnTakeFirstStore_ConsumedBeforeTheFinish(t *testing.T) {
	t.Parallel()
	for _, c := range ceremonies {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			a := c.authenticator(t, h)

			// Consumed by TakeFirst itself, and still answered to the Finish.
			id, resp := c.mustBegin(t, h, a)
			taken := store.TakeFirst(t.Context(), h.flows, id, c.kind, h.clock.Now())
			if _, err := h.flows.Take(t.Context(), id, c.kind, h.clock.Now()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("Take after TakeFirst, before any Finish: error = %v, want store.ErrNotFound", err)
			}
			if err := c.finish(t, h, taken, id, resp); err != nil {
				t.Fatalf("Finish on the store TakeFirst returned: %v", err)
			}
		})
	}
	t.Run("refused before the take", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, nil)
		c := ceremonies[0]
		id, _ := c.mustBegin(t, h, c.authenticator(t, h))
		taken := store.TakeFirst(t.Context(), h.flows, id, c.kind, h.clock.Now())
		// A Finish refuses an oversized response before it asks for the flow.
		requireOnly(t, c.finish(t, h, taken, id, bytes.Repeat([]byte{' '}, 64<<10+1)), webauthn.ErrInvalidCredentials)
		if _, err := h.flows.Take(t.Context(), id, c.kind, h.clock.Now()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Take after the refused Finish: error = %v, want store.ErrNotFound", err)
		}
	})
}
