package sqltest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

type ordersStore interface {
	session.RotatingStore
	session.Purger
}

// ordersSeam runs one hook once, before or after a method of the store.
type ordersSeam struct {
	ordersStore
	at   string
	hook func()
	once *sync.Once
}

func (s ordersSeam) fire(at string) {
	if at == s.at {
		s.once.Do(s.hook)
	}
}

func (s ordersSeam) Lookup(ctx context.Context, d []keyring.Digest) (session.Record, session.TokenRow, error) {
	s.fire("Lookup")
	return s.ordersStore.Lookup(ctx, d)
}

func (s ordersSeam) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	s.fire("Create")
	return s.ordersStore.Create(ctx, r, t, now)
}

func (s ordersSeam) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	s.fire("Activate")
	ok, err := s.ordersStore.Activate(ctx, a, now)
	s.fire("Activated")
	return ok, err
}

type ordersCreds struct{}

func (ordersCreds) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.Held([]byte("authenticator")),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

func ordersRings(t *testing.T) []*keyring.Ring {
	t.Helper()
	key := func(id string) keyring.Key {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return keyring.Key{ID: id, Secret: keyring.NewSecret(string(b)), State: keyring.VerifyOnly}
	}
	k1, k2 := key("k1"), key("k2")
	made := func(keys ...keyring.Key) *keyring.Ring {
		r, err := keyring.New(keys...)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	on := func(k keyring.Key) keyring.Key { k.State = keyring.Active; return k }
	// old, first, second, last
	return []*keyring.Ring{made(on(k1)), made(on(k1), k2), made(k1, on(k2)), made(on(k2))}
}

func ordersManager(t *testing.T, ring *keyring.Ring) *session.Manager {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 24 * time.Hour, Idle: 12 * time.Hour,
		Deadline: 30 * time.Second, TouchEvery: session.NoTouch, Revocation: session.LiveSessions(0),
		Rotation: session.Rotating(10*time.Second, 2*time.Second, 1000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ordersRequest(t *testing.T, m *session.Manager, subject, cookie string, now time.Time) session.AdoptRequest {
	t.Helper()
	since, err := m.Fingerprint(t.Context(), ordersCreds{}, subject)
	if err != nil {
		t.Fatal(err)
	}
	return session.AdoptRequest{
		Token: keyring.NewSecret(cookie), Subject: subject, Methods: []amr.Method{amr.PWD, amr.OTP},
		Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, {Kind: amr.TOTPInput, ID: []byte("authenticator")}},
		Since:  since, AuthTime: now.Add(-time.Hour), CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
}

func ordersFamily(cookie string) string {
	sum := sha256.Sum256(keyring.Frame([]byte("go-auth/session/adopted/v1"), []byte(cookie)))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// ordersNeverBack runs the backfill again on every ring of a rotation: nothing moves, and
// the cookie is refused on each.
func ordersNeverBack(t *testing.T, why string, st ordersStore, rings []*keyring.Ring, subject, cookie string, now time.Time) {
	t.Helper()
	for i, ring := range rings {
		m := ordersManager(t, ring)
		moved, err := m.Adopt(t.Context(), st, ordersRequest(t, m, subject, cookie, now), now)
		if err != nil || moved {
			t.Errorf("%s: ring %d moved it again: %t, %v", why, i, moved, err)
		}
		if _, err := m.Verify(t.Context(), st, ordersCreds{}, keyring.NewSecret(cookie), now); err == nil {
			t.Errorf("%s: ring %d verifies an ended session", why, i)
		}
	}
}

// ordersOrders runs each competitor at each point of a move.
func ordersOrders(t *testing.T, st ordersStore) {
	t.Helper()
	rings := ordersRings(t)
	first, second := ordersManager(t, rings[1]), ordersManager(t, rings[2])
	ctx := t.Context()
	for _, point := range []string{"Lookup", "Create", "Activate", "Activated"} {
		for _, what := range []string{"end", "revoke", "all", "purge", "adopt", "sweep"} {
			name := what + " at " + point
			now := time.Now().Truncate(time.Microsecond)
			subject, cookie := "s-"+rand.Text(), rand.Text()
			req, theirs := ordersRequest(t, first, subject, cookie, now), ordersRequest(t, second, subject, cookie, now)
			var other bool
			var otherErr error
			hook := func() {
				switch what {
				case "end":
					otherErr = second.End(ctx, st, req.Token, now)
				case "revoke":
					otherErr = second.Revoke(ctx, st, subject, ordersFamily(cookie), now)
					if errors.Is(otherErr, session.ErrInvalidSession) {
						otherErr = nil
					}
				case "all":
					_, otherErr = second.RevokeSubject(ctx, st, subject, "", now)
				case "purge":
					otherErr = second.Purge(ctx, st, subject, now)
				case "adopt":
					other, otherErr = second.Adopt(ctx, st, theirs, now)
				case "sweep":
					_, otherErr = second.Sweep(ctx, st, now)
				}
			}
			moved, err := first.Adopt(ctx, ordersSeam{ordersStore: st, at: point, hook: hook, once: new(sync.Once)}, req, now)
			if err != nil {
				t.Errorf("%s: Adopt: %v", name, err)
				continue
			}
			early := point == "Lookup" || point == "Create"
			// The revoke of one family may answer that there is nothing to end.
			if otherErr != nil && (what != "revoke" || !early) {
				t.Errorf("%s: the competitor: %v", name, otherErr)
			}
			_, verr := first.Verify(ctx, st, ordersCreds{}, req.Token, now)
			switch {
			case what == "adopt":
				if moved == other || verr != nil {
					t.Errorf("%s: moved %t and %t, verify %v; want one winner", name, moved, other, verr)
				}
			case what == "sweep", early && what != "purge":
				// Nothing there to end yet: the documented limit.
				if !moved || verr != nil {
					t.Errorf("%s: moved %t, verify %v", name, moved, verr)
				}
			case point == "Activated":
				if !moved || verr == nil {
					t.Errorf("%s: moved %t, verify %v", name, moved, verr)
				}
				ordersNeverBack(t, name, st, rings, subject, cookie, now)
			default:
				if moved || verr == nil {
					t.Errorf("%s: moved %t, verify %v", name, moved, verr)
				}
				ordersNeverBack(t, name, st, rings, subject, cookie, now)
			}
		}
	}
}

// ordersCrowd runs many moves of one session at once, from instances with every ring.
func ordersCrowd(t *testing.T, st ordersStore, rounds int) {
	t.Helper()
	rings := ordersRings(t)
	managers := make([]*session.Manager, len(rings))
	for i := range rings {
		managers[i] = ordersManager(t, rings[i])
	}
	for round := range rounds {
		now := time.Now().Truncate(time.Microsecond)
		subject, cookie := "s-"+rand.Text(), rand.Text()
		reqs := make([]session.AdoptRequest, 0, 8)
		for i := range 8 {
			reqs = append(reqs, ordersRequest(t, managers[i%len(managers)], subject, cookie, now))
		}
		var wg sync.WaitGroup
		var moved [8]bool
		var errs [8]error
		start := make(chan struct{})
		for i := range 8 {
			wg.Go(func() {
				<-start
				moved[i], errs[i] = managers[i%len(managers)].Adopt(context.Background(), st, reqs[i], now)
			})
		}
		close(start)
		wg.Wait()
		n := 0
		for _, ok := range moved {
			if ok {
				n++
			}
		}
		if err := errors.Join(errs[:]...); err != nil || n != 1 {
			t.Fatalf("round %d: %d calls moved one session: %v", round, n, err)
		}
	}
}

// ordersLife takes an adopted session through the later paths and ends it by each.
func ordersLife(t *testing.T, st ordersStore) {
	t.Helper()
	rings := ordersRings(t)
	m := ordersManager(t, rings[1])
	ctx := t.Context()
	now := time.Now().Truncate(time.Microsecond)
	subject, cookie := "s-"+rand.Text(), rand.Text()
	req := ordersRequest(t, m, subject, cookie, now)
	if ok, err := m.Adopt(ctx, st, req, now); !ok || err != nil {
		t.Fatalf("move: %t %v", ok, err)
	}
	next, err := m.Refresh(ctx, st, ordersCreds{}, session.AdmitAll(), req.Token, now)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if next.Session.Family != ordersFamily(cookie) || len(next.Session.Methods) != 2 || !next.Session.ExpiresAt.Equal(req.ExpiresAt) || !next.Session.AuthTime.Equal(req.AuthTime) {
		t.Errorf("after refresh: %+v", next.Session)
	}
	again, err := m.Reauthenticate(ctx, st, ordersCreds{}, session.AdmitAll(), session.ReauthRequest{
		Family: next.Session.Family, Subject: subject, Methods: req.Methods, Proofs: req.Proofs, Since: req.Since, AuthTime: now,
	}, now)
	if err != nil {
		t.Fatalf("reauthenticate: %v", err)
	}
	ordersNeverMoved(t, "after a re-key", st, rings, subject, cookie, now)
	// The replaced value, and the one rotated before it, are worth nothing.
	if _, err = m.Verify(ctx, st, ordersCreds{}, next.Token, now); err == nil {
		t.Error("the replaced token verifies")
	}
	later, err := m.Refresh(ctx, st, ordersCreds{}, session.AdmitAll(), again.Token, now)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if _, err := m.Refresh(ctx, st, ordersCreds{}, session.AdmitAll(), again.Token, now.Add(20*time.Second)); err == nil {
		t.Error("reuse after the grace window is accepted")
	}
	if _, err := m.Verify(ctx, st, ordersCreds{}, later.Token, now.Add(20*time.Second)); err == nil {
		t.Error("the family survives a reuse")
	}
	ordersNeverBack(t, "reuse detected", st, rings, subject, cookie, now)
}

// ordersNeverMoved: a live session that was re-keyed is not moved a second time.
func ordersNeverMoved(t *testing.T, why string, st ordersStore, rings []*keyring.Ring, subject, cookie string, now time.Time) {
	t.Helper()
	for i, ring := range rings {
		m := ordersManager(t, ring)
		moved, err := m.Adopt(t.Context(), st, ordersRequest(t, m, subject, cookie, now), now)
		if err != nil || moved {
			t.Errorf("%s: ring %d moved it again: %t, %v", why, i, moved, err)
		}
		if _, err := m.Verify(t.Context(), st, ordersCreds{}, keyring.NewSecret(cookie), now); err == nil {
			t.Errorf("%s: ring %d verifies the old value", why, i)
		}
	}
}

// Whatever competes with the move of a session, at each point of it, leaves one winner, and
// a session that has ended never comes back by a second move.
func TestAdopt_EveryOrder_SQL(t *testing.T) { //nolint:paralleltest // its crowds would starve the tests beside it
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{conns: 10}).handle(t)).sessions
		ordersOrders(t, s)
		if !testing.Short() {
			ordersCrowd(t, s, 100) // a run at volume, left to the tests without -short
		}
		ordersLife(t, s)
		ordersEdges(t, s)
	})
}

// ordersEdges: one token under two subjects at once, and values at the edges: one winner,
// and an error never leaves a half state.
func ordersEdges(t *testing.T, st ordersStore) {
	t.Helper()
	rings := ordersRings(t)
	first, second := ordersManager(t, rings[1]), ordersManager(t, rings[2])
	ctx := context.Background()
	rounds := 100
	if testing.Short() {
		rounds = 3 // the volume is left to the tests without -short
	}
	for round := range rounds {
		now := time.Now().Truncate(time.Microsecond)
		cookie := rand.Text() + "-_"
		reqs := []session.AdoptRequest{ordersRequest(t, first, "s-"+rand.Text(), cookie, now), ordersRequest(t, second, "s-"+rand.Text(), cookie, now)}
		managers := []*session.Manager{first, second}
		var moved [2]bool
		var errs [2]error
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 2 {
			wg.Go(func() {
				<-start
				moved[i], errs[i] = managers[i].Adopt(ctx, st, reqs[i], now)
			})
		}
		close(start)
		wg.Wait()
		if err := errors.Join(errs[:]...); err != nil || moved[0] == moved[1] {
			t.Fatalf("round %d: two subjects: %v %v", round, moved, err)
		}
		got, err := first.Verify(ctx, st, ordersCreds{}, reqs[0].Token, now)
		if winner := map[bool]int{true: 0, false: 1}[moved[0]]; err != nil || got.Subject != reqs[winner].Subject {
			t.Fatalf("round %d: the cookie names the wrong subject: %v", round, err)
		}
	}
	for what, edit := range map[string]func(r *session.AdoptRequest, now time.Time){
		"expires in the year 9999": func(r *session.AdoptRequest, _ time.Time) { r.ExpiresAt = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) },
		"expires beyond int64": func(r *session.AdoptRequest, _ time.Time) {
			r.ExpiresAt = time.Date(400000, 1, 1, 0, 0, 0, 0, time.UTC)
		},
		"created in the year 1":    func(r *session.AdoptRequest, _ time.Time) { r.CreatedAt = time.Time{}.Add(time.Hour) },
		"signed in now":            func(r *session.AdoptRequest, now time.Time) { r.AuthTime, r.CreatedAt = now, now },
		"expires in a microsecond": func(r *session.AdoptRequest, now time.Time) { r.ExpiresAt = now.Add(time.Microsecond) },
	} {
		now := time.Now().Truncate(time.Microsecond)
		subject, cookie := "s-"+rand.Text(), rand.Text()
		req := ordersRequest(t, first, subject, cookie, now)
		edit(&req, now)
		moved, err := first.Adopt(ctx, st, req, now)
		t.Logf("%s: %t %v", what, moved, err)
		again, err2 := first.Adopt(ctx, st, ordersRequest(t, first, subject, cookie, now), now)
		if err2 != nil || again == moved {
			t.Errorf("%s: moved %t (%v), then a sane move %t (%v)", what, moved, err, again, err2)
		}
	}
}
