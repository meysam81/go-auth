package sqltest

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// ringPhases are the rings of one key rotation, in the order they are deployed.
type ringPhases struct{ old, first, second, last *keyring.Ring }

func newRingPhases(t *testing.T) ringPhases {
	t.Helper()
	key := func(id string, state keyring.State) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 32))), State: state}
	}
	ring := func(keys ...keyring.Key) *keyring.Ring {
		r, err := keyring.New(keys...)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	k1, k2 := key("k1", keyring.Active), key("k2", keyring.VerifyOnly)
	retired, promoted := k1, k2
	retired.State, promoted.State = keyring.VerifyOnly, keyring.Active
	return ringPhases{old: ring(k1), first: ring(k1, k2), second: ring(promoted, retired), last: ring(promoted)}
}

func sessionManagerOver(t *testing.T, ring *keyring.Ring) *session.Manager {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 24 * time.Hour, Idle: 12 * time.Hour, Deadline: 30 * time.Second,
		TouchEvery: session.NoTouch, Revocation: session.LiveSessions(0), Rotation: session.NoRotation(), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// gated is a session store that runs a hook before each Create.
type gated struct {
	session.Store
	before func()
}

func (g gated) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	g.before()
	return g.Store.Create(ctx, r, t, now)
}

// carriedRequest is a session of another system, as the backfill of an instance reads it.
func carriedRequest(t *testing.T, m *session.Manager, subject, cookie string) session.AdoptRequest {
	t.Helper()
	since, err := m.Fingerprint(t.Context(), newSessionAccount(), subject)
	if err != nil {
		t.Fatal(err)
	}
	return session.AdoptRequest{
		Token:   keyring.NewSecret(cookie),
		Subject: subject,
		Methods: []amr.Method{amr.PWD, amr.OTP},
		Proofs:  []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, {Kind: amr.TOTPInput, ID: []byte("authenticator")}},
		Since:   since, AuthTime: t0, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour),
	}
}

// The backfill of carried sessions runs again after a session was ended, on every ring a
// rotation deploys. It never comes back.
func TestAdopt_EndedSessionStaysEnded_CWE613(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		h := d.migrated(t, options{conns: 2}).handle(t)
		s, a, ctx := newStores(t, h).sessions, newSessionAccount(), t.Context()
		for name, end := range map[string]func(m *session.Manager, req session.AdoptRequest, family string) error{
			"signed out": func(m *session.Manager, req session.AdoptRequest, _ string) error {
				return m.End(ctx, s, req.Token, t0)
			},
			"every session revoked": func(m *session.Manager, req session.AdoptRequest, _ string) error {
				_, err := m.RevokeSubject(ctx, s, req.Subject, "", t0)
				return err
			},
			"erased": func(_ *session.Manager, req session.AdoptRequest, _ string) error {
				return eraseAll(ctx, h, s, req.Subject)
			},
			"swept with its time": func(*session.Manager, session.AdoptRequest, string) error {
				_, err := sqlstore.Sweep(ctx, h, t0.Add(time.Hour), 100)
				return err
			},
			"given a new token": func(m *session.Manager, req session.AdoptRequest, family string) error {
				_, err := m.Reauthenticate(ctx, s, a, session.AdmitAll(), session.ReauthRequest{
					Family: family, Subject: req.Subject, Methods: req.Methods, Proofs: req.Proofs, Since: req.Since, AuthTime: t0,
				}, t0)
				return err
			},
		} {
			p := newRingPhases(t)
			m := sessionManagerOver(t, p.first)
			req := carriedRequest(t, m, name, rand.Text())
			if moved, err := m.Adopt(ctx, s, req, t0); err != nil || !moved {
				t.Fatalf("%s: the first run: %t, %v", name, moved, err)
			}
			live, err := m.Verify(ctx, s, a, req.Token, t0)
			if err != nil {
				t.Fatalf("%s: the cookie of a session that was moved: %v", name, err)
			}
			if err := end(m, req, live.Family); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			now := t0
			if name == "swept with its time" {
				now = t0.Add(time.Hour)
			}
			for phase, ring := range map[string]*keyring.Ring{"the same ring": p.first, "promoted": p.second, "retired": p.last, "rolled back": p.old} {
				again := sessionManagerOver(t, ring)
				if moved, err := again.Adopt(ctx, s, carriedRequest(t, again, name, req.Token.Reveal()), now); err != nil || moved {
					t.Errorf("%s, %s: moved again: %t, %v", name, phase, moved, err)
				}
				if _, err := again.Verify(ctx, s, a, req.Token, now); !errors.Is(err, session.ErrInvalidSession) {
					t.Errorf("%s, %s: the ended session: %v", name, phase, err)
				}
			}
		}
	})
}

// Two instances with different active keys, or with no key in common, have both found
// nothing before either writes. One moves the session, whichever the database lets first.
func TestAdopt_TwoRingsAtOnceMoveItOnce_CWE613(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := d.migratedAll(t, options{conns: 1}, options{conns: 1})
		p := newRingPhases(t)
		for name, rings := range map[string][2]*keyring.Ring{"a promotion": {p.first, p.second}, "no key in common": {p.old, p.last}} {
			var managers [2]*session.Manager
			var requests [2]session.AdoptRequest
			cookie := rand.Text()
			for i, ring := range rings {
				managers[i] = sessionManagerOver(t, ring)
				requests[i] = carriedRequest(t, managers[i], name, cookie)
			}
			var moved [2]bool
			arrived, both := make(chan struct{}, 2), make(chan struct{})
			go func() { <-arrived; <-arrived; close(both) }()
			err := together(2, func(i int) (err error) {
				s := gated{newStores(t, pools[i].handle(t)).sessions, func() {
					arrived <- struct{}{}
					select {
					case <-both:
					case <-time.After(overlapLimit):
						t.Errorf("%s: the two never overlapped", name)
					}
				}}
				moved[i], err = managers[i].Adopt(t.Context(), s, requests[i], t0)
				return err
			})
			if err != nil || moved[0] == moved[1] {
				t.Errorf("%s: moved %v, %v; want exactly one", name, moved, err)
			}
			if n := pools[0].count(t, "goauth_families WHERE subject = ?", name); n != 1 {
				t.Errorf("%s: %d families", name, n)
			}
		}
	})
}
