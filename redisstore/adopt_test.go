package redisstore

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// ringPhases are the rings of one key rotation, in the order they are deployed.
type ringPhases struct{ old, first, second, last *keyring.Ring }

func newRingPhases(t *testing.T) ringPhases {
	t.Helper()
	key := func(id string, state keyring.State) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(string(random(t, 32))), State: state}
	}
	made := func(keys ...keyring.Key) *keyring.Ring {
		r, err := keyring.New(keys...)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	k1, k2 := key("k1", keyring.Active), key("k2", keyring.VerifyOnly)
	retired, promoted := k1, k2
	retired.State, promoted.State = keyring.VerifyOnly, keyring.Active
	return ringPhases{old: made(k1), first: made(k1, k2), second: made(promoted, retired), last: made(promoted)}
}

func managerOver(t *testing.T, ring *keyring.Ring) *session.Manager {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 12 * time.Hour, Idle: time.Hour, Deadline: 30 * time.Second,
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
	since, err := m.Fingerprint(t.Context(), credentials{}, subject)
	if err != nil {
		t.Fatal(err)
	}
	return session.AdoptRequest{
		Token:   keyring.NewSecret(cookie),
		Subject: subject,
		Methods: []amr.Method{amr.PWD},
		Proofs:  []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since:   since, AuthTime: at, CreatedAt: at, ExpiresAt: at.Add(time.Hour),
	}
}

// The backfill of carried sessions runs again after a session was ended, on every ring a
// rotation deploys. It never comes back.
func TestAdopt_EndedSessionStaysEnded_CWE613(t *testing.T) {
	t.Parallel()
	s, ctx := newStores(t).sessions, t.Context()
	for what, end := range map[string]func(m *session.Manager, req session.AdoptRequest, family string) error{
		"signed out": func(m *session.Manager, req session.AdoptRequest, _ string) error {
			return m.End(ctx, s, req.Token, at)
		},
		"every session revoked": func(m *session.Manager, req session.AdoptRequest, _ string) error {
			_, err := m.RevokeSubject(ctx, s, req.Subject, "", at)
			return err
		},
		"erased": func(m *session.Manager, req session.AdoptRequest, _ string) error {
			return m.Purge(ctx, s, req.Subject, at)
		},
		"given a new token": func(m *session.Manager, req session.AdoptRequest, family string) error {
			_, err := stepUp(ctx, m, s, family, req.Subject, at)
			return err
		},
	} {
		p, subject := newRingPhases(t), name(t, "sub-")
		m := managerOver(t, p.first)
		req := carriedRequest(t, m, subject, rand.Text())
		if moved, err := m.Adopt(ctx, s, req, at); err != nil || !moved {
			t.Fatalf("%s: the first run: %t, %v", what, moved, err)
		}
		live, err := m.Verify(ctx, s, credentials{}, req.Token, at)
		if err != nil {
			t.Fatalf("%s: the cookie of a session that was moved: %v", what, err)
		}
		if err := end(m, req, live.Family); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for phase, ring := range map[string]*keyring.Ring{"the same ring": p.first, "promoted": p.second, "retired": p.last, "rolled back": p.old} {
			again := managerOver(t, ring)
			if moved, err := again.Adopt(ctx, s, carriedRequest(t, again, subject, req.Token.Reveal()), at); err != nil || moved {
				t.Errorf("%s, %s: moved again: %t, %v", what, phase, moved, err)
			}
			if _, err := again.Verify(ctx, s, credentials{}, req.Token, at); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("%s, %s: the ended session: %v", what, phase, err)
			}
		}
	}
}

// Two instances with different active keys, or with no key in common, have both found
// nothing before either writes. One moves the session, whichever the server hears first.
func TestAdopt_TwoRingsAtOnceMoveItOnce_CWE613(t *testing.T) {
	t.Parallel()
	s, p := newStores(t).sessions, newRingPhases(t)
	for what, rings := range map[string][2]*keyring.Ring{"a promotion": {p.first, p.second}, "no key in common": {p.old, p.last}} {
		subject, cookie := name(t, "sub-"), rand.Text()
		var moved [2]bool
		var errs [2]error
		var arrived, over sync.WaitGroup
		arrived.Add(2)
		both := make(chan struct{})
		go func() { arrived.Wait(); close(both) }()
		for i, ring := range rings {
			m := managerOver(t, ring)
			req := carriedRequest(t, m, subject, cookie)
			over.Go(func() {
				moved[i], errs[i] = m.Adopt(t.Context(), gated{s, func() {
					arrived.Done()
					select {
					case <-both:
					case <-time.After(20 * time.Second):
						t.Errorf("%s: the two never overlapped", what)
					}
				}}, req, at)
			})
		}
		over.Wait()
		if err := errors.Join(errs[:]...); err != nil || moved[0] == moved[1] {
			t.Errorf("%s: moved %v, %v; want exactly one", what, moved, err)
		}
	}
}
