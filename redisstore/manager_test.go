package redisstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

func mint(ctx context.Context, m *session.Manager, st session.Store, subject string, now time.Time) (session.Issued, error) {
	since, err := m.Fingerprint(ctx, credentials{}, subject)
	if err != nil {
		return session.Issued{}, err
	}
	return m.Mint(ctx, st, credentials{}, session.AdmitAll(), session.MintRequest{
		Subject: subject, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: now, Phase: session.PhaseSignIn,
	}, now)
}

func stepUp(ctx context.Context, m *session.Manager, st session.Store, family, subject string, now time.Time) (session.Issued, error) {
	since, err := m.Fingerprint(ctx, credentials{}, subject)
	if err != nil {
		return session.Issued{}, err
	}
	return m.Reauthenticate(ctx, st, credentials{}, session.AdmitAll(), session.ReauthRequest{
		Family: family, Subject: subject, Since: since, AuthTime: now,
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
	}, now)
}

func TestManager_MintRefreshReplayReuse(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	ctx, subject := t.Context(), name(t, "sub-")
	first, err := mint(ctx, m, s.sessions, subject, at)
	if err != nil {
		t.Fatal(err)
	}
	if got, verifyErr := m.Verify(ctx, s.sessions, credentials{}, first.Token, at); verifyErr != nil || got.Subject != subject {
		t.Fatalf("Verify = %v, %v", got.Subject, verifyErr)
	}
	refresh := func(old keyring.Secret, now time.Time) (session.Issued, error) {
		return m.Refresh(ctx, s.sessions, credentials{}, session.AdmitAll(), old, now)
	}
	second, err := refresh(first.Token, at)
	if err != nil || second.Session.Generation != 2 {
		t.Fatalf("Refresh = generation %d, %v", second.Session.Generation, err)
	}
	again, err := refresh(first.Token, at.Add(time.Second))
	if err != nil || again.Token.Reveal() != second.Token.Reveal() {
		t.Fatalf("a replay inside the window: %v, or another token", err)
	}
	if _, err := refresh(first.Token, at.Add(time.Minute)); !errors.Is(err, session.ErrInvalidSession) {
		t.Errorf("a reuse: %v", err)
	}
	if _, err := m.Verify(ctx, s.sessions, credentials{}, second.Token, at.Add(time.Minute)); !errors.Is(err, session.ErrInvalidSession) {
		t.Errorf("the session after a reuse: %v", err)
	}
	if err := m.Purge(ctx, s.sessions, subject, at); err != nil {
		t.Fatal(err)
	}
	if _, err := mint(ctx, m, s.sessions, subject, at); err == nil {
		t.Error("a purged subject signs in")
	}
}

// A stolen refresh token was issued by an instance whose clock is ahead, almost by the
// lifetime of the session, and the thief has refreshed it since. When its owner presents
// it, the session ends and the thief's token with it (RFC 9700, section 4.14.2). The
// store must know the token as long as the session lasts, and not as long as the clock of
// the instance that issued it said.
func TestManager_ReuseEndsASessionThatAClockAheadRenewed(t *testing.T) {
	t.Parallel()
	const life = 10 * time.Minute
	s, m := newStores(t), managerOf(t, life, life)
	ctx := t.Context()
	refresh := func(old keyring.Secret, now time.Time) (session.Issued, error) {
		return m.Refresh(ctx, s.sessions, credentials{}, session.AdmitAll(), old, now)
	}
	for what, renew := range map[string]func(first session.Issued, subject string, now time.Time) (session.Issued, error){
		"a refresh": func(first session.Issued, _ string, now time.Time) (session.Issued, error) {
			return refresh(first.Token, now)
		},
		"a step-up": func(first session.Issued, subject string, now time.Time) (session.Issued, error) {
			return stepUp(ctx, m, s.sessions, first.Session.Family, subject, now)
		},
	} {
		for _, ahead := range []time.Duration{0, life - 2*time.Second} {
			subject := name(t, "sub-")
			first, err := mint(ctx, m, s.sessions, subject, at)
			if err != nil {
				t.Fatal(err)
			}
			stolen, err := renew(first, subject, at.Add(time.Second+ahead))
			if err != nil {
				t.Fatalf("%s, %v ahead: %v", what, ahead, err)
			}
			thief, err := refresh(stolen.Token, at.Add(2*time.Second))
			if err != nil {
				t.Fatalf("%s, %v ahead: the refresh of the thief: %v", what, ahead, err)
			}
			s.pass(t, margin+2*time.Second)
			later := at.Add(margin + 5*time.Second)
			if _, err := m.Verify(ctx, s.sessions, credentials{}, thief.Token, later); err != nil {
				t.Fatalf("%s, %v ahead: the session is over before the reuse: %v", what, ahead, err)
			}
			if _, err := refresh(stolen.Token, later); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("%s, %v ahead: the reuse: %v", what, ahead, err)
			}
			if _, err := m.Verify(ctx, s.sessions, credentials{}, thief.Token, later); !errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("%s, %v ahead: the token of the thief after the reuse: %v", what, ahead, err)
			}
		}
	}
}

// The answer of a store is lost in the middle of a sign-in, a refresh or a step-up.
// No token leaves the process, whatever the server did (CWE-613).
func TestManager_LostReplyHandsOutNoToken(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	s.load(t)
	ctx := t.Context()
	steps := map[string]struct {
		losing *script
		run    func(ctx context.Context, first session.Issued, subject string) (session.Issued, error)
	}{
		"a mint at Create":   {createScript, nil},
		"a mint at Activate": {activateScript, nil},
		"a refresh at Rotate": {rotateScript, func(ctx context.Context, first session.Issued, _ string) (session.Issued, error) {
			return m.Refresh(ctx, s.sessions, credentials{}, session.AdmitAll(), first.Token, at)
		}},
		"a refresh at Activate": {activateScript, func(ctx context.Context, first session.Issued, _ string) (session.Issued, error) {
			return m.Refresh(ctx, s.sessions, credentials{}, session.AdmitAll(), first.Token, at)
		}},
		"a step-up at Rekey": {rekeyScript, func(ctx context.Context, first session.Issued, subject string) (session.Issued, error) {
			return stepUp(ctx, m, s.sessions, first.Session.Family, subject, at)
		}},
	}
	for what, step := range steps {
		for _, after := range []bool{false, true} {
			subject := name(t, "sub-")
			run := step.run
			var first session.Issued
			if run == nil {
				run = func(ctx context.Context, _ session.Issued, subject string) (session.Issued, error) {
					return mint(ctx, m, s.sessions, subject, at)
				}
			} else {
				var err error
				if first, err = mint(ctx, m, s.sessions, subject, at); err != nil {
					t.Fatal(err)
				}
			}
			l := &losing{script: step.losing, after: after}
			got, err := run(l.in(ctx), first, subject)
			if err == nil || got.Token.Reveal() != "" || !l.lost {
				t.Errorf("%s, lost after it ran %v (%v): a token of %d bytes, %v", what, after, l.lost, len(got.Token.Reveal()), err)
			}
		}
	}
}

// A revoke whose answer is lost is an error. "There was nothing to end" would tell
// the application that its work is done.
func TestManager_LostRevokeReplyIsAnError(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	s.load(t)
	for _, after := range []bool{false, true} {
		b, p := s.broken(t)
		for what, run := range map[string]struct {
			skip int
			call func(first session.Issued, subject string) error
		}{
			"Revoke": {0, func(first session.Issued, subject string) error {
				return m.Revoke(t.Context(), b.sessions, subject, first.Session.Family, at)
			}},
			"End": {2, func(first session.Issued, _ string) error {
				return m.End(t.Context(), b.sessions, first.Token, at)
			}},
			"RevokeSubject": {1, func(_ session.Issued, subject string) error {
				n, err := m.RevokeSubject(t.Context(), b.sessions, subject, "", at)
				if err != nil && n != 0 {
					t.Errorf("RevokeSubject = %d beside the error", n)
				}
				return err
			}},
			"Purge": {1, func(_ session.Issued, subject string) error {
				return m.Purge(t.Context(), b.sessions, subject, at)
			}},
		} {
			subject := name(t, "sub-")
			first, err := mint(t.Context(), m, s.sessions, subject, at)
			if err != nil {
				t.Fatal(err)
			}
			p.drop(after, run.skip)
			err = run.call(first, subject)
			if !p.spent() {
				t.Fatalf("%s sent %v, and the break never came", what, p.commands())
			}
			infrastructure(t, what, err)
			if errors.Is(err, session.ErrInvalidSession) {
				t.Errorf("%s says there is no such session: %v", what, err)
			}
		}
	}
}
