//go:build interop

package interop_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// loginConsentTTL is the ttl.login_consent_request of the expiring server.
const loginConsentTTL = 15 * time.Second

// refusal keeps the last answer of the admin API that was an error:
// hydra.ErrInvalidChallenge does not say which one it was.
type refusal struct {
	next   http.RoundTripper
	status int
	answer string
}

func (r *refusal) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusBadRequest {
		return resp, nil
	}
	b, err := io.ReadAll(resp.Body) // whole has read it: closing it cannot fail
	if err != nil {
		return nil, err
	}
	r.status, r.answer, resp.Body = resp.StatusCode, string(b), io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

// explain adds to err what the server said, and errExpired only when that was
// that the request has expired.
func (r *refusal) explain(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, hydra.ErrInvalidChallenge) && r.status == http.StatusUnauthorized && strings.Contains(r.answer, saysExpired):
		return fmt.Errorf("%w: %w: %s", errExpired, err, r.answer)
	}
	return fmt.Errorf("%w: the server's last error was %d %s", err, r.status, r.answer)
}

// listening is admin with the server's own words kept.
func listening(t *testing.T, base string) (*hydra.Client, *refusal) {
	t.Helper()
	httpClient := patient(t)
	said := &refusal{next: httpClient.Transport}
	httpClient.Transport = said
	c, err := hydra.New(hydra.Config{AdminURL: base, HTTPClient: httpClient})
	if err != nil {
		t.Fatalf("hydra.New: %v", err)
	}
	return c, said
}

// inTime runs a flow at the expiring server up to what a test of expiry starts
// from. A flow that the server called expired at any step on the way there starts
// over; every other refusal fails the test.
func inTime[T any](t *testing.T, attempt func() (T, error)) T {
	t.Helper()
	return restarted(t, "a challenge expired after "+loginConsentTTL.String()+", before the test could begin,", func(err error) bool {
		return errors.Is(err, errExpired)
	}, attempt)
}

// A challenge older than the server's ttl.login_consent_request is answered 401
// request_unauthorized.
func TestInterop_Hydra_ExpiredChallenge(t *testing.T) {
	t.Parallel()
	expire(t, challengeCalls[:3], inTime(t, func() (string, error) {
		challenge, _, err := tryBegin(t.Context(), expiring.public, newBrowser(t), publicClientAt(t, expiring.admin), "", "")
		if err != nil {
			return "", err
		}
		c, said := listening(t, expiring.admin)
		_, err = c.LoginRequest(t.Context(), challenge)
		return challenge, said.explain(err)
	}))
}

// A consent challenge expires like a login challenge.
func TestInterop_Hydra_ExpiredConsentChallenge(t *testing.T) {
	t.Parallel()
	expire(t, challengeCalls[3:], inTime(t, func() (string, error) {
		a, err := tryAcceptedLogin(t, expiring)
		if err != nil {
			return "", err
		}
		challenge, err := tryFollow(t.Context(), a.browser, a.next, "consent_challenge")
		if err != nil {
			return "", err
		}
		c, said := listening(t, expiring.admin)
		_, err = c.ConsentRequest(t.Context(), challenge)
		return challenge, said.explain(err)
	}))
}

// expire waits until the expiring server refuses challenge as too old, and
// requires ErrInvalidChallenge of every call about it. The first call reads it.
func expire(t *testing.T, calls []challengeCall, challenge string) {
	t.Helper()
	read := calls[0]
	var status int
	var answer string
	for limit := time.Now().Add(4 * loginConsentTTL); ; time.Sleep(time.Second) {
		last := time.Now().After(limit) // asked now, a slow answer is no excuse
		if status, answer = raw(t, read.method, read.target(expiring.admin, challenge), ``); status != http.StatusOK || last {
			break
		}
	}
	if status != http.StatusUnauthorized || !strings.Contains(answer, `"error":"request_unauthorized"`) {
		t.Fatalf("the server answered %d %s; does it run with TTL_LOGIN_CONSENT_REQUEST=%v?", status, answer, loginConsentTTL)
	}
	for _, call := range calls {
		if err := call.do(t.Context(), admin(t, expiring.admin), challenge); !errors.Is(err, hydra.ErrInvalidChallenge) {
			t.Errorf("%s: err = %v, want ErrInvalidChallenge", call.name, err)
		}
	}
}

// Once the ttl has passed since the accept, its redirect is refused, so a
// revocation after that covers everything the accept led to.
func TestInterop_Hydra_PendingAcceptExpires(t *testing.T) {
	t.Parallel()
	for name, pending := range map[string]func(*testing.T, server) (accepted, error){"login": tryAcceptedLogin, "consent": tryAcceptedConsent} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := inTime(t, func() (accepted, error) { return pending(t, expiring) })
			time.Sleep(loginConsentTTL + 2*time.Second)
			q := redirected(t, a.browser, a.next)
			if q.Get("error") != "request_unauthorized" || q.Has("code") || q.Has("consent_challenge") {
				t.Errorf("redirected with %v, want the error request_unauthorized alone", q)
			}
			sessions, err := admin(t, expiring.admin).ListConsentSessions(t.Context(), a.subject)
			if err != nil || len(sessions) != 0 {
				t.Errorf("%d consents (%v), want none", len(sessions), err)
			}
		})
	}
}
