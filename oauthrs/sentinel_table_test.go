package oauthrs_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	_ "github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/oidcrp"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
	_ "github.com/meysam81/go-auth/v2/webauthn"
)

// faultsWith are the errors in which the HTTP client of the application can carry
// sentinel: alone, or together with a missing record.
func faultsWith(sentinel error) []error {
	return []error{
		sentinel, fmt.Errorf("a transport: %w", sentinel),
		errors.Join(store.ErrNotFound, sentinel), errors.Join(sentinel, store.ErrNotFound),
	}
}

// requireOutage requires what a caller gets for a request that failed with fault: an
// error that says what the client said and that nobody reads as an answer.
func requireOutage(t testing.TB, what string, err, fault error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fault.Error()) {
		t.Fatalf("%s: error = %v, want one that says %q", what, err, fault)
	}
	for _, s := range append(verdicts.All(), store.ErrNotFound) {
		if errors.Is(err, s) {
			t.Fatalf("%s: error %q matches %q", what, err, s)
		}
	}
}

// failingBody is the body of an answer that fails where a test says.
type failingBody struct {
	io.Reader
	read, end error
}

func (b failingBody) Read(p []byte) (int, error) {
	if b.read != nil {
		return 0, b.read
	}
	return b.Reader.Read(p)
}

func (b failingBody) Close() error { return b.end }

// brokenAt are the places where the HTTP client of the application can fail, each with
// the answer it would otherwise give.
var brokenAt = map[string]func(r *http.Request, fault error, body string) (*http.Response, error){
	"the request": func(_ *http.Request, fault error, _ string) (*http.Response, error) { return nil, fault },
	"the body": func(r *http.Request, fault error, _ string) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: failingBody{read: fault}, Request: r}, nil
	},
	"the end of the body": func(r *http.Request, fault error, body string) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: failingBody{Reader: strings.NewReader(body), end: fault}, Request: r}, nil
	},
}

// The attack: the HTTP client fails with an error that carries a sentinel of any
// package, such as a transport that gets a credential of its own, and an endpoint that
// was never reached reads as a refused token (CWE-755). The table is made from the list
// of all sentinels: a new one is in it without an edit.
func TestTransportError_CarryingAnySentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for where, end := range brokenAt {
		for _, sentinel := range verdicts.All() {
			for _, fault := range faultsWith(sentinel) {
				calls := 0
				in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
					c.CacheTTL, c.RefusalCacheTTL = time.Minute, time.Minute
					c.HTTPClient = &http.Client{Timeout: time.Minute, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						calls++
						if calls > 1 {
							return ok(r, answer(nil)), nil
						}
						return end(r, fault, answer(nil))
					})}
				})
				what := fmt.Sprintf("%s fails with %q", where, fault)
				tok, err := in.Verify(t.Context(), "a-token")
				requireOutage(t, what, err, fault)
				noSentinel(t, what, tok, err)
				if _, err := in.Verify(t.Context(), "a-token"); err != nil {
					t.Errorf("%s: the outage was kept for the next call: %v", what, err)
				}
			}
		}
	}
}

// The cause of the caller's context is the application's as well, and it may be the
// refusal of another request.
func TestVerify_CauseOfTheContextIsNoAnswer_CWE755(t *testing.T) {
	t.Parallel()
	for _, sentinel := range verdicts.All() {
		for _, fault := range faultsWith(sentinel) {
			ctx, cancel := context.WithCancelCause(t.Context())
			release := make(chan struct{})
			in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
				c.HTTPClient = &http.Client{Timeout: time.Minute, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					cancel(fault)
					<-release
					return ok(r, answer(nil)), nil
				})}
			})
			tok, err := in.Verify(ctx, "a-token")
			close(release)
			requireOutage(t, "a caller that left", err, fault)
			noSentinel(t, "a caller that left", tok, err)
		}
	}
}
