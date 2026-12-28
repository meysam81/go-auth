package hydra_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	_ "github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/keyring"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/oidcrp"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/session"
	authstore "github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
	_ "github.com/meysam81/go-auth/v2/webauthn"
)

// faultsWith are the errors in which the HTTP client of the application can carry
// sentinel: alone, or together with a missing record.
func faultsWith(sentinel error) []error {
	return []error{
		sentinel, fmt.Errorf("a transport: %w", sentinel),
		errors.Join(authstore.ErrNotFound, sentinel), errors.Join(sentinel, authstore.ErrNotFound),
	}
}

// requireOutage requires what a caller gets for a request that failed with fault: an
// error that says what the client said and that nobody reads as an answer.
func requireOutage(t testing.TB, what string, err, fault error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fault.Error()) {
		t.Fatalf("%s: error = %v, want one that says %q", what, err, fault)
	}
	for _, s := range append(verdicts.All(), authstore.ErrNotFound) {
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

// everyCall is each method of a Client that sends a request.
func everyCall() map[string]func(context.Context, *hydra.Client) (any, error) {
	calls := map[string]func(context.Context, *hydra.Client) (any, error){
		"list clients":          func(ctx context.Context, c *hydra.Client) (any, error) { return c.ListClients(ctx, "") },
		"list consent sessions": func(ctx context.Context, c *hydra.Client) (any, error) { return c.ListConsentSessions(ctx, "u1") },
	}
	for name, do := range challengeCalls {
		calls[name] = func(ctx context.Context, c *hydra.Client) (any, error) { return do(ctx, c, "ch1") }
	}
	for name, remove := range removals {
		calls[name] = func(ctx context.Context, c *hydra.Client) (any, error) { return nil, remove(ctx, c) }
	}
	return calls
}

// The attack: the HTTP client fails with an error that carries a sentinel of any
// package, and a server that was never reached reads as an unknown challenge (CWE-755).
// The table is made from the list of all sentinels: a new one is in it without an edit.
func TestTransportError_CarryingAnySentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for name, do := range everyCall() {
		for where, end := range brokenAt {
			for _, sentinel := range verdicts.All() {
				for _, fault := range faultsWith(sentinel) {
					what := fmt.Sprintf("%s, %s fails with %q", name, where, fault)
					got, err := do(t.Context(), over(t, func(r *http.Request) (*http.Response, error) { return end(r, fault, "{}") }))
					requireOutage(t, what, err, fault)
					if got != nil && !reflect.ValueOf(got).IsZero() {
						t.Errorf("%s: returned %+v beside the error", what, got)
					}
				}
			}
		}
	}
}

// The same with the status of another request: a transport that calls a Hydra of its own
// hands over what that one answered, and it says nothing about this challenge, or about
// a client that is not deleted.
func TestTransportError_CarryingTheAnswerOfAnotherClientIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for status, body := range map[int]string{
		http.StatusNotFound:     `{"error":"Not Found","error_description":"Unable to locate the requested resource"}`,
		http.StatusUnauthorized: `{"error":"request_unauthorized","error_description":""}`,
		http.StatusConflict:     "",
		http.StatusGone:         "",
	} {
		other := answering(t, status, body)
		_, fault := other.ListClients(t.Context(), "")
		if fault == nil {
			t.Fatalf("status %d: the other client answered no error", status)
		}
		for name, do := range everyCall() {
			_, err := do(t.Context(), over(t, func(*http.Request) (*http.Response, error) { return nil, fault }))
			plainFailure(t, fmt.Sprintf("%s over a transport that was answered %d", name, status), err)
		}
	}
	gone := answering(t, http.StatusNotFound, `{"error":"Unable to locate the resource","error_description":""}`)
	_, fault := gone.ListClients(t.Context(), "")
	err := over(t, func(*http.Request) (*http.Response, error) { return nil, fault }).DeleteClient(t.Context(), "app")
	plainFailure(t, "a deletion that reached nothing", err)
}
