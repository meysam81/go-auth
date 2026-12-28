package httpx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/keyring"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/oidcrp"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
	_ "github.com/meysam81/go-auth/v2/webauthn"
)

// faultsWith are the errors in which something the caller hands over can carry
// sentinel: alone, or together with a missing record.
func faultsWith(sentinel error) []error {
	return []error{
		sentinel, fmt.Errorf("a reader: %w", sentinel),
		errors.Join(store.ErrNotFound, sentinel), errors.Join(sentinel, store.ErrNotFound),
	}
}

// failing is a request body that fails where it is told to.
type failing struct{ read, end error }

func (b failing) Read([]byte) (int, error) { return 0, b.read }
func (b failing) Close() error             { return b.end }

type send = func(*http.Request) (*http.Response, error)

// exchange sends req, calls begun when an answer has come, and reads the answer.
func exchange(do send, req *http.Request, begun func()) error {
	resp, err := do(req)
	if err != nil {
		return err
	}
	begun()
	_, err = io.Copy(io.Discard, resp.Body)
	return errors.Join(err, resp.Body.Close())
}

func nothing() {}

// callerErrors are the ways an error of the caller comes back from a request. Each
// gets the function that ends the context of its request with a cause as soon as the
// server has the request.
func callerErrors(base string) map[string]func(send, error, *atomic.Pointer[func()]) error {
	post := func(rawURL string, body io.ReadCloser) *http.Request {
		u, err := url.Parse(rawURL)
		if err != nil {
			panic(err)
		}
		return &http.Request{Method: http.MethodPost, URL: u, Body: body, ContentLength: -1}
	}
	return map[string]func(send, error, *atomic.Pointer[func()]) error{
		"the read of the request body": func(do send, fault error, _ *atomic.Pointer[func()]) error {
			return exchange(do, post(base, failing{read: fault}), nothing)
		},
		"the close of the body of a refused request": func(do send, fault error, _ *atomic.Pointer[func()]) error {
			return exchange(do, post("ftp://127.0.0.1/", failing{read: io.EOF, end: fault}), nothing)
		},
		"the cause of the context": func(do send, fault error, arrived *atomic.Pointer[func()]) error {
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			end := func() { cancel(fault) }
			arrived.Store(&end)
			return exchange(do, post(base+"/wait", http.NoBody).WithContext(ctx), nothing)
		},
		"the cause of the context, in the answer": func(do send, fault error, _ *atomic.Pointer[func()]) error {
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			return exchange(do, post(base+"/begin", http.NoBody).WithContext(ctx), func() { cancel(fault) })
		},
	}
}

// The attack: what the caller sends, or what ends its context, fails with an error that
// carries a sentinel of any package, and the failed request reads as an answer: a
// refused address, a session that is over (CWE-755). A group of requests that shares a
// context does this when one of them is refused. The table is made from the list of all
// sentinels: a new one is in it without an edit.
func TestCallerError_CarryingAnySentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	var arrived atomic.Pointer[func()]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) //nolint:errcheck,gosec // a failing body ends it; the server sees a client leave only after it
		switch r.URL.Path {
		case "/wait":
			(*arrived.Load())()
		case "/begin":
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
		default:
			return
		}
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	c, err := httpx.NewPinned(httpx.PinnedConfig{
		Config:  httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1 << 10},
		Address: strings.TrimPrefix(server.URL, "http://"),
	})
	if err != nil {
		t.Fatal(err)
	}
	control := errors.New("a failure of the caller")
	for name, run := range callerErrors(server.URL) {
		for way, do := range map[string]send{"Do": c.Do, "HTTP": c.HTTP().Do} {
			if way == "Do" && name == "the cause of the context, in the answer" {
				continue // Do reads the answer itself, and would wait for its end
			}
			if err := run(do, control, &arrived); !errors.Is(err, control) {
				t.Errorf("%s, %s: error %v, want the failure of the caller in its chain", name, way, err)
			}
			for _, sentinel := range verdicts.All() {
				for _, fault := range faultsWith(sentinel) {
					err := run(do, fault, &arrived)
					if err == nil {
						t.Fatalf("%s, %s: no error for %q", name, way, fault)
					}
					for _, s := range verdicts.All() {
						if errors.Is(err, s) {
							t.Errorf("%s, %s: error %q matches %q", name, way, err, s)
						}
					}
					if way == "Do" && strings.Contains(err.Error(), httpx.ErrBlockedAddress.Error()) {
						t.Errorf("%s: the text %q says that an address was blocked", name, err)
					}
				}
			}
		}
	}
}

// The other side of the table: the refusal of a dial keeps its sentinel, and no other
// one is with it.
func TestBlockedAddress_IsTheOneSentinelOfADial(t *testing.T) {
	t.Parallel()
	public, err := httpx.New(httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := httpx.NewPinned(httpx.PinnedConfig{Config: httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1}, Address: "h:1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, do := range map[string]send{
		"public, Do": public.Do, "public, HTTP": public.HTTP().Do, "pinned, Do": pinned.Do, "pinned, HTTP": pinned.HTTP().Do,
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://127.0.0.1:1/", strings.NewReader("body"))
		req.RequestURI = ""
		if err := exchange(do, req, nothing); !verdicts.Is(err, httpx.ErrBlockedAddress) {
			t.Errorf("%s: error %v, want ErrBlockedAddress and nothing else", name, err)
		}
	}
}
