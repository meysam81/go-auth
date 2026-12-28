package hydra_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/hydra"
)

// The recommended client has a cap of its own on the body. Only one above the
// 16 MiB read of a page leaves the package to see that the page is too long and
// to ask for a smaller one (CWE-400: a client chooses how long its registration is).
func TestList_OverAPinnedClient(t *testing.T) {
	t.Parallel()
	small := "[" + record("a", 200) + "]"
	for name, r := range map[string]struct {
		maxBytes int64
		sizes    []string // the page sizes asked for
	}{
		"a cap below the page limit":          {pageLimit - 1, []string{"50"}},
		"a cap of the page limit":             {pageLimit, []string{"50"}},
		"a cap one byte above the page limit": {pageLimit + 1, []string{"50", "10"}},
		"the largest cap":                     {32 << 20, []string{"50", "10"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var asked []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				size := req.URL.Query().Get("page_size")
				mu.Lock()
				asked = append(asked, size)
				mu.Unlock()
				body := small
				if size == "50" {
					body = "[" + record("a", 17<<20) + "]"
				}
				io.WriteString(w, body) //nolint:errcheck,gosec // the client stops reading at its limit
			}))
			t.Cleanup(srv.Close)
			pinned, err := httpx.NewPinned(httpx.PinnedConfig{
				Config:  httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: r.maxBytes},
				Address: strings.TrimPrefix(srv.URL, "http://"),
			})
			if err != nil {
				t.Fatalf("NewPinned: %v", err)
			}
			c, err := hydra.New(hydra.Config{AdminURL: srv.URL, HTTPClient: pinned.HTTP()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			page, err := c.ListClients(t.Context(), "")
			if len(r.sizes) > 1 {
				if err != nil || len(page.Clients) != 1 || page.Clients[0].ClientID != "a" {
					t.Errorf("%d clients, %v; want the smaller page", len(page.Clients), err)
				}
			} else {
				plainFailure(t, "a page over the cap of the client", err)
				var tooLarge *hydra.OversizedRecordError
				if errors.As(err, &tooLarge) || err == nil || !strings.Contains(err.Error(), "over the cap") || page.Clients != nil {
					t.Errorf("%d clients, %v; want the error of the cap", len(page.Clients), err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(asked, r.sizes) {
				t.Errorf("asked for pages of %q, want %q", asked, r.sizes)
			}
		})
	}
}
