package httpx

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// CWE-400: net/http dials on a context that outlives the request, so the dialer
// each client is built with carries its own bound. The resolver never answers
// and nothing leaves the machine.
func TestClient_DialIsBounded(t *testing.T) {
	t.Parallel()
	hang := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	cfg := testConfig()
	cfg.Timeout = 300 * time.Millisecond
	s := seams{resolver: hang}
	const address = "idp.example.test:443"
	public, pinned := mustPublic(t, cfg, s), mustPinned(t, cfg, address, s)
	for name, tr := range map[string]*http.Transport{
		"public": public.rt.https, "pinned https": pinned.rt.https, "pinned http": pinned.rt.http,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			begin := time.Now()
			conn, err := tr.DialContext(context.Background(), "tcp", address)
			if err == nil {
				t.Fatalf("connected to %s", conn.RemoteAddr())
			}
			if took := time.Since(begin); took > 3*time.Second {
				t.Errorf("the dial ended after %s with %v; want about %s", took, err, cfg.Timeout)
			}
		})
	}
}
