package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// pipeNet is a network in memory, for a test whose clock is not the clock of the
// machine. Each dial is one connection to the listener.
type pipeNet struct {
	accepting chan net.Conn
	ended     chan struct{}
	end       sync.Once

	mu    sync.Mutex
	conns []*pipeConn // the ends of the server
}

func newPipeNet() *pipeNet {
	return &pipeNet{accepting: make(chan net.Conn), ended: make(chan struct{})}
}

func (n *pipeNet) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, end := net.Pipe()
	c := &pipeConn{Conn: end, gone: make(chan struct{})}
	select {
	case n.accepting <- c:
	case <-n.ended:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.conns = append(n.conns, c)
	return client, nil
}

func (n *pipeNet) dialed() []*pipeConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]*pipeConn(nil), n.conns...)
}

func (n *pipeNet) Accept() (net.Conn, error) {
	select {
	case c := <-n.accepting:
		return c, nil
	case <-n.ended:
		return nil, net.ErrClosed
	}
}

func (n *pipeNet) Close() error {
	n.end.Do(func() { close(n.ended) })
	return nil
}

func (n *pipeNet) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

// pipeConn is the end of the server. Once dead it swallows every byte in both
// directions and stays open, as a connection does whose path has gone.
type pipeConn struct {
	net.Conn
	dead   atomic.Bool
	gone   chan struct{} // closed when the client has closed its end
	goneAt time.Time     // read it after gone
	once   sync.Once
}

func (c *pipeConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil {
			c.once.Do(func() { c.goneAt = time.Now(); close(c.gone) })
			return n, err
		}
		if !c.dead.Load() {
			return n, nil
		}
	}
}

func (c *pipeConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// CWE-400: a pooled HTTP/2 connection that stops answering is closed at the end
// of the ping deadline and not used again, or a client that keeps sending on it
// fails every request. The clock is that of the synctest bubble, which moves only
// while every goroutine waits, so the bounds are those of the package and the
// speed of the machine changes nothing.
func TestClient_LeavesADeadPooledConnection(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"public", "pinned"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { leavesADeadConnection(t, kind) })
		})
	}
}

func leavesADeadConnection(t *testing.T, kind string) {
	t.Helper()
	const (
		host    = "a.example.test:443"
		timeout = 2 * time.Second
		bound   = 25 * time.Second // 15s of silence and 10s for the answer
	)
	cert, pool := selfSigned(t)
	network := newPipeNet()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, "ok"); err != nil {
				t.Error(err)
			}
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(network, "", "") }()
	t.Cleanup(func() {
		srv.Close() //nolint:errcheck,gosec // test plumbing
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})

	cfg := testConfig()
	cfg.Timeout, cfg.RootCAs = timeout, pool
	c := newKind(t, kind, cfg, host)
	c.rt.https.DialContext = network.dial

	// Two healthy requests: the connection is pooled, and it is HTTP/2.
	for range 2 {
		got, err := fetch(c.Do, get(t, "https://"+host+"/"))
		if err != nil {
			t.Fatal(err)
		}
		if got.ProtoMajor != 2 {
			t.Fatalf("the test needs HTTP/2, got %s", got.Proto)
		}
	}
	conns := network.dialed()
	if len(conns) != 1 {
		t.Fatalf("%d connections before the failure, want one that is reused", len(conns))
	}
	first := conns[0]
	synctest.Wait()
	first.dead.Store(true)
	died := time.Now()

	failed := 0
	for {
		if _, err := fetch(c.Do, get(t, "https://"+host+"/")); err == nil {
			break
		}
		failed++
		if time.Since(died) > bound+timeout {
			t.Fatalf("%d requests failed in %s; the dead connection is still used", failed, time.Since(died))
		}
	}
	if failed == 0 {
		t.Error("no request met the dead connection, so nothing was tested")
	}
	if n := len(network.dialed()); n != 2 {
		t.Errorf("%d connections, want the dead one and one new one", n)
	}
	synctest.Wait() // the server has seen what the client did until now
	select {
	case <-first.gone:
		if after := first.goneAt.Sub(died); after > bound {
			t.Errorf("the dead connection was closed after %s, want at most %s", after, bound)
		}
	default:
		t.Error("the dead connection is still open")
	}
}
