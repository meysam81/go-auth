package redisstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// proxy stands between a client and the server. It understands what the client
// sends, so it can break the connection at one chosen command and nowhere else.
type proxy struct {
	addr   string // of the server
	listen string

	mu   sync.Mutex
	seen []string // the names of the commands that arrived
	next breakAt
}

// breakAt is where the next break comes. The zero value breaks nothing.
type breakAt struct {
	after bool // the server runs the command, and its answer is lost
	// held is closed when the command has arrived. When it is there, the connection
	// stays open and the client waits in vain. Only with after.
	held  chan struct{}
	skip  int // so many commands of a store pass first
	armed bool
}

func newProxy(t testing.TB, addr string) *proxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // it lives as long as the test
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: addr, listen: l.Addr().String()}
	t.Cleanup(func() { _ = l.Close() }) //nolint:errcheck // nothing depends on it
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

// dial connects a client to the proxy, whatever address a cluster names.
func (p *proxy) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, p.listen)
}

// drop breaks the connection at a command of a store: before the server has it, or
// after it has answered.
func (p *proxy) drop(after bool, skip int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = breakAt{after: after, skip: skip, armed: true}
	p.seen = nil
}

// withhold keeps the answer of the next command of a store, and the connection open.
func (p *proxy) withhold() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = breakAt{after: true, held: make(chan struct{}), armed: true}
	p.seen = nil
}

// held is closed when the command whose answer is withheld has arrived.
func (p *proxy) held() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.next.held
}

// spent reports whether the break has come.
func (p *proxy) spent() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.next.armed
}

func (p *proxy) commands() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.seen)
}

// ofStores are the commands the stores send. The greeting of a new connection never
// spends a break.
var ofStores = []string{"evalsha", "eval", "del", "scan"}

// arrived notes a command and reports whether to break at it, and how.
func (p *proxy) arrived(name string) (now bool, how breakAt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Contains(ofStores, name) {
		return false, breakAt{}
	}
	p.seen = append(p.seen, name)
	switch {
	case !p.next.armed:
		return false, breakAt{}
	case p.next.skip > 0:
		p.next.skip--
		return false, breakAt{}
	}
	p.next.armed = false
	if p.next.held != nil {
		close(p.next.held)
	}
	return true, p.next
}

func (p *proxy) serve(client net.Conn) {
	defer client.Close() //nolint:errcheck // one side of it is gone
	var d net.Dialer
	server, err := d.DialContext(context.Background(), "tcp", p.addr)
	if err != nil {
		return
	}
	defer server.Close() //nolint:errcheck // one side of it is gone
	var lose sync.Mutex
	losing, mute := false, false
	go func() {
		defer client.Close() //nolint:errcheck // one side of it is gone
		buf := make([]byte, 1<<16)
		for {
			n, err := server.Read(buf)
			lose.Lock()
			lost, silent := losing, mute
			lose.Unlock()
			if err != nil || (lost && !silent) {
				return
			}
			if lost {
				continue
			}
			if _, err := client.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	in := bufio.NewReader(client)
	for {
		raw, name, err := readCommand(in)
		if err != nil {
			return
		}
		now, how := p.arrived(name)
		if now && !how.after {
			return
		}
		if now {
			lose.Lock()
			losing, mute = true, how.held != nil
			lose.Unlock()
		}
		if _, err := server.Write(raw); err != nil {
			return
		}
		if now {
			// The reader above closes the client once the server has answered, or leaves it
			// waiting. A client that sends more on this connection gets nothing for it.
			_, _ = io.Copy(io.Discard, in) //nolint:errcheck // it ends with the connection
			return
		}
	}
}

// readCommand reads one command as a client sends it, an array of strings, and
// returns its bytes and its name.
func readCommand(r *bufio.Reader) (raw []byte, name string, err error) {
	var out bytes.Buffer
	line := func(kind byte) (int, error) {
		l, readErr := r.ReadString('\n')
		if readErr != nil {
			return 0, readErr
		}
		out.WriteString(l)
		if l[0] != kind {
			return 0, errors.New("not a command")
		}
		return strconv.Atoi(strings.TrimSpace(l[1:]))
	}
	count, err := line('*')
	if err != nil {
		return nil, "", err
	}
	for i := range count {
		size, err := line('$')
		if err != nil {
			return nil, "", err
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, "", err
		}
		out.Write(b)
		if i == 0 {
			name = strings.ToLower(string(b[:size]))
		}
	}
	return out.Bytes(), name, nil
}

// broken returns the keyspace of s reached through a proxy, by a client that would
// repeat a command five times.
func (s *stores) broken(t testing.TB) (*stores, *proxy) {
	t.Helper()
	p := newProxy(t, s.addr)
	c := s.dial(t, func(set *settings) {
		set.dial, set.retries, set.idle = p.dial, 5, 0
	})
	return s.over(c), p
}

func TestProxy_DropsAfterTheServerAnswered(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	b, p := s.broken(t)
	ctx, key := t.Context(), s.counts.attemptKey("k")
	number := func() string { return s.hash(t, key)["n"] }
	if _, err := b.counts.Hit(ctx, "k", time.Hour, at); err != nil || number() != "1" {
		t.Fatalf("a hit through the proxy: %v, counted %q", err, number())
	}
	p.drop(false, 0)
	if _, err := b.counts.Hit(ctx, "k", time.Hour, at); err == nil || number() != "1" || !p.spent() {
		t.Errorf("dropped before the server had it: %v, counted %q, want 1", err, number())
	}
	p.drop(true, 0)
	if _, err := b.counts.Hit(ctx, "k", time.Hour, at); err == nil || number() != "2" || !p.spent() {
		t.Errorf("dropped after the server answered: %v, counted %q, want 2", err, number())
	}
	if c, err := b.counts.Hit(ctx, "k", time.Hour, at); err != nil || c.N != 3 {
		t.Errorf("a hit on a new connection: %v, %v", c, err)
	}
}

var _ redis.Cmder = command{}
