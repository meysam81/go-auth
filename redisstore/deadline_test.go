package redisstore

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/redis/go-redis/v9"
)

// farAway is a timeout of a client that no test waits for: only the deadline of a call
// can end it earlier.
const farAway = 2 * time.Minute

// timing is what the options of a client say about time.
type timing struct {
	keeps       bool // ContextTimeoutEnabled
	read, write time.Duration
}

// opened are the ways to make a client. None of them connects before a command is sent.
var opened = map[string]func(addr string, of timing) redis.UniversalClient{
	"NewClient": func(addr string, of timing) redis.UniversalClient { return single(addr, of) },
	"NewClusterClient": func(addr string, of timing) redis.UniversalClient {
		return redis.NewClusterClient(&redis.ClusterOptions{
			ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) {
				return []redis.ClusterSlot{{Start: 0, End: 16383, Nodes: []redis.ClusterNode{{Addr: addr}}}}, nil
			},
			DialTimeout: farAway, ReadTimeout: of.read, WriteTimeout: of.write, PoolTimeout: farAway, ContextTimeoutEnabled: of.keeps,
		})
	},
	"NewRing": func(addr string, of timing) redis.UniversalClient {
		return redis.NewRing(&redis.RingOptions{
			Addrs: map[string]string{"a": addr}, HeartbeatFrequency: time.Hour,
			DialTimeout: farAway, ReadTimeout: of.read, WriteTimeout: of.write, PoolTimeout: farAway, ContextTimeoutEnabled: of.keeps,
		})
	},
	"NewFailoverClient": func(addr string, of timing) redis.UniversalClient {
		return redis.NewFailoverClient(failover(addr, of))
	},
	"NewFailoverClusterClient": func(addr string, of timing) redis.UniversalClient {
		return redis.NewFailoverClusterClient(failover(addr, of))
	},
	"NewUniversalClient": func(addr string, of timing) redis.UniversalClient {
		return redis.NewUniversalClient(&redis.UniversalOptions{
			Addrs: []string{addr}, DialTimeout: farAway, ReadTimeout: of.read, WriteTimeout: of.write, PoolTimeout: farAway, ContextTimeoutEnabled: of.keeps,
		})
	},
	"a type that embeds a client": func(addr string, of timing) redis.UniversalClient {
		return struct{ *redis.Client }{single(addr, of)}
	},
}

func single(addr string, of timing) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr: addr, DialTimeout: farAway, ReadTimeout: of.read, WriteTimeout: of.write, PoolTimeout: farAway, ContextTimeoutEnabled: of.keeps,
	})
}

func failover(addr string, of timing) *redis.FailoverOptions {
	return &redis.FailoverOptions{
		MasterName: "m", SentinelAddrs: []string{addr},
		DialTimeout: farAway, ReadTimeout: of.read, WriteTimeout: of.write, PoolTimeout: farAway, ContextTimeoutEnabled: of.keeps,
	}
}

func closing(t testing.TB, c redis.UniversalClient) redis.UniversalClient {
	t.Helper()
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

// CWE-1088: over a client that ignores the deadline of a context, Config.Deadline of
// session bounds nothing. The error names the option, for the one who starts the
// application to set.
func TestNew_RefusesAClientThatIgnoresDeadlines(t *testing.T) {
	t.Parallel()
	for what, build := range constructors {
		for how, client := range opened {
			err := build(Config{Client: closing(t, client("127.0.0.1:1", timing{read: farAway, write: farAway})), Prefix: "app"})
			if err == nil || !strings.Contains(err.Error(), "ContextTimeoutEnabled") || !strings.Contains(err.Error(), what) {
				t.Errorf("%s with %s and its default options: %v, want an error that names the option", what, how, err)
			}
			if err := build(Config{Client: closing(t, client("127.0.0.1:1", timing{keeps: true, read: farAway, write: farAway})), Prefix: "app"}); err != nil {
				t.Errorf("%s with %s and ContextTimeoutEnabled: %v", what, how, err)
			}
		}
	}
}

// CWE-1088: go-redis puts no deadline on the socket for a read or a write timeout of -2,
// whatever ContextTimeoutEnabled says, so a call to a server that hangs never ends. -1,
// no timeout of the client's own, keeps the deadline of the context (measured with
// go-redis 9.24.1). A client shows each as another number than it was given.
func TestNew_RefusesAClientThatSetsNoDeadlineOnTheSocket(t *testing.T) {
	t.Parallel()
	for what, build := range constructors {
		refuses := func(how string, c redis.UniversalClient) {
			t.Helper()
			if err := build(Config{Client: closing(t, c), Prefix: "app"}); err == nil || !strings.Contains(err.Error(), "-2") || !strings.Contains(err.Error(), what) {
				t.Errorf("%s with %s: %v, want an error that names the timeout", what, how, err)
			}
		}
		for how, client := range opened {
			refuses(how+", ReadTimeout -2", client("127.0.0.1:1", timing{keeps: true, read: -2}))
			refuses(how+", WriteTimeout -2", client("127.0.0.1:1", timing{keeps: true, write: -2}))
			// A write timeout that is not set follows the read timeout, so each half also
			// stands alone here, beside a timeout of its own for the other.
			refuses(how+", ReadTimeout -2 beside a WriteTimeout", client("127.0.0.1:1", timing{keeps: true, read: -2, write: time.Second}))
			refuses(how+", WriteTimeout -2 beside a ReadTimeout", client("127.0.0.1:1", timing{keeps: true, read: time.Second, write: -2}))
			for _, given := range []time.Duration{-1, 0, 1, time.Second} {
				if err := build(Config{Client: closing(t, client("127.0.0.1:1", timing{keeps: true, read: given, write: given})), Prefix: "app"}); err != nil {
					t.Errorf("%s with %s and timeouts of %d: %v", what, how, given, err)
				}
			}
		}
		// WithTimeout takes the number as it is, so here -1 is what sets no deadline.
		refuses("WithTimeout(-1)", single("127.0.0.1:1", timing{keeps: true}).WithTimeout(-1))
		refuses("WithTimeout(-2)", single("127.0.0.1:1", timing{keeps: true}).WithTimeout(-2))
	}
}

// noOptions has the method and nothing to answer.
type noOptions struct{ redis.UniversalClient }

func (noOptions) Options() *redis.Options { return nil }

// CWE-476: a type that embeds a nil client is not nil itself. Whoever starts the
// application gets an error and not a panic.
func TestNew_RefusesAClientWithoutOptions(t *testing.T) {
	t.Parallel()
	for how, client := range map[string]redis.UniversalClient{
		"a type whose Options answers nil":      noOptions{},
		"a value that embeds a nil client":      struct{ *redis.Client }{},
		"a pointer that embeds a nil client":    &struct{ *redis.Client }{},
		"a value that embeds a nil cluster one": struct{ *redis.ClusterClient }{},
		"a value that embeds a nil ring":        struct{ *redis.Ring }{},
	} {
		for what, build := range constructors {
			if err := build(Config{Client: client, Prefix: "app"}); err == nil || !strings.Contains(err.Error(), what) {
				t.Errorf("%s with %s: %v, want an error", what, how, err)
			}
		}
	}
}

// An AutoPipeliner waits for its batch whatever the context says, also when the client
// it was made from keeps deadlines (measured with go-redis 9.24.1).
func TestNew_RefusesAnAutoPipeliner(t *testing.T) {
	t.Parallel()
	pipeliner, err := closing(t, single("127.0.0.1:1", timing{keeps: true})).AutoPipeline()
	if err != nil {
		t.Fatal(err)
	}
	for what, build := range constructors {
		if err := build(Config{Client: pipeliner, Prefix: "app"}); err == nil || !strings.Contains(err.Error(), "AutoPipeliner") {
			t.Errorf("%s with an AutoPipeliner: %v, want it refused by name", what, err)
		}
	}
}

// What the options of a client do not show is left to the application, as the package
// comment says. A type of its own may keep deadlines, so it is not refused.
func TestNew_AcceptsAClientWhoseOptionsItCannotRead(t *testing.T) {
	t.Parallel()
	for what, build := range constructors {
		if err := build(Config{Client: wrapped{offline(t)}, Prefix: "app"}); err != nil {
			t.Errorf("%s with a client of another type: %v", what, err)
		}
	}
}

// hung accepts connections and never answers: a server that stands still, until stop
// closes them. A client that is closed before that waits for its own timeout.
func hung(t testing.TB) (addr string, stop func()) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var open []net.Conn
	var stopped bool
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if open = append(open, c); stopped {
				_ = c.Close() //nolint:errcheck // nothing depends on it
			}
			mu.Unlock()
		}
	}()
	return l.Addr().String(), func() {
		_ = l.Close() //nolint:errcheck // nothing depends on it
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		for _, c := range open {
			_ = c.Close() //nolint:errcheck // nothing depends on it
		}
	}
}

// CWE-1088: Deadline is the longest a Mint, Refresh, Reauthenticate or Restamp may take.
// The client's own timeouts are minutes away or off, so a call that comes back at all before
// them was ended by its deadline.
func TestDeadline_EndsACallToAServerThatHangs(t *testing.T) {
	t.Parallel()
	for how, client := range opened {
		for own, timeout := range map[string]time.Duration{"timeouts far away": farAway, "no timeouts": -1} {
			t.Run(how+", "+own, func(t *testing.T) {
				t.Parallel()
				m, err := session.New(session.Config{
					Ring: ring(t), Audit: audit.Discard(), Policy: amr.Standard(),
					Lifetime: 12 * time.Hour, Idle: time.Hour, Deadline: 200 * time.Millisecond, TouchEvery: time.Minute,
					Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1_000), Reads: session.ReadYourWrites,
				})
				if err != nil {
					t.Fatal(err)
				}
				addr, stop := hung(t)
				defer stop()
				sessions, err := NewSessionStore(Config{Client: closing(t, client(addr, timing{keeps: true, read: timeout, write: timeout})), Prefix: "app"})
				if err != nil {
					t.Fatal(err)
				}
				answered := make(chan error, 1)
				go func() {
					_, err := stepUp(t.Context(), m, sessions, "a-family", "a-subject", at)
					answered <- err
				}()
				select {
				case err := <-answered:
					infrastructure(t, "a step-up while the server hangs", err)
				case <-time.After(farAway / 2):
					t.Error("a step-up outlived its deadline by far")
				}
			})
		}
	}
}
