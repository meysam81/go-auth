package redisstore

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/redis/go-redis/v9"
)

// informant answers INFO in place of the server at an address, or lets it answer.
type informant struct {
	mu    sync.Mutex
	asked []string // the addresses, in the order they were asked
	say   func(addr string) (info string, answer bool, err error)
}

func (i *informant) on(c *redis.Client) { c.AddHook(informHook{i, c.Options().Addr}) }

func (i *informant) addresses() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := slices.Clone(i.asked)
	slices.Sort(out)
	return out
}

type informHook struct {
	*informant
	addr string
}

func (informHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h informHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		s, ok := cmd.(*redis.StringCmd)
		if !ok || cmd.Name() != "info" {
			return next(ctx, cmd)
		}
		h.mu.Lock()
		h.asked = append(h.asked, h.addr)
		h.mu.Unlock()
		if h.say != nil {
			if info, answer, err := h.say(h.addr); answer {
				s.SetVal(info)
				s.SetErr(err)
				return err
			}
		}
		return next(ctx, cmd)
	}
}

func (informHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// twoNames are two addresses of the one server, which a client takes for two.
func (s *server) twoNames(t testing.TB) []string {
	t.Helper()
	_, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	return []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("localhost", port)}
}

// twoMasters is a cluster client of two masters.
func (s *server) twoMasters(t testing.TB, i *informant) *redis.ClusterClient {
	t.Helper()
	names := s.twoNames(t)
	c := redis.NewClusterClient(&redis.ClusterOptions{ContextTimeoutEnabled: true, ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) {
		return []redis.ClusterSlot{
			{Start: 0, End: 8191, Nodes: []redis.ClusterNode{{Addr: names[0]}}},
			{Start: 8192, End: 16383, Nodes: []redis.ClusterNode{{Addr: names[1]}}},
		}, nil
	}})
	c.OnNewNode(i.on)
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

func ringOf(t testing.TB, i *informant, addrs ...string) *redis.Ring {
	t.Helper()
	shards := map[string]string{}
	for n, addr := range addrs {
		shards[string(rune('a'+n))] = addr
	}
	c := redis.NewRing(&redis.RingOptions{
		Addrs: shards, HeartbeatFrequency: 10 * time.Millisecond, MaxRetries: -1, PoolSize: poolSize, ContextTimeoutEnabled: true,
		NewClient: func(o *redis.Options) *redis.Client { // OnNewNode would come too late for these shards
			n := redis.NewClient(o)
			n.AddHook(hook{})
			if i != nil {
				i.on(n)
			}
			return n
		},
	})
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

func TestCheckServer_AcceptsNoeviction(t *testing.T) { //nolint:paralleltest // it sets the policy of the server
	s := open(t)
	s.configure(t, "maxmemory-policy", "noeviction")
	for what, c := range map[string]redis.UniversalClient{
		"its own kind of client": s.shared, "a client of one node": s.admin,
		"two masters": s.twoMasters(t, &informant{}), "a ring": ringOf(t, nil, s.twoNames(t)...),
	} {
		if err := CheckServer(t.Context(), c); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// A server that evicts forgets a revocation, a tombstone or a count when memory is
// short, and says nothing.
func TestCheckServer_RefusesEviction(t *testing.T) { //nolint:paralleltest // it sets the policy of the server
	s := open(t)
	refused := 0
	for _, policy := range []string{
		"allkeys-lru", "allkeys-lfu", "allkeys-random", "allkeys-lrm", "volatile-lru", "volatile-lfu", "volatile-random", "volatile-ttl", "volatile-lrm",
	} {
		s.configure(t, "maxmemory-policy", "noeviction")
		if err := s.admin.ConfigSet(t.Context(), "maxmemory-policy", policy).Err(); err != nil {
			continue // a policy of a later version
		}
		refused++
		for _, c := range []redis.UniversalClient{s.shared, s.admin, s.twoMasters(t, &informant{}), ringOf(t, nil, s.addr)} {
			if err := CheckServer(t.Context(), c); err == nil || !strings.Contains(err.Error(), policy) {
				t.Errorf("%T of a server with %s: %v, want an error that names the policy", c, policy, err)
			}
		}
	}
	if refused < 7 {
		t.Errorf("the server knows %d policies that evict, want 7 at least", refused)
	}
}

func TestCheckServer_RefusesWhenPolicyIsUnreadable(t *testing.T) {
	t.Parallel()
	s := open(t)
	denied := errors.New("NOPERM this user has no permissions to run the 'info' command")
	for why, say := range map[string]func(string) (string, bool, error){
		"an error":              func(string) (string, bool, error) { return "", true, denied },
		"no field":              func(string) (string, bool, error) { return "# Memory\r\nused_memory:1\r\n", true, nil },
		"an empty value":        func(string) (string, bool, error) { return "maxmemory_policy:\r\n", true, nil },
		"nothing":               func(string) (string, bool, error) { return "", true, nil },
		"a value in a sentence": func(string) (string, bool, error) { return "x_maxmemory_policy:noeviction\r\n", true, nil },
		"a longer value":        func(string) (string, bool, error) { return "maxmemory_policy:noeviction2\r\n", true, nil },
	} {
		i := &informant{say: say}
		c := redis.NewClient(&redis.Options{Addr: s.addr})
		i.on(c)
		if err := CheckServer(t.Context(), c); err == nil {
			t.Errorf("%s: no error", why)
		}
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}
}

// evicts makes one address say that it evicts.
func evicts(bad string) func(string) (string, bool, error) {
	return func(addr string) (string, bool, error) {
		if addr == bad {
			return "maxmemory_policy:allkeys-lru\r\n", true, nil
		}
		return "maxmemory_policy:noeviction\r\n", true, nil
	}
}

func TestCheckServer_AsksEveryMaster(t *testing.T) {
	t.Parallel()
	s := open(t)
	names := s.twoNames(t)
	for _, bad := range append(slices.Clone(names), "") {
		i := &informant{say: evicts(bad)}
		err := CheckServer(t.Context(), s.twoMasters(t, i))
		if (err != nil) != (bad != "") || err != nil && !strings.Contains(err.Error(), bad) {
			t.Errorf("a cluster whose master %q evicts: %v", bad, err)
		}
		if got := i.addresses(); !slices.Equal(got, names) {
			t.Errorf("it asked %v, want %v", got, names)
		}
	}
}

func TestCheckServer_AsksEveryShardOfARing(t *testing.T) {
	t.Parallel()
	s := open(t)
	names := s.twoNames(t)
	for _, bad := range append(slices.Clone(names), "") {
		i := &informant{say: evicts(bad)}
		err := CheckServer(t.Context(), ringOf(t, i, names...))
		if (err != nil) != (bad != "") || err != nil && !strings.Contains(err.Error(), bad) {
			t.Errorf("a ring whose shard %q evicts: %v", bad, err)
		}
		if got := i.addresses(); !slices.Equal(got, names) {
			t.Errorf("it asked %v, want %v", got, names)
		}
	}
}

// The client leaves out a shard that is down, and every key of it goes to another
// one: nobody asked the shard that comes back.
func TestCheckServer_RefusesARingWithAShardDown(t *testing.T) {
	t.Parallel()
	s := open(t)
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // it is closed at once
	if err != nil {
		t.Fatal(err)
	}
	down := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	c := ringOf(t, nil, s.addr, down)
	hasUp(t, c, 1)
	if err := CheckServer(t.Context(), c); err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Errorf("a ring with a shard down: %v, want an error that says so", err)
	}
}

// hasUp waits until the heartbeat of the ring has found n shards up and no more.
func hasUp(t *testing.T, c *redis.Ring, n int) {
	t.Helper()
	for end := time.Now().Add(patience); c.Len() != n; {
		if time.Now().After(end) {
			t.Fatalf("the ring holds %d shards, want %d", c.Len(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// A ring takes shards from SetAddrs too, and its options go on naming those it began with.
// One of which no shard was asked is refused. Of one that answers in part the client does
// not say that there is another shard, so CheckServer passes it, also when the one that is
// down was named in the options and another took its place in the count. Its comment says
// what to do.
func TestCheckServer_OfARingThatSetAddrsFilled(t *testing.T) {
	t.Parallel()
	s := open(t)
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // it is closed at once
	if err != nil {
		t.Fatal(err)
	}
	down := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		atStart []string
		later   map[string]string
		up      int
		want    string
	}{
		"no shard at all": {nil, nil, 0, "no server could be asked"},
		"no shard in the options, one added and down": {nil, map[string]string{"b": down}, 0, "no server could be asked"},
		"no shard in the options, one added and up":   {nil, map[string]string{"b": s.addr}, 1, ""},
		"one shard in the options, one added and down": {
			[]string{s.addr}, map[string]string{"a": s.addr, "b": down}, 1, "",
		},
		"two shards in the options, one of them down, one added and up": {
			[]string{s.addr, down}, map[string]string{"a": s.addr, "b": down, "c": s.addr}, 2, "",
		},
		"two shards in the options, one of them taken out, the other up": {
			[]string{s.addr, down}, map[string]string{"a": s.addr}, 1, "1 of 2",
		},
	} {
		c := ringOf(t, nil, tc.atStart...)
		c.SetAddrs(tc.later)
		hasUp(t, c, tc.up)
		err := CheckServer(t.Context(), c)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestCheckServer_NilAndUnknownClientRefused(t *testing.T) {
	t.Parallel()
	c := offline(t)
	for why, bad := range map[string]redis.UniversalClient{
		"nil": nil, "a nil client": (*redis.Client)(nil), "a nil cluster": (*redis.ClusterClient)(nil), "a nil ring": (*redis.Ring)(nil),
		"another type": wrapped{c}, "a server that is not there": c,
	} {
		if err := CheckServer(t.Context(), bad); err == nil {
			t.Errorf("%s: no error", why)
		}
	}
}

// suites runs the three suites over a client.
func suites(t *testing.T, c redis.UniversalClient) {
	t.Helper()
	hold(t, c)
	t.Run("Flow", flowtest.Suite(flowHarness(t, c)))
	t.Run("Counter", attempttest.Suite(counterHarness(t, c)))
	t.Run("Session", sessiontest.Suite(sessionHarness(t, c)))
}

func TestRing_RunsTheStores(t *testing.T) {
	t.Parallel()
	s := open(t)
	suites(t, ringOf(t, nil, s.twoNames(t)...))
}

// The older protocol answers a null, a number and a list in another form.
func TestProtocol2_RunsTheStores(t *testing.T) {
	t.Parallel()
	s := open(t)
	suites(t, s.dial(t, func(set *settings) { set.protocol = 2 }))
}
