package redisstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// Clients keep a connection for every racer of a suite, and some more.
const (
	racers   = 33
	poolSize = 40
)

// The instants of the tests lie far from the wall clock, on an odd microsecond.
var (
	at    = time.Date(2100, 2, 3, 4, 5, 6, 345_679_000, time.UTC)
	early = time.Date(2001, 2, 3, 4, 5, 6, 789_013_000, time.UTC)
)

const tick = time.Microsecond

// redisAddr names the one server of the run: a single node or a one-node cluster.
// Without it a test skips; with CI=true it fails.
func redisAddr(t testing.TB) string {
	t.Helper()
	addr := os.Getenv("GOAUTH_TEST_REDIS_ADDR")
	switch {
	case addr != "":
	case os.Getenv("CI") == "true":
		t.Fatal("GOAUTH_TEST_REDIS_ADDR is not set, and nothing is proved without a server")
	default:
		t.Skip("GOAUTH_TEST_REDIS_ADDR is not set")
	}
	return addr
}

// server is what the tests know about the server, and their own connection to it.
type server struct {
	addr      string
	isCluster bool
	version   string
	admin     *redis.Client // one connection to the node, past every store
	shared    redis.UniversalClient
}

var connect = sync.OnceValues(func() (*server, error) {
	s := &server{addr: os.Getenv("GOAUTH_TEST_REDIS_ADDR")}
	s.admin = redis.NewClient(&redis.Options{Addr: s.addr, ReadTimeout: 5 * time.Minute, WriteTimeout: time.Minute, MaxRetries: -1, PoolSize: 80})
	info, err := s.admin.Info(context.Background(), "server", "cluster").Result()
	if err != nil {
		return nil, err
	}
	s.isCluster = infoField(info, "cluster_enabled") == "1"
	s.version = infoField(info, "redis_version")
	s.shared = s.client(nil)
	return s, nil
})

func infoField(info, name string) string {
	for line := range strings.SplitSeq(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), name+":"); ok {
			return v
		}
	}
	return ""
}

func open(t testing.TB) *server {
	t.Helper()
	redisAddr(t)
	s, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// settings change how a client is made.
type settings struct {
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	retries  int
	timeout  time.Duration
	protocol int
	readOnly bool // of a cluster client: reads may go to a replica
	idle     int
}

// client opens a client of the server's own kind, with the hook of these tests on
// every node.
func (s *server) client(edit func(*settings)) redis.UniversalClient {
	set := settings{timeout: time.Minute, idle: racers}
	if edit != nil {
		edit(&set)
	}
	if s.isCluster {
		c := redis.NewClusterClient(&redis.ClusterOptions{
			Addrs: []string{s.addr}, PoolSize: poolSize, MinIdleConns: set.idle, ReadOnly: set.readOnly, Protocol: set.protocol,
			Dialer: set.dial, MaxRetries: set.retries, ReadTimeout: set.timeout, WriteTimeout: set.timeout, ContextTimeoutEnabled: true,
		})
		c.OnNewNode(func(n *redis.Client) { n.AddHook(hook{}) })
		return c
	}
	c := redis.NewClient(&redis.Options{
		Addr: s.addr, PoolSize: poolSize, MinIdleConns: set.idle, Protocol: set.protocol,
		Dialer: set.dial, MaxRetries: set.retries, ReadTimeout: set.timeout, WriteTimeout: set.timeout, ContextTimeoutEnabled: true,
	})
	c.AddHook(hook{})
	return c
}

func (s *server) dial(t testing.TB, edit func(*settings)) redis.UniversalClient {
	t.Helper()
	c := s.client(edit)
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

func random(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func name(t testing.TB, prefix string) string {
	t.Helper()
	return prefix + hex.EncodeToString(random(t, 8))
}

// config is a keyspace no other test writes to. It is removed when the test ends,
// so that scans stay short.
func config(t testing.TB, c redis.UniversalClient) Config {
	t.Helper()
	cfg := Config{Client: c, Prefix: name(t, "redisstore-test.")}
	admin := open(t).admin
	t.Cleanup(func() {
		ctx := context.Background()
		it := admin.Scan(ctx, 0, cfg.Prefix+"*", 1000).Iterator()
		for key := range it.Vals(ctx) {
			_ = admin.Unlink(ctx, key) //nolint:errcheck // every key has a lifetime of its own, or a tombstone nobody reads
		}
	})
	return cfg
}

// stores are the three stores over one keyspace.
type stores struct {
	*server
	flows    *FlowStore
	sessions *SessionStore
	counts   *Counter
	prefix   string // of every key
}

func newStores(t testing.TB) *stores {
	t.Helper()
	s := open(t)
	return s.stores(t, s.shared)
}

func (s *server) stores(t testing.TB, c redis.UniversalClient) *stores {
	t.Helper()
	cfg := config(t, c)
	flows, err := NewFlowStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := NewCounter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &stores{server: s, flows: flows, sessions: sessions, counts: counts, prefix: flows.prefix}
}

// over returns the same keyspace reached through another client.
func (s *stores) over(c redis.UniversalClient) *stores {
	out := *s
	sp := space{client: c, prefix: s.prefix}
	out.flows, out.sessions, out.counts = &FlowStore{sp}, &SessionStore{space: sp, place: new(place)}, &Counter{sp}
	return &out
}

// load makes the server know every script, so that no call of the test meets
// NOSCRIPT.
func (s *server) load(t testing.TB) {
	t.Helper()
	for _, sc := range scripts() {
		if err := s.admin.ScriptLoad(t.Context(), sc.src).Err(); err != nil {
			t.Fatalf("%s: %v", sc.name, err)
		}
	}
}

// keys lists the keys of the keyspace.
func (s *stores) keys(t testing.TB) []string {
	t.Helper()
	var out []string
	it := s.admin.Scan(t.Context(), 0, s.prefix+"*", 1000).Iterator()
	for key := range it.Vals(t.Context()) {
		out = append(out, key)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// image is what a keyspace holds: of each key its type and value, and the instant
// it expires at.
type image map[string]string

// contents answers a value in an order that does not depend on how the server keeps it.
const contents = `
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'string' then return {kind, redis.call('GET', KEYS[1])} end
if kind == 'zset' then return {kind, unpack(redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES'))} end
if kind == 'set' then
  local all = redis.call('SMEMBERS', KEYS[1])
  table.sort(all)
  return {kind, unpack(all)}
end
if kind == 'stream' then return {kind, redis.call('XLEN', KEYS[1])} end
return {kind}`

func (s *stores) image(t testing.TB) image {
	t.Helper()
	ctx, out := t.Context(), image{}
	for _, k := range s.keys(t) {
		v, err := s.admin.Eval(ctx, contents, []string{k}).Slice()
		if err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprintf("%v %q", s.expiry(t, k), v)
		if v[0] == "hash" {
			text += fmt.Sprintf(" %q", s.hash(t, k)) // printed in the order of its fields
		}
		out[k] = text
	}
	return out
}

func (s *stores) unchanged(t testing.TB, why string, before image) {
	t.Helper()
	if after := s.image(t); !maps.Equal(before, after) {
		t.Errorf("%s: the keyspace changed: %d keys before, %d after", why, len(before), len(after))
	}
}

// expiry returns the instant a key expires at, as the server states it.
func (s *stores) expiry(t testing.TB, key string) time.Duration {
	t.Helper()
	v, err := s.admin.PExpireTime(t.Context(), key).Result()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (s *stores) hash(t testing.TB, key string) map[string]string {
	t.Helper()
	h, err := s.admin.HGetAll(t.Context(), key).Result()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// eval runs a script of the test on the node.
func (s *server) eval(t testing.TB, src string, keys []string, args ...any) any {
	t.Helper()
	v, err := s.admin.Eval(t.Context(), src, keys, args...).Result()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// digests name the tokens of a family, the oldest first.
type digests = []keyring.Digest

// family is one family as a test handles it: what was created, and its tokens in
// order.
type family struct {
	rec     session.Record
	digests digests
}

func (f *family) head() keyring.Digest { return f.digests[len(f.digests)-1] }

func newDigest(t testing.TB) keyring.Digest {
	t.Helper()
	return append(keyring.Digest("k1."), random(t, 32)...)
}

func newSealed(t testing.TB) keyring.Sealed {
	t.Helper()
	return append(keyring.Sealed("k1."), random(t, 48)...)
}

// record builds a pending family of subject and its token.
func record(t testing.TB, subject string, now time.Time) (session.Record, session.TokenRow) {
	t.Helper()
	id := name(t, "fam-")
	rec := session.Record{
		Family: id, Subject: subject, State: session.StatePending, Generation: 1,
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: random(t, 8)}},
		Fingerprint: amr.Fingerprint(name(t, "fp-")), AuthTime: now, CreatedAt: now, ActivateBy: now.Add(5 * time.Second),
		LastSeenAt: now, ExpiresAt: now.Add(12 * time.Hour), Attrs: newSealed(t), AttrsVersion: 7, AttrsRev: 1,
	}
	row := session.TokenRow{
		Digest: newDigest(t), Family: id, Generation: 1, State: session.TokenPending, CreatedAt: now,
	}
	return rec, row
}

func (s *stores) pending(t testing.TB, subject string, now time.Time) *family {
	t.Helper()
	r, row := record(t, subject, now)
	if err := s.sessions.Create(t.Context(), r, row, now); err != nil {
		t.Fatal(err)
	}
	return &family{rec: r, digests: digests{row.Digest}}
}

func (s *stores) active(t testing.TB, subject string, now time.Time) *family {
	t.Helper()
	f := s.pending(t, subject, now)
	s.activate(t, f, now)
	return f
}

func (s *stores) activate(t testing.TB, f *family, now time.Time) {
	t.Helper()
	ok, err := s.sessions.Activate(t.Context(), session.Activation{Family: f.rec.Family, Digest: f.head(), Fingerprint: "fp"}, now)
	if !ok || err != nil {
		t.Fatalf("Activate = %v, %v", ok, err)
	}
}

// rotation asks to rotate presented, whose generation is gen.
func (f *family) rotation(t testing.TB, presented keyring.Digest, gen uint64, now time.Time) session.Rotation {
	t.Helper()
	return session.Rotation{
		Family: f.rec.Family, Presented: presented,
		Next:      session.TokenRow{Digest: newDigest(t), Family: f.rec.Family, Generation: gen + 1, State: session.TokenPending, CreatedAt: now},
		Successor: newSealed(t), Grace: 10 * time.Second, Skew: 2 * time.Second, PendingFor: 5 * time.Second,
	}
}

func (s *stores) rotates(t testing.TB, why string, r session.Rotation, now time.Time, want session.RotateOutcome) session.RotateResult {
	t.Helper()
	got, err := s.sessions.Rotate(t.Context(), r, now)
	if err != nil || got.Outcome != want {
		t.Fatalf("%s: Rotate = outcome %d, %v, want %d", why, got.Outcome, err, want)
	}
	return got
}

// begin starts a rotation of the head and leaves it pending.
func (s *stores) begin(t testing.TB, f *family, now time.Time) keyring.Digest {
	t.Helper()
	r := f.rotation(t, f.head(), s.get(t, f.rec.Family).Generation, now)
	s.rotates(t, "the head", r, now, session.RotateRotated)
	return r.Next.Digest
}

// rotate replaces the head.
func (s *stores) rotate(t testing.TB, f *family, now time.Time) {
	t.Helper()
	f.digests = append(f.digests, s.begin(t, f, now))
	s.activate(t, f, now)
}

func (s *stores) get(t testing.TB, id string) session.Record {
	t.Helper()
	r, err := s.sessions.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// rekeying asks to re-key a family at generation gen, dropping what was rotated at
// or after cut.
func (f *family) rekeying(t testing.TB, gen uint64, now, cut time.Time) session.Rekey {
	t.Helper()
	return session.Rekey{
		Family: f.rec.Family, Subject: f.rec.Subject, Generation: gen,
		Next:    session.TokenRow{Digest: newDigest(t), Family: f.rec.Family, Generation: gen + 1, State: session.TokenCurrent, CreatedAt: now},
		Methods: []amr.Method{amr.PWD, amr.OTP}, Proofs: []amr.Proof{{Kind: amr.TOTPInput, ID: random(t, 8)}},
		Fingerprint: "restamped", AuthTime: now, DropRotatedSince: cut,
	}
}

func (s *stores) rekey(t testing.TB, f *family, now, cut time.Time) {
	t.Helper()
	k := f.rekeying(t, s.get(t, f.rec.Family).Generation, now, cut)
	if ok, err := s.sessions.Rekey(t.Context(), k, now); !ok || err != nil {
		t.Fatalf("Rekey = %v, %v", ok, err)
	}
	f.digests = append(f.digests, k.Next.Digest)
}

func flow(t testing.TB, expires time.Time) store.Flow {
	t.Helper()
	return store.Flow{Kind: "test.v1", Payload: random(t, 32), ExpiresAt: expires}
}
