package redisstore

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// offline is a client no test connects.
func offline(t testing.TB) redis.UniversalClient {
	t.Helper()
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: time.Second, ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

// constructors runs each constructor and returns its error.
var constructors = map[string]func(Config) error{
	"NewFlowStore":    func(c Config) error { _, err := NewFlowStore(c); return err },
	"NewSessionStore": func(c Config) error { _, err := NewSessionStore(c); return err },
	"NewCounter":      func(c Config) error { _, err := NewCounter(c); return err },
}

func TestNew_RefusesIncompleteConfig(t *testing.T) {
	t.Parallel()
	c := offline(t)
	bad := map[string]Config{
		"no client":          {Prefix: "app"},
		"a nil client":       {Client: (*redis.Client)(nil), Prefix: "app"},
		"a nil cluster":      {Client: (*redis.ClusterClient)(nil), Prefix: "app"},
		"a nil ring":         {Client: (*redis.Ring)(nil), Prefix: "app"},
		"no prefix":          {Client: c},
		"a prefix of 65":     {Client: c, Prefix: strings.Repeat("a", 65)},
		"an opening brace":   {Client: c, Prefix: "a{b"},
		"a closing brace":    {Client: c, Prefix: "a}b"},
		"a star":             {Client: c, Prefix: "a*"},
		"a question mark":    {Client: c, Prefix: "a?"},
		"a bracket":          {Client: c, Prefix: "a["},
		"a space":            {Client: c, Prefix: "a b"},
		"a slash":            {Client: c, Prefix: "a/b"},
		"a non-ASCII letter": {Client: c, Prefix: "aé"},
		"a NUL":              {Client: c, Prefix: "a\x00"},
		"a line end":         {Client: c, Prefix: "app\n"},
	}
	for what, build := range constructors {
		for why, cfg := range bad {
			if err := build(cfg); err == nil {
				t.Errorf("%s with %s: no error", what, why)
			}
		}
	}
}

func TestNew_AcceptsPrefixBounds(t *testing.T) {
	t.Parallel()
	c := offline(t)
	const every = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-:"
	for what, build := range constructors {
		for _, prefix := range []string{"a", every[:64], every[len(every)-64:]} {
			if err := build(Config{Client: c, Prefix: prefix}); err != nil {
				t.Errorf("%s with the prefix %q: %v", what, prefix, err)
			}
		}
	}
}

// A store that no constructor made has no client, and answering "not found" for it
// would sign everybody out, or count nothing.
func TestStores_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for what, s := range map[string]*stores{
		"nil":  {},
		"zero": {flows: &FlowStore{}, sessions: &SessionStore{}, counts: &Counter{}},
	} {
		for _, c := range calls(t, nil, s, at) {
			_, err := c.run(t.Context(), at)
			infrastructure(t, c.name+" on a "+what+" store", err)
		}
	}
}

// sentinels are the errors that mean an answer.
var sentinels = []error{store.ErrNotFound, store.ErrDuplicate, session.ErrPurged}

// infrastructure requires an error that matches no sentinel.
func infrastructure(t testing.TB, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", what)
	}
	for _, s := range sentinels {
		if errors.Is(err, s) {
			t.Errorf("%s: the error matches %v: %v", what, s, err)
		}
	}
}

func TestKeys_AreTheStatedOnes(t *testing.T) {
	t.Parallel()
	c := offline(t)
	cfg := Config{Client: c, Prefix: "app"}
	flows, err1 := NewFlowStore(cfg)
	sessions, err2 := NewSessionStore(cfg)
	counts, err3 := NewCounter(cfg)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	digest := keyring.Digest{0xfb, 0xff, 0x00} // "-_8A": the alphabet of URLs, no padding
	for got, want := range map[string]string{
		flows.flowKey("f1"):                   "app:1:flow:f1",
		counts.attemptKey("a1"):               "app:1:attempt:a1",
		sessions.familyKey("fam"):             "app:1:{s}:fam:fam",
		sessions.indexKey(digestText(digest)): "app:1:{s}:tok:-_8A",
		sessions.subjectKey("{x}"):            "app:1:{s}:sub:{x}",
		sessions.holdKey("u}{x}"):             "app:1:{s}:hold:u}{x}",
		sessions.purgedKey("u"):               "app:1:{s}:purged:u",
		sessions.purgingKey():                 "app:1:{s}:purging",
	} {
		if got != want {
			t.Errorf("the key %q, want %q", got, want)
		}
	}
	s := newStores(t)
	var slots []int64
	for _, subject := range []string{"u", "{x}", "}{y}", "a:b"} {
		for _, key := range []string{
			s.sessions.familyKey(subject), s.sessions.indexKey(subject), s.sessions.subjectKey(subject),
			s.sessions.holdKey(subject), s.sessions.purgedKey(subject), s.sessions.purgingKey(),
		} {
			if s.isCluster {
				slot, err := s.admin.ClusterKeySlot(t.Context(), key).Result()
				if err != nil {
					t.Fatal(err)
				}
				slots = append(slots, slot)
			}
		}
	}
	slices.Sort(slots)
	if len(slices.Compact(slots)) > 1 {
		t.Errorf("the session keys lie in the slots %v, want one", slots)
	}
}

func matches(err, target error) bool { return errors.Is(err, target) }
