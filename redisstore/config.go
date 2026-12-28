package redisstore

import (
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"regexp"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// Config names the server and the keys of a store.
type Config struct {
	// Client reaches the server. It is required, and it stays the application's:
	// its TLS, its credentials and its timeouts are set there. A store never lets
	// it send again a command that a server may have run, whatever its MaxRetries.
	//
	// Make it with ContextTimeoutEnabled: without that option go-redis ignores the
	// deadline of a context, and Config.Deadline of session bounds nothing. A
	// constructor refuses a client whose options say so.
	Client redis.UniversalClient

	// Prefix begins every key: 1 to 64 letters, digits, '.', '_', '-' or ':'. It is
	// required. Applications that share a server take prefixes of which none begins
	// with another.
	Prefix string
}

// FlowStore is a [store.FlowStore]. Make one with [NewFlowStore].
type FlowStore struct{ space }

// SessionStore is a [session.Store] with every capability of the contract but a
// shared transaction. Make one with [NewSessionStore].
type SessionStore struct{ space }

// Counter is an [attempt.Counter] and an [attempt.Peeker]. Its keys expire, so
// it needs no sweep. Make one with [NewCounter].
type Counter struct{ space }

var (
	_ store.FlowStore = (*FlowStore)(nil)
	_ interface {
		session.RotatingStore
		session.Toucher
		session.Lister
		session.Purger
		session.AttrsWriter
	} = (*SessionStore)(nil)
	_ attempt.PeekingCounter = (*Counter)(nil)
)

// NewFlowStore returns a FlowStore. It refuses a nil client, one that ignores the
// deadline of a context, and a bad prefix, and sends nothing.
func NewFlowStore(cfg Config) (*FlowStore, error) {
	sp, err := newSpace("NewFlowStore", cfg)
	if err != nil {
		return nil, err
	}
	return &FlowStore{sp}, nil
}

// NewSessionStore returns a SessionStore. It refuses a nil client, one that ignores
// the deadline of a context, and a bad prefix, and sends nothing.
func NewSessionStore(cfg Config) (*SessionStore, error) {
	sp, err := newSpace("NewSessionStore", cfg)
	if err != nil {
		return nil, err
	}
	return &SessionStore{sp}, nil
}

// NewCounter returns a Counter. It refuses a nil client, one that ignores the deadline
// of a context, and a bad prefix, and sends nothing.
func NewCounter(cfg Config) (*Counter, error) {
	sp, err := newSpace("NewCounter", cfg)
	if err != nil {
		return nil, err
	}
	return &Counter{sp}, nil
}

// space is a client and what every key begins with.
type space struct {
	client redis.UniversalClient
	prefix string // Config.Prefix and the version of the key layout
}

// A brace would move a key to another cluster slot, and the characters of a glob
// would widen the pattern of a scan.
var validPrefix = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

const layout = ":1:"

func newSpace(what string, cfg Config) (space, error) {
	if absent(cfg.Client) {
		return space{}, fmt.Errorf("redisstore: %s: Config.Client is nil", what)
	}
	if err := keepsDeadlines(cfg.Client); err != nil {
		return space{}, fmt.Errorf("redisstore: %s: Config.Client %w", what, err)
	}
	if !validPrefix.MatchString(cfg.Prefix) {
		return space{}, fmt.Errorf("redisstore: %s: Config.Prefix is not 1 to 64 letters, digits, '.', '_', '-' or ':'", what)
	}
	return space{client: cfg.Client, prefix: cfg.Prefix + layout}, nil
}

// absent reports whether c is nil, or holds a nil pointer.
func absent(c redis.UniversalClient) bool {
	if c == nil {
		return true
	}
	v := reflect.ValueOf(c)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

var (
	errIgnoresDeadlines = errors.New("ignores the deadline of a context: set ContextTimeoutEnabled in its options")
	errAutoPipeliner    = errors.New("is an AutoPipeliner, which ignores the deadline of a context: pass the client it was made from")
)

// keepsDeadlines refuses a client that is known to ignore the deadline of a context. It
// asks for the method and not for the type, so it reads a type that embeds a client too.
// Any other type says nothing about itself and passes.
func keepsDeadlines(c redis.UniversalClient) error {
	kept := true
	switch c := c.(type) {
	case interface{ Options() *redis.Options }:
		kept = c.Options().ContextTimeoutEnabled
	case interface{ Options() *redis.ClusterOptions }:
		kept = c.Options().ContextTimeoutEnabled
	case interface{ Options() *redis.RingOptions }:
		kept = c.Options().ContextTimeoutEnabled
	case *redis.AutoPipeliner:
		return errAutoPipeliner
	}
	if !kept {
		return errIgnoresDeadlines
	}
	return nil
}

var errUnready = errors.New("the store was not made by its constructor")

func (s *FlowStore) ready() error {
	if s == nil || s.client == nil {
		return errUnready
	}
	return nil
}

func (s *SessionStore) ready() error {
	if s == nil || s.client == nil {
		return errUnready
	}
	return nil
}

func (s *Counter) ready() error {
	if s == nil || s.client == nil {
		return errUnready
	}
	return nil
}

func (s *FlowStore) flowKey(id string) string { return s.prefix + "flow:" + id }

func (s *Counter) attemptKey(key string) string { return s.prefix + "attempt:" + key }

// All session keys carry one hash tag, so a cluster keeps them in one slot and
// one script reaches them all.

func (s *SessionStore) familyKey(family string) string   { return s.prefix + "{s}:fam:" + family }
func (s *SessionStore) indexKey(digest string) string    { return s.prefix + "{s}:tok:" + digest }
func (s *SessionStore) subjectKey(subject string) string { return s.prefix + "{s}:sub:" + subject }
func (s *SessionStore) holdKey(subject string) string    { return s.prefix + "{s}:hold:" + subject }
func (s *SessionStore) purgedKey(subject string) string  { return s.prefix + "{s}:purged:" + subject }
func (s *SessionStore) purgingKey() string               { return s.prefix + "{s}:purging" }

// digestText is how a digest stands in a key, a field and a value.
func digestText(d keyring.Digest) string { return base64.RawURLEncoding.EncodeToString(d) }
