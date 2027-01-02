package redisstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/redis/go-redis/v9"
)

var errUnknownClient = errors.New("the client is neither a *redis.Client, a *redis.ClusterClient nor a *redis.Ring")

// node returns the client of the one node that holds the sessions: a scan asks the
// node it reaches and no other.
func (s *SessionStore) node(ctx context.Context) (*redis.Client, error) {
	key := s.familyKey("")
	switch c := s.client.(type) {
	case *redis.Client:
		return c, nil
	case *redis.ClusterClient:
		return c.MasterForKey(ctx, key)
	case *redis.Ring:
		return c.GetShardClientForKey(key)
	}
	return nil, errUnknownClient
}

// CheckServer refuses a server whose eviction policy is not noeviction: an evicted
// revocation, tombstone or count is a bypass. It reads maxmemory_policy from INFO
// memory, which needs no permission for CONFIG, on every master of a cluster and
// every shard of a ring that is up, and refuses a server that does not answer it or
// leaves the field out. It refuses a ring of which fewer shards could be asked than its
// options name, because one of them is down, and a ring of which none could be asked.
// Call it at start.
//
// It does not ask whether the server keeps its writes across a restart, nor whether it is a
// replica, which refuses every write. Both are the application's: see "What a failover
// loses" and "What the application keeps" in the package comment.
//
// The client does not say how many shards a ring has once SetAddrs has changed them, so
// there one that is down can be passed over without an error. Check such a ring while all
// its shards are up, or check each shard with a client of its own. A ring that SetAddrs
// left with fewer shards than its options name is refused although all of them are up.
func CheckServer(ctx context.Context, c redis.UniversalClient) (err error) {
	defer func() { err = annotate("CheckServer", err) }()
	if absent(c) {
		return errors.New("the client is nil")
	}
	var asked atomic.Int64
	check := func(ctx context.Context, node *redis.Client) error {
		asked.Add(1)
		return checkNode(ctx, node)
	}
	want := int64(1)
	switch c := c.(type) {
	case *redis.Client:
		return checkNode(ctx, c)
	case *redis.ClusterClient:
		err = c.ForEachMaster(ctx, check)
	case *redis.Ring:
		want = int64(len(c.Options().Addrs)) // ForEachShard leaves out a shard that is down
		err = c.ForEachShard(ctx, check)
	default:
		return errUnknownClient
	}
	if err == nil && asked.Load() == 0 {
		return errors.New("no server could be asked")
	}
	if err == nil && asked.Load() < want {
		return fmt.Errorf("%d of %d servers could be asked", asked.Load(), want)
	}
	return err
}

func checkNode(ctx context.Context, c *redis.Client) error {
	info, err := c.Info(ctx, "memory").Result()
	if err != nil {
		return fmt.Errorf("INFO memory of %s: %w", c.Options().Addr, err)
	}
	for line := range strings.SplitSeq(info, "\n") {
		if policy, ok := strings.CutPrefix(strings.TrimSpace(line), "maxmemory_policy:"); ok {
			if policy != "noeviction" {
				return fmt.Errorf("the eviction policy of %s is %q; it must be noeviction", c.Options().Addr, policy)
			}
			return nil
		}
	}
	return fmt.Errorf("INFO memory of %s names no eviction policy", c.Options().Addr)
}
