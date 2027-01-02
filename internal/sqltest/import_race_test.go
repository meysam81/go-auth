package sqltest

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// One secret moved in many times at once, under every ring of a rotation, beside the
// consume and the sweep, is granted once.
func TestImport_BesideConsumeAndSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		h := d.migrated(t, options{conns: 12}).handle(t)
		s, err := sqlstore.NewTokenStore(h)
		if err != nil {
			t.Fatal(err)
		}
		p := newRingPhases(t)
		managers := make([]*token.Manager, 0, 2)
		for _, ring := range []*keyring.Ring{p.first, p.second} {
			m, err := token.New(token.Config{Ring: ring, Audit: audit.Discard(), Purpose: "reset", TTL: time.Hour, Older: token.KeepOlder})
			if err != nil {
				t.Fatal(err)
			}
			managers = append(managers, m)
		}
		ctx := context.Background()
		for round := range 100 {
			subject, given := "s-"+rand.Text(), keyring.NewSecret(rand.Text())
			req := token.ImportRequest{Token: given, Subject: subject, IssuedAt: t0, ExpiresAt: t0.Add(time.Minute)}
			var grants, imports atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range 9 {
				wg.Go(func() {
					<-start
					m := managers[i%2]
					switch i % 3 {
					case 0:
						err := m.Import(ctx, s, req, t0)
						if err == nil {
							imports.Add(1)
						} else if !errors.Is(err, store.ErrDuplicate) {
							t.Errorf("import: %v", err)
						}
					case 1:
						if _, err := m.Consume(ctx, s, given, t0); err == nil {
							grants.Add(1)
						}
					case 2:
						if _, err := sqlstore.Sweep(ctx, h, t0, 100); err != nil {
							t.Errorf("sweep: %v", err)
						}
					}
				})
			}
			close(start)
			wg.Wait()
			if _, err := managers[round%2].Consume(ctx, s, given, t0); err == nil {
				grants.Add(1)
			}
			for _, m := range managers {
				if err := m.Import(ctx, s, req, t0); !errors.Is(err, store.ErrDuplicate) {
					t.Fatalf("a spent secret is moved again: %v", err)
				}
			}
			if imports.Load() != 1 || grants.Load() != 1 {
				t.Fatalf("round %d: %d imports, %d grants", round, imports.Load(), grants.Load())
			}
		}
	})
}
