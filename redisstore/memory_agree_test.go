package redisstore

import (
	"context"
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// Rotate, Activate, Rekey, Lookup and EraseSuccessors with clocks that go back
// and forth answer as the memory store of sessiontest does.
func TestSession_RotateRekeyAndSweepAnswerAsTheMemoryStore(t *testing.T) {
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	t.Parallel()
	cfg := config(t, open(t).shared)
	const seeds = 400
	ctx := context.Background()
	bad := 0
	outcomes := map[string]int{}
	for seed := 0; seed < seeds && bad < 5; seed++ {
		rng := mrand.New(mrand.NewPCG(uint64(seed), 11))
		// A keyspace for each history, below the one that is removed at the end.
		rs, err := NewSessionStore(Config{Client: cfg.Client, Prefix: fmt.Sprintf("%s.%d", cfg.Prefix, seed)})
		if err != nil {
			t.Fatal(err)
		}
		stores := []session.RotatingStore{sessiontest.NewMemoryStore(), rs}
		base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		at := func() time.Time { return base.Add(time.Duration(rng.IntN(30)) * time.Second) }
		fam := rand.Text()
		sub := "sub" + rand.Text()
		n := 0
		newDigest := func() keyring.Digest { n++; return keyring.Digest(fmt.Sprintf("%s-%04d", fam, n)) }
		first := newDigest()
		known := []keyring.Digest{first}
		var hist []string
		for _, s := range stores {
			err := s.Create(ctx, session.Record{
				Family: fam, Subject: sub, State: session.StatePending, Generation: 1, Methods: []amr.Method{amr.PWD},
				Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte("p")}}, Fingerprint: "x", AuthTime: base,
				CreatedAt: base, LastSeenAt: base, ActivateBy: base.Add(time.Hour), ExpiresAt: base.Add(time.Hour), AttrsRev: 1,
			}, session.TokenRow{Digest: first, Family: fam, Generation: 1, State: session.TokenPending, CreatedAt: base}, base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Activate(ctx, session.Activation{Family: fam, Digest: first, Fingerprint: "x"}, base); err != nil {
				t.Fatal(err)
			}
		}
		head, pending, prev := 0, -1, 0
		gen := uint64(1)
		grace := []time.Duration{0, 5 * time.Second, 10 * time.Second}[rng.IntN(3)]
		for step := 0; step < 60; step++ {
			op := rng.IntN(12)
			now := at()
			var name string
			var res [2]string
			pick := func() int {
				switch rng.IntN(5) {
				case 0:
					return rng.IntN(len(known))
				case 1:
					if pending >= 0 {
						return pending
					}
				case 2:
					return prev
				}
				return head
			}
			switch {
			case op < 3:
				p := pick()
				next := newDigest()
				known = append(known, next)
				d := known[p]
				rec, row, lerr := stores[0].Lookup(ctx, []keyring.Digest{d})
				g := row.Generation
				if lerr != nil {
					g = rec.Generation
				}
				name = fmt.Sprintf("rotate d%d now=%d grace=%v", p, int(now.Sub(base).Seconds()), grace)
				for i, s := range stores {
					r, err := s.Rotate(ctx, session.Rotation{
						Family: fam, Presented: d, Next: session.TokenRow{Digest: next, Family: fam, Generation: g + 1, State: session.TokenPending, CreatedAt: now},
						Successor: keyring.Sealed("S" + string(next)), Grace: grace, Skew: 2 * time.Second, PendingFor: 5 * time.Second,
					}, now)
					res[i] = fmt.Sprintf("%d %s %s %d %v", r.Outcome, r.Successor, r.SuccessorDigest, r.Generation, err != nil)
					if i == 0 {
						outcomes[fmt.Sprint("rotate", r.Outcome)]++
						if r.Outcome == session.RotateRotated {
							pending = len(known) - 1
						}
					}
				}
			case op < 6:
				p := pick()
				if pending >= 0 && rng.IntN(4) != 0 {
					p = pending
				}
				name = fmt.Sprintf("activate d%d now=%d", p, int(now.Sub(base).Seconds()))
				for i, s := range stores {
					ok, err := s.Activate(ctx, session.Activation{Family: fam, Digest: known[p], Fingerprint: "y"}, now)
					res[i] = fmt.Sprint(ok, err != nil)
					if i == 0 && ok {
						prev, head, pending = head, p, -1
						gen++
						outcomes["activated"]++
					}
				}
			case op < 7:
				next := newDigest()
				known = append(known, next)
				cut := at()
				name = fmt.Sprintf("rekey cut=%d now=%d gen=%d", int(cut.Sub(base).Seconds()), int(now.Sub(base).Seconds()), gen)
				g0 := gen
				for i, s := range stores {
					ok, err := s.Rekey(ctx, session.Rekey{
						Family: fam, Subject: sub, Generation: g0, DropRotatedSince: cut,
						Next:    session.TokenRow{Digest: next, Family: fam, Generation: g0 + 1, State: session.TokenCurrent, CreatedAt: now},
						Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte("p")}}, Fingerprint: "x", AuthTime: base,
					}, now)
					res[i] = fmt.Sprint(ok, err != nil)
					if i == 0 && ok {
						head, pending = len(known)-1, -1
						gen++
						outcomes["rekeyed"]++
					}
				}
			case op < 10:
				cut := at()
				name = fmt.Sprintf("erase before=%d", int(cut.Sub(base).Seconds()))
				for i, s := range stores {
					k, err := s.EraseSuccessors(ctx, cut)
					res[i] = fmt.Sprint(k, err != nil)
				}
			default:
				name = "noop"
			}
			// Every token looks the same in both.
			var snap [2]string
			for i, s := range stores {
				var b strings.Builder
				for j, d := range known {
					_, row, err := s.Lookup(ctx, []keyring.Digest{d})
					if err != nil {
						continue
					}
					fmt.Fprintf(&b, "d%d:%d/%d rot=%d succ=%s;", j, row.State, row.Generation, row.RotatedAt.Unix()-base.Unix(), row.Successor)
				}
				g, _ := s.Get(ctx, fam) //nolint:errcheck // a family that is gone compares as none
				fmt.Fprintf(&b, "|state=%d gen=%d", g.State, g.Generation)
				snap[i] = b.String()
			}
			hist = append(hist, fmt.Sprintf("%d %s => %s", step, name, res[0]))
			if res[0] != res[1] || snap[0] != snap[1] {
				bad++
				t.Errorf("seed %d op %s\nmem   %s\nredis %s\nmem   %s\nredis %s\n%s", seed, name, res[0], res[1], snap[0], snap[1], strings.Join(hist[max(0, len(hist)-30):], "\n"))
				break
			}
			g, _ := stores[0].Get(ctx, fam) //nolint:errcheck // a family that is gone compares as none
			if g.State == session.StateRevoked && rng.IntN(3) == 0 {
				break
			}
		}
	}
	t.Log(outcomes)
}
