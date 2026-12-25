package recovery_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// constant is a store that answers the same whatever it is given and keeps
// nothing, so a benchmark measures the package.
type constant struct {
	recovery.Store
	status recovery.Status
	err    error
}

func (c *constant) Replace(context.Context, recovery.Sheet, time.Time) error { return c.err }

func (c *constant) Find(context.Context, string, []keyring.Digest, time.Time) (recovery.Status, error) {
	return c.status, c.err
}

func (c *constant) Spend(context.Context, string, []keyring.Digest, time.Time) (recovery.Status, error) {
	return c.status, c.err
}

func BenchmarkGenerate(b *testing.B) {
	for _, n := range []int{8, 20} {
		b.Run(fmt.Sprintf("%d_codes", n), func(b *testing.B) {
			cfg := config(b)
			cfg.Count = n
			m, st := newManager(b, cfg), &constant{}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.Generate(b.Context(), st, subject, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// answers are the three ways a code goes.
func answers(tb testing.TB) map[string]struct {
	code string
	st   *constant
	want error
} {
	tb.Helper()
	type row = struct {
		code string
		st   *constant
		want error
	}
	sheet := recovery.Status{SheetID: "sheet", Remaining: 5, CreatedAt: now}
	return map[string]row{
		"accepted":  {wrongCode(tb), &constant{status: sheet}, nil},
		"refused":   {wrongCode(tb), &constant{err: store.ErrNotFound}, recovery.ErrInvalidCode},
		"malformed": {"none", &constant{status: sheet}, recovery.ErrInvalidCode},
	}
}

func BenchmarkSpend(b *testing.B) {
	m := newManager(b, config(b))
	for name, a := range answers(b) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.Spend(b.Context(), a.st, subject, a.code, now); !errors.Is(err, a.want) {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCheck(b *testing.B) {
	m := newManager(b, config(b))
	a := answers(b)["accepted"]
	b.ReportAllocs()
	for b.Loop() {
		if err := m.Check(b.Context(), a.st, subject, a.code, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNormalise(b *testing.B) {
	shown := wrongCode(b)
	for name, typed := range map[string]string{"a_code": shown, "8_MiB": strings.Repeat(shown[:16], 8<<16)} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := recovery.Normalise(typed); ok != (name == "a_code") {
					b.Fatal("the wrong answer")
				}
			}
		})
	}
}
