package challenge_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The numbers include the store in memory, which holds one challenge.

type bench struct {
	*testing.B
	m  *challenge.Manager
	st *challengetest.MemoryStore
	w  *world
}

func newBench(b *testing.B, edits ...func(*challenge.Config)) *bench {
	b.Helper()
	w := newWorld(b, edits...)
	w.cfg.Audit = audit.Discard()
	b.ReportAllocs()
	return &bench{B: b, m: newManager(b, w.cfg), st: challengetest.NewMemoryStore(), w: w}
}

func (b *bench) must(err error) {
	if err != nil {
		b.Helper()
		b.Fatal(err)
	}
}

func (b *bench) start(req challenge.StartRequest) challenge.Handoff {
	h, err := b.m.Start(b.w.ctx, b.st, req, b.w.now)
	b.must(err)
	return h
}

func BenchmarkStart(b *testing.B) {
	bb := newBench(b)
	req := bb.w.request(alice, challenge.SignIn)
	for b.Loop() {
		bb.start(req)
	}
}

func BenchmarkPeek(b *testing.B) {
	bb := newBench(b)
	h := bb.start(bb.w.request(alice, challenge.SignIn))
	for b.Loop() {
		_, err := bb.m.Peek(bb.w.ctx, bb.st, h.Token, challenge.ExpectSignIn(), bb.w.now)
		bb.must(err)
	}
}

func BenchmarkOpen(b *testing.B) {
	for _, n := range []int{1, 4} {
		b.Run(fmt.Sprintf("%d_keys", n), func(b *testing.B) {
			bb := newBench(b, func(c *challenge.Config) {
				keys := make([]keyring.Key, n)
				for i := range keys {
					keys[i] = keyOf(b, fmt.Sprint("k", i))
				}
				c.Ring = ringOf(b, keys...)
			})
			for b.Loop() {
				b.StopTimer() // a new store each time, or the budget is full after ten
				bb.st = challengetest.NewMemoryStore()
				h := bb.start(bb.w.request(alice, challenge.SignIn))
				b.StartTimer()
				_, err := bb.m.Open(bb.w.ctx, bb.st, h.Token, challenge.ExpectSignIn(), bb.w.now)
				bb.must(err)
			}
		})
	}
}

// A long string costs what a short one does: only its length is read.
func BenchmarkOpen_Malformed(b *testing.B) {
	for name, n := range map[string]int{"44_bytes": 44, "8_MiB": 8 << 20} {
		b.Run(name, func(b *testing.B) {
			bb := newBench(b)
			handle := keyring.NewSecret(strings.Repeat("A", n))
			for b.Loop() {
				if _, err := bb.m.Open(bb.w.ctx, bb.st, handle, challenge.ExpectSignIn(), bb.w.now); err == nil {
					b.Fatal("opened")
				}
			}
		})
	}
}

// opened returns an attempt on a new challenge in a new store.
func (b *bench) opened() challenge.Attempt {
	b.st = challengetest.NewMemoryStore()
	h := b.start(b.w.request(alice, challenge.SignIn))
	a, err := b.m.Open(b.w.ctx, b.st, h.Token, challenge.ExpectSignIn(), b.w.now)
	b.must(err)
	return a
}

func BenchmarkAdvance(b *testing.B) {
	bb := newBench(b)
	code := bb.w.person(alice).code()
	for b.Loop() {
		b.StopTimer()
		a := bb.opened()
		b.StartTimer()
		_, err := bb.m.Advance(bb.w.ctx, bb.st, a, challenge.Step{Proven: &code}, bb.w.now)
		bb.must(err)
	}
}

func BenchmarkComplete(b *testing.B) {
	bb := newBench(b)
	p := bb.w.person(alice)
	code, state := p.code(), p.state()
	for b.Loop() {
		b.StopTimer()
		a := bb.opened()
		b.StartTimer()
		_, err := bb.m.Complete(bb.w.ctx, bb.st, state, a, &code, bb.w.now)
		bb.must(err)
	}
}

func BenchmarkOneShot(b *testing.B) {
	bb := newBench(b)
	p := bb.w.person(alice)
	set, state, req := []challenge.Proven{p.known(), p.code()}, p.state(), bb.w.oneShot(alice)
	for b.Loop() {
		o, err := bb.m.SpendOneShot(bb.w.ctx, bb.st, req, bb.w.now)
		bb.must(err)
		_, err = bb.m.CompleteOneShot(bb.w.ctx, bb.st, state, o, set, bb.w.now)
		bb.must(err)
	}
}

func BenchmarkSatisfied(b *testing.B) {
	bb := newBench(b)
	p := bb.w.person(alice)
	methods, proofs, state := []amr.Method{amr.PWD, amr.OTP}, []amr.Proof{p.known().Proof, p.code().Proof}, p.state()
	for b.Loop() {
		if !bb.m.Satisfied(state, methods, proofs) {
			b.Fatal("not satisfied")
		}
	}
}
