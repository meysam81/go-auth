package store_test

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/store"
)

func BenchmarkNewFlowID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := store.NewFlowID(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidFlowID(b *testing.B) {
	b.ReportAllocs()
	id := strings.Repeat("A", 43)
	for b.Loop() {
		if !store.ValidFlowID(id) {
			b.Fatal("a valid id was refused")
		}
	}
}

// BenchmarkTakeFirst measures the helper with a memory store's Put and Take.
func BenchmarkTakeFirst(b *testing.B) {
	b.ReportAllocs()
	ctx, id := b.Context(), newFlowID(b)
	for b.Loop() {
		flows := flowtest.NewMemoryStore()
		if err := flows.Put(ctx, id, takenFlow(), takeNow); err != nil {
			b.Fatal(err)
		}
		if _, err := store.TakeFirst(ctx, flows, id, "k", takeNow).Take(ctx, id, "k", takeNow); err != nil {
			b.Fatal(err)
		}
	}
}
