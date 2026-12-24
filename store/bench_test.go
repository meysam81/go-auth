package store_test

import (
	"strings"
	"testing"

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
