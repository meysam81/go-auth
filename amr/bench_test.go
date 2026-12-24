package amr_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

func BenchmarkPolicy_Satisfies(b *testing.B) {
	p := amr.Standard()
	ms := set("pwd", "hwk", "mfa")
	b.ReportAllocs()
	for b.Loop() {
		if !p.Satisfies(ms, amr.PhishingResistant) {
			b.Fatal("refused")
		}
	}
}

func BenchmarkPolicy_Backed(b *testing.B) {
	ms := set("pwd", "hwk", "mfa")
	ps := prove(amr.PasswordInput, amr.PasskeyInput)
	s := allHeld()
	b.ReportAllocs()
	for b.Loop() {
		if !backing.Backed(ms, ps, s) {
			b.Fatal("refused")
		}
	}
}

func BenchmarkHeld(b *testing.B) {
	list := ids("credential-3", "credential-1", "credential-2")
	b.ReportAllocs()
	for b.Loop() {
		if !amr.Held(list...).Any() {
			b.Fatal("nothing held")
		}
	}
}

func BenchmarkInputs_Contains(b *testing.B) {
	in := held("credential-3", "credential-1", "credential-2")
	id := []byte("credential-2")
	b.ReportAllocs()
	for b.Loop() {
		if !in.Contains(id) {
			b.Fatal("not contained")
		}
	}
}
