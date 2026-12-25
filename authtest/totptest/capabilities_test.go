package totptest

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/totp"
)

// newCore gives the memory store behind an interface that hides Insert.
func newCore(*testing.T) totp.Store { return struct{ totp.Store }{NewMemoryStore()} }

func TestCapabilities_CoreStorePasses(t *testing.T) {
	t.Parallel()
	var ran []string
	Suite(Harness{
		New: func(sub *testing.T) totp.Store {
			ran = append(ran, strings.TrimPrefix(sub.Name(), t.Name()+"/"))
			return newCore(sub)
		},
		NewSubject: newSubject,
		Atomic:     []string{"CountAttempt", "AdvanceStep", "Enable", "Reseal"},
	})(t)
	want := 1 // Capabilities
	for _, tc := range subtests {
		if !tc.imports {
			want++
		}
	}
	for _, m := range raced {
		if !m.imports {
			want += len(m.scenarios)
		}
	}
	if len(ran) != want {
		t.Errorf("%d subtests ran, want %d: %v", len(ran), want, ran)
	}
	for _, name := range ran {
		if strings.Contains(name, "Insert") {
			t.Errorf("%s ran for a store without Insert", name)
		}
	}
}

func miscapabilities() []mutant.Mutant {
	declared, undeclared := harness(), harness()
	declared.New = newCore
	undeclared.Capabilities, undeclared.Atomic = Capabilities{}, []string{"CountAttempt", "AdvanceStep", "Enable", "Reseal"}
	return []mutant.Mutant{
		{Name: "ImportDeclaredAndMissing", Fails: "Capabilities", Suite: Suite(declared)},
		{Name: "ImportOfferedAndUndeclared", Fails: "Capabilities", Suite: Suite(undeclared)},
	}
}

func TestCapabilities_CheckedBothWays(t *testing.T) {
	t.Parallel()
	mutant.Run(t, miscapabilities()...)
}
