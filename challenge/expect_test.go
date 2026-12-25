package challenge_test

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

// TestState_EveryExpectInEveryState asks every live state, through every call,
// for every endpoint: exactly the one that serves it is answered.
func TestState_EveryExpectInEveryState(t *testing.T) {
	t.Parallel()
	// fits names, for each live state, the endpoint that serves it, and what a
	// call may reach there.
	fits := map[string]struct {
		expect string
		calls  string // of Peek, Open, OpenRecovery
	}{
		"sign-in, no stage":                      {"sign-in", "POR"},
		"federated sign-in, no stage":            {"sign-in", "POR"},
		"sign-in, at a stage":                    {"sign-in at one", "POR"},
		"federated sign-in, at a stage":          {"sign-in at one", "POR"},
		"recovery, method unclassed":             {"sign-in at mailed", "PR"},
		"recovery, method classed as possession": {"sign-in at mailed", "PR"},
		"step-up, no proof recorded":             {"step-up", "PO"},
		"step-up, password recorded, at a stage": {"step-up at second", "PO"},
	}
	bases := map[string]challenge.Expect{
		"zero":                          {},
		"sign-in":                       challenge.ExpectSignIn(),
		"step-up":                       challenge.ExpectStepUp(action, session),
		"step-up for another action":    challenge.ExpectStepUp("account.delete", session),
		"step-up for another session":   challenge.ExpectStepUp(action, other),
		"step-up, both swapped":         challenge.ExpectStepUp(session, action),
		"step-up without an action":     challenge.ExpectStepUp("", session),
		"step-up without a session":     challenge.ExpectStepUp(action, ""),
		"step-up for nothing":           challenge.ExpectStepUp("", ""),
		"step-up, action in upper case": challenge.ExpectStepUp("EMAIL.CHANGE", session),
	}
	expects := map[string]challenge.Expect{}
	for name, e := range bases {
		expects[name] = e
		for _, stage := range []string{"one", "mailed", "second", "ONE", "Mailed", "SECOND", "other", " "} {
			expects[name+" at "+stage] = e.At(stage)
		}
		expects[name+" at a later stage"] = e.At("one").At("two") // the last one counts
	}
	calls := map[rune]func(s *scene, e challenge.Expect) error{
		'P': func(s *scene, e challenge.Expect) error {
			_, err := s.m.Peek(s.ctx, s.st, s.handle, e, s.now)
			return err
		},
		'O': func(s *scene, e challenge.Expect) error {
			_, err := s.m.Open(s.ctx, s.st, s.handle, e, s.now)
			return err
		},
		'R': func(s *scene, e challenge.Expect) error {
			_, err := s.m.OpenRecovery(s.ctx, s.st, s.handle, e, s.now)
			return err
		},
	}
	found := 0
	for _, st := range states[:8] {
		fit, ok := fits[st.name]
		if !ok {
			t.Fatalf("no endpoint is named for %q", st.name)
		}
		t.Run(st.name, func(t *testing.T) {
			t.Parallel()
			s := st.enter(t)
			all := s.snapshot(s.handle)
			for name, e := range expects {
				for by, call := range calls {
					if name == fit.expect && strings.ContainsRune(fit.calls, by) {
						continue
					}
					s.quiet()
					if err := call(s, e); err == nil {
						t.Fatalf("%c with %s is answered", by, name)
					} else {
						s.wantInvalid(err, audit.ReasonInput)
					}
				}
			}
			if after := s.snapshot(s.handle); after != all {
				t.Errorf("a mismatch spent something:\n%s\n%s", all, after)
			}
			for _, by := range fit.calls { // Peek first: the others spend
				if err := calls[by](s, expects[fit.expect]); err != nil {
					t.Errorf("%c with %s: %v", by, fit.expect, err)
				}
			}
		})
		found++
	}
	if found != len(fits) || len(expects) != 100 {
		t.Errorf("%d states and %d endpoints were asked", found, len(expects))
	}
}
