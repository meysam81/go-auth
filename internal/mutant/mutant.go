package mutant

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// envName names, in the environment of a child process, the mutant it runs.
const envName = "GOAUTH_MUTANT"

const (
	childBudget = 5 * time.Minute  // the most one child may run
	childMargin = 10 * time.Second // what is left of the parent's deadline to report in
	tailBytes   = 2 << 10          // how much of a child's output an error carries
)

// Mutant is a store with one rule broken, and the subtest that must catch it.
type Mutant struct {
	Name  string             // the broken rule; letters, digits and underscores
	Fails string             // the subtest of Suite that must fail, "Parent/Child" when nested
	Suite func(t *testing.T) // the suite over the broken store; it runs in the child only
}

// Run requires every mutant to fail its suite on the subtest it names, and for
// no other reason. Call it from a top-level test.
//
// It runs the test binary again once per mutant, so that a suite which fails,
// as it must, does not fail the caller. The arguments of this process are not
// passed on: a child writes no coverage profile and starts no fuzzing.
func Run(t *testing.T, mutants ...Mutant) {
	t.Helper()
	if err := check(t.Name(), mutants); err != nil {
		t.Fatal(err)
	}
	name, child := os.LookupEnv(envName)
	if !child {
		for _, m := range mutants {
			t.Run(m.Name, func(t *testing.T) {
				t.Parallel()
				if err := runChild(t, t.Context(), strings.TrimSuffix(t.Name(), "/"+m.Name), m); err != nil {
					t.Error(err)
				}
			})
		}
		return
	}
	for _, m := range mutants {
		if m.Name == name {
			t.Run(m.Name, m.Suite)
			return
		}
	}
	t.Fatalf("mutant: no mutant is named %q", name)
}

var (
	validName  = regexp.MustCompile(`^\w+$`)
	validFails = regexp.MustCompile(`^\w+(/\w+)*$`)
)

// check returns why the declarations cannot be run, or nil. A name that t.Run
// would rewrite never matches the line the parent looks for.
func check(test string, mutants []Mutant) error {
	if strings.Contains(test, "/") {
		return fmt.Errorf("mutant: Run was called from the subtest %s; call it from a top-level test", test)
	}
	if len(mutants) == 0 {
		return errors.New("mutant: no mutants: nothing is proved")
	}
	seen := make(map[string]bool, len(mutants))
	for _, m := range mutants {
		switch {
		case !validName.MatchString(m.Name):
			return fmt.Errorf("mutant: the name %q holds something else than letters, digits and underscores", m.Name)
		case seen[m.Name]:
			return fmt.Errorf("mutant: two mutants are named %s", m.Name)
		case !validFails.MatchString(m.Fails):
			return fmt.Errorf("mutant: %s names no subtest that must fail: %q", m.Name, m.Fails)
		case m.Suite == nil:
			return fmt.Errorf("mutant: %s has no Suite", m.Name)
		}
		seen[m.Name] = true
	}
	return nil
}

// runChild runs m in a child process, in the top-level test named test, and
// returns why the suite did not catch it, or nil when it did.
func runChild(t *testing.T, ctx context.Context, test string, m Mutant) error { //nolint:revive // t comes first, as in the testing package
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		return fmt.Errorf("mutant %s: %w", m.Name, err)
	}
	deadline, limited := t.Deadline()
	budget := childTime(time.Until(deadline), limited)
	// The child ends itself first: a parent that was killed cannot stop it.
	ctx, cancel := context.WithTimeout(ctx, budget+time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, //nolint:gosec // G204: this test binary, with arguments built here
		"-test.run=^"+regexp.QuoteMeta(test)+"$", "-test.count=1", "-test.timeout="+budget.String())
	cmd.Env = append(os.Environ(), envName+"="+m.Name)
	cmd.WaitDelay = time.Second
	output, exit := cmd.CombinedOutput()
	if err := judge(output, exit, test+"/"+m.Name+"/"+m.Fails); err != nil {
		return fmt.Errorf("mutant %s: %w; its output ends:\n%s", m.Name, err, output[max(0, len(output)-tailBytes):])
	}
	return nil
}

// childTime returns how long a child may run when left is what remains until the
// deadline of its parent, if it has one.
func childTime(left time.Duration, limited bool) time.Duration {
	if !limited {
		return childBudget
	}
	return max(min(childBudget, left-childMargin), time.Second)
}

var (
	anyFailure = regexp.MustCompile(`(?m)^\s*--- FAIL: `)
	otherDeath = regexp.MustCompile(`(?m)^(panic:|fatal error:|WARNING: DATA RACE)`)
)

// judge returns nil when a child's output and exit prove that the subtest named
// line failed and nothing else ended the child.
func judge(output []byte, exit error, line string) error {
	var status *exec.ExitError
	if exit == nil {
		return errors.New("it survived: the suite passed")
	}
	if !errors.As(exit, &status) || !status.Exited() {
		return fmt.Errorf("it died for another reason than %s: %w", line, exit)
	}
	if found := otherDeath.Find(output); found != nil {
		return fmt.Errorf("it died for another reason than %s: %s", line, found)
	}
	if !anyFailure.Match(output) {
		return fmt.Errorf("it died for another reason than %s: no test failed, %w", line, exit)
	}
	if !regexp.MustCompile(`(?m)^\s*--- FAIL: ` + regexp.QuoteMeta(line) + ` \(`).Match(output) {
		return fmt.Errorf("it was not caught: %s did not fail, something else did", line)
	}
	return nil
}
