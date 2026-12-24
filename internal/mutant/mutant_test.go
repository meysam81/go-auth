package mutant

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// exitOf runs this test binary with args and returns how it ended.
func exitOf(ctx context.Context, t *testing.T, args ...string) error {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exec.CommandContext(ctx, bin, args...).Run() //nolint:gosec // G204: this test binary
}

func TestJudge(t *testing.T) {
	t.Parallel()
	status := exitOf(t.Context(), t, "-test.nosuchflag")
	soon, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	killed := exitOf(soon, t, "-test.run=^TestHang$", "-test.timeout=20s", "hang")
	const line = "TestM/Broken/Take"
	const named = "    --- FAIL: TestM (0.00s)\n        --- FAIL: TestM/Broken/Take (0.00s)\n"
	const other = "it died for another reason than " + line
	for _, tc := range []struct {
		name   string
		output string
		exit   error
		want   string // "" when the mutant is caught
	}{
		{"the named subtest failed", named, status, ""},
		{"others failed as well", named + "        --- FAIL: TestM/Broken/Put (0.00s)\n", status, ""},
		{"exit 0", "ok\n", nil, "it survived"},
		{"exit 0 with the line printed", named, nil, "it survived"},
		{"no failed test", "FAIL\n", status, other},
		{"only another subtest", "    --- FAIL: TestM/Broken/Put (0.00s)\n", status, "it was not caught: " + line},
		{"a longer name", "    --- FAIL: TestM/Broken/Take2 (0.00s)\n", status, "it was not caught: " + line},
		{"a subtest of the named one", "    --- FAIL: TestM/Broken/Take/Child (0.00s)\n", status, "it was not caught: " + line},
		{"only its parent", "    --- FAIL: TestM/Broken (0.00s)\n", status, "it was not caught: " + line},
		{"the text inside a log line", "    --- FAIL: TestM/Broken/Put (0.00s)\n        x.go:1: saw --- FAIL: TestM/Broken/Take (0.00s)\n", status, "it was not caught: " + line},
		{"a panic", named + "panic: boom\n", status, other},
		{"a fatal error", named + "fatal error: all goroutines are asleep\n", status, other},
		{"a data race", "==================\nWARNING: DATA RACE\n" + named, status, other},
		{"never started", named, errors.New("exec: not found"), other},
		{"killed at the deadline", named, killed, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := judge([]byte(tc.output), tc.exit, line)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("judge = %v, want caught", err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("judge = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestHang outlives the deadline of the child TestJudge kills.
func TestHang(t *testing.T) {
	t.Parallel()
	if os.Args[len(os.Args)-1] == "hang" {
		<-t.Context().Done()
	}
}

// A child ends before its parent's deadline, or the parent has no time left to
// say which mutant hung.
func TestChildTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		left    time.Duration
		limited bool
		want    time.Duration
	}{
		{0, false, 5 * time.Minute},
		{time.Hour, true, 5 * time.Minute},
		{time.Minute, true, 50 * time.Second},
		{11 * time.Second, true, time.Second},
		{5 * time.Second, true, time.Second},
		{-time.Second, true, time.Second},
	} {
		if got := childTime(tc.left, tc.limited); got != tc.want {
			t.Errorf("childTime(%v, %v) = %v, want %v", tc.left, tc.limited, got, tc.want)
		}
	}
}

func failing(name string) func(*testing.T) {
	return func(t *testing.T) {
		t.Run(name, func(t *testing.T) { t.Fatal("caught it") }) //nolint:paralleltest // it only fails
	}
}

func TestRun_CaughtMutantPasses(t *testing.T) {
	t.Parallel()
	Run(t, Mutant{Name: "Caught", Fails: "Take", Suite: failing("Take")},
		Mutant{Name: "Nested", Fails: "Take/OneWinner", Suite: func(t *testing.T) { t.Run("Take", failing("OneWinner")) }})
}

// requireReport runs m in a child of the calling test, where Run gets declared,
// and requires an error that names the mutant and holds each part.
func requireReport(t *testing.T, m Mutant, declared []Mutant, parts ...string) {
	t.Helper()
	if _, child := os.LookupEnv(envName); child {
		Run(t, declared...)
		return
	}
	err := runChild(t, t.Context(), t.Name(), m)
	if err == nil {
		t.Fatalf("mutant %s was reported as caught", m.Name)
	}
	for _, part := range append(parts, "mutant "+m.Name+":") {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error = %q, want it to hold %q", err, part)
		}
	}
}

func TestRun_SurvivorIsReported(t *testing.T) {
	t.Parallel()
	m := Mutant{Name: "Survivor", Fails: "Take", Suite: func(t *testing.T) { t.Run("Take", func(*testing.T) {}) }}
	requireReport(t, m, []Mutant{m}, "it survived", "PASS")
}

func TestRun_WrongSubtestIsReported(t *testing.T) {
	t.Parallel()
	m := Mutant{Name: "Wrong", Fails: "Take", Suite: failing("Put")}
	requireReport(t, m, []Mutant{m}, "it was not caught", "TestRun_WrongSubtestIsReported/Wrong/Take", "caught it")
}

func TestRun_PanicIsReported(t *testing.T) {
	t.Parallel()
	m := Mutant{Name: "Panics", Fails: "Take", Suite: func(t *testing.T) {
		t.Run("Take", func(*testing.T) { panic("a nil map") })
	}}
	requireReport(t, m, []Mutant{m}, "it died for another reason", "a nil map")
}

// A typing error is never a pass.
func TestRun_UnknownNameFailsTheChild(t *testing.T) {
	t.Parallel()
	known := Mutant{Name: "Known", Fails: "Take", Suite: failing("Take")}
	requireReport(t, Mutant{Name: "Unknown", Fails: "Take"}, []Mutant{known}, `no mutant is named "Unknown"`)
}

func TestRun_RefusesBadDeclarations(t *testing.T) {
	t.Parallel()
	suite := func(*testing.T) {}
	good := Mutant{Name: "Good_1", Fails: "Take/OneWinner", Suite: suite}
	for _, tc := range []struct {
		why, test string
		mutants   []Mutant
		want      string
	}{
		{"a good one", "TestX", []Mutant{good}, ""},
		{"none", "TestX", nil, "no mutants"},
		{"an empty name", "TestX", []Mutant{good, {Fails: "Take", Suite: suite}}, `the name ""`},
		{"a spaced name", "TestX", []Mutant{{Name: "a b", Fails: "Take", Suite: suite}}, `the name "a b"`},
		{"a repeated name", "TestX", []Mutant{good, good}, "two mutants are named Good_1"},
		{"an empty Fails", "TestX", []Mutant{{Name: "A", Suite: suite}}, "A names no subtest"},
		{"a spaced Fails", "TestX", []Mutant{{Name: "A", Fails: "Take it", Suite: suite}}, "A names no subtest"},
		{"a nil Suite", "TestX", []Mutant{{Name: "A", Fails: "Take"}}, "A has no Suite"},
		{"a call from a subtest", "TestX/Sub", []Mutant{good}, "top-level test"},
	} {
		err := check(tc.test, tc.mutants)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: check = %v, want %q", tc.why, err, tc.want)
		}
	}
	requireReport(t, good, nil, "mutant: no mutants") // Run itself refuses them
}

// survivorEnv asks TestHelperSurvivor, in the environment of a child, to call
// Run.
const survivorEnv = "GOAUTH_TEST_SURVIVOR"

// TestHelperSurvivor calls Run over a suite nothing is wrong with, only in the
// process that TestRun_SurvivorFailsTheCaller starts: there it must fail.
func TestHelperSurvivor(t *testing.T) {
	t.Parallel()
	if os.Getenv(survivorEnv) == "" {
		return
	}
	Run(t, Mutant{Name: "Survivor", Fails: "Take", Suite: func(t *testing.T) { t.Run("Take", func(*testing.T) {}) }})
}

// A mutant that passes fails the test that called Run. Without this, a Run that
// drops the verdict of its children passes every broken store.
func TestRun_SurvivorFailsTheCaller(t *testing.T) {
	t.Parallel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestHelperSurvivor$", "-test.count=1") //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), survivorEnv+"=1")
	out, err := cmd.CombinedOutput()
	for _, want := range []string{"--- FAIL: TestHelperSurvivor/Survivor", "it survived"} {
		if err == nil || !strings.Contains(string(out), want) {
			t.Fatalf("Run over a surviving mutant ended with %v, want a failure that holds %q:\n%s", err, want, out)
		}
	}
}
