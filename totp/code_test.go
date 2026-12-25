package totp_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/totp"
)

func TestClean_Table(t *testing.T) {
	t.Parallel()
	const digits = "123456"
	for _, in := range []string{
		"123456", "123 456", " 1 2 3 4 5 6 ", "123\t456", "123456\n",
		"123\u00a0456", // no-break space
		"123\u202f456", // narrow no-break space
		"123\u3000456", // ideographic space
		"123\u200b456", // zero-width space
		"123\u2060456", // word joiner
		"123\ufeff456", // zero-width no-break space
		"123\u200e456", // left-to-right mark
	} {
		if got, ok := totp.Clean(in); !ok || got != digits {
			t.Errorf("%+q: (%q, %v), want (%q, true)", in, got, ok, digits)
		}
	}
	for name, in := range map[string]string{
		"empty":               "",
		"spaces only":         "      ",
		"five digits":         "12345",
		"seven digits":        "1234567",
		"a letter":            "12345a",
		"a letter first":      "a12345",
		"a hyphen":            "123-456",
		"a plus":              "+123456",
		"a point":             "12345.6",
		"the byte before 0":   "12345/",
		"the byte after 9":    "12345:",
		"full-width digits":   "\uff11\uff12\uff13\uff14\uff15\uff16",
		"Arabic-Indic digits": "\u0661\u0662\u0663\u0664\u0665\u0666",
		"a NUL":               "123\x00456",
		"a combining mark":    "123456\u0301",
		"invalid UTF-8":       "123\xff456",
	} {
		if got, ok := totp.Clean(in); ok || got != "" {
			t.Errorf("%s: %+q was accepted as %q", name, in, got)
		}
	}
}

// The attack: make every request cost more than a code is worth (CWE-770). The
// limit is in bytes.
func TestOversizeCodeRefused(t *testing.T) {
	t.Parallel()
	const digits = "123456"
	if got, ok := totp.Clean(digits + strings.Repeat(" ", 58)); !ok || got != digits {
		t.Errorf("64 bytes: (%q, %v), want (%q, true)", got, ok, digits)
	}
	if _, ok := totp.Clean(digits + strings.Repeat(" ", 59)); ok {
		t.Error("65 bytes were accepted")
	}
	wide := digits + strings.Repeat(" ", 56) + strings.Repeat("\u00a0", 2)
	if len(wide) != 66 || len([]rune(wide)) != 64 {
		t.Fatalf("the input is %d characters in %d bytes, want 64 in 66", len([]rune(wide)), len(wide))
	}
	if _, ok := totp.Clean(wide); ok {
		t.Error("64 characters in 66 bytes were accepted")
	}
}

// allocated returns how many bytes the process allocated while run ran. The test
// that calls it does not run beside others.
func allocated(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// The attack: a body of megabytes in the code field (CWE-770).
func TestClean_HugeInputIsNotCopied(t *testing.T) { //nolint:paralleltest // it reads the allocations of the whole process
	huge := strings.Repeat("1", 8<<20)
	if grown := allocated(func() {
		for range 1000 {
			if _, ok := totp.Clean(huge); ok {
				t.Fatal("8 MiB were accepted")
			}
		}
	}); grown >= 1<<20 {
		t.Fatalf("1000 refusals of 8 MiB allocated %d bytes, want less than 1 MiB", grown)
	}
}
