package redisstore

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
)

func TestInstant_Table(t *testing.T) {
	t.Parallel()
	limit := time.UnixMicro(1 << 53)
	for _, tc := range []struct {
		name string
		in   time.Time
		want string // "" is a refusal
	}{
		{"the zero time", time.Time{}, ""},
		{"the zero time in another zone", time.Time{}.In(time.FixedZone("x", 3600)), ""},
		{"less than a microsecond after the zero time", time.Time{}.Add(999), ""},
		{"the epoch", time.Unix(0, 0), "0"},
		{"an odd microsecond", time.UnixMicro(4105123506345679), "4105123506345679"},
		{"the same in another zone", time.UnixMicro(4105123506345679).In(time.FixedZone("x", -7200)), "4105123506345679"},
		{"a remainder is cut", time.UnixMicro(7).Add(999), "7"},
		{"a remainder before the epoch is cut towards the past", time.UnixMicro(-7).Add(-1), "-8"},
		{"the largest", limit, "9007199254740992"},
		{"one above it", limit.Add(tick), ""},
		{"the smallest", time.UnixMicro(-(1 << 53)), "-9007199254740992"},
		{"one below it", time.UnixMicro(-(1 << 53) - 1), ""},
		{"an instant whose microseconds overflow", time.Unix(math.MaxInt64/1000, 0), ""},
	} {
		got, err := instant(tc.in)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %q, %v, want %q", tc.name, got, err, tc.want)
		}
	}
}

// A key that goes before its record would free an id, forget a count or end a
// session early.
func TestLifetime_Table(t *testing.T) {
	t.Parallel()
	const minute = 60_000
	for _, tc := range []struct {
		name string
		left time.Duration
		want int64
	}{
		{"long after the expiry", -24 * time.Hour, minute},
		{"a microsecond after it", -tick, minute},
		{"at the expiry", 0, minute},
		{"a microsecond before it, rounded up", tick, minute + 1},
		{"a millisecond", time.Millisecond, minute + 1},
		{"a millisecond and a microsecond", time.Millisecond + tick, minute + 2},
		{"an hour", time.Hour, minute + 3_600_000},
	} {
		if got := lifetime(at.Add(tc.left), at); got != tc.want {
			t.Errorf("%s: %d ms, want %d", tc.name, got, tc.want)
		}
	}
}

func TestNumber_RefusesAboveInt64(t *testing.T) {
	t.Parallel()
	for v, want := range map[uint64]string{0: "0", 1: "1", math.MaxInt64: "9223372036854775807", math.MaxInt64 + 1: "", math.MaxUint64: ""} {
		if got, err := number(v); got != want || (err == nil) != (want != "") {
			t.Errorf("%d: %q, %v, want %q", v, got, err, want)
		}
	}
}

func TestCheckID_Table(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, id string
		ok       bool
	}{
		{"empty", "", false},
		{"one byte", "a", true},
		{"the longest", strings.Repeat("a", 255), true},
		{"one byte more", strings.Repeat("a", 256), false},
		{"255 bytes in fewer letters", strings.Repeat("é", 127) + "a", true},
		{"256 bytes in fewer letters", strings.Repeat("é", 128), false},
		{"a byte that is not UTF-8", "a\xff", false},
		{"a NUL", "a\x00b", false},
		{"a space and a brace", "a {b}", true},
	} {
		if err := checkID("id", tc.id, longestID); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted %v", tc.name, err, tc.ok)
		}
	}
}

// The encoder keeps the first refusal, whatever comes after it.
func TestEncoder_KeepsTheFirstRefusal(t *testing.T) {
	t.Parallel()
	for name, call := range map[string]func(*encoder){
		"a zero instant":    func(e *encoder) { e.instant("now", time.Time{}) },
		"a number":          func(e *encoder) { e.number("generation", math.MaxUint64) },
		"an id":             func(e *encoder) { e.id("subject", "") },
		"an attempt key":    func(e *encoder) { e.key("") },
		"an empty digest":   func(e *encoder) { e.digest("token", nil) },
		"a method":          func(e *encoder) { e.methods([]amr.Method{"\xff"}) },
		"a kind of a proof": func(e *encoder) { e.proofs([]amr.Proof{{Kind: amr.OtherInput + 1}}) },
	} {
		var e encoder
		call(&e)
		first := e.err
		if first == nil {
			t.Errorf("%s: no refusal", name)
		}
		e.instant("later", time.Time{})
		e.id("later", "")
		e.key("")
		if e.err != first { //nolint:errorlint // the same value, not a match
			t.Errorf("%s: a later refusal took its place: %v", name, e.err)
		}
	}
}

// A reply that is not what the script sends is a fault of the store and never an
// answer.
func TestDecoder_RefusesOtherShapes(t *testing.T) {
	t.Parallel()
	for name, read := range map[string]func(*decoder) bool{
		"no text":               func(d *decoder) bool { return d.text("x", int64(1)) == "" },
		"no optional text":      func(d *decoder) bool { return d.optional("x", int64(1)) == "" },
		"a number that is none": func(d *decoder) bool { return d.number("x", "1e3") == 0 },
		"a negative number":     func(d *decoder) bool { return d.number("x", "-1") == 0 },
		"a number above 2^63":   func(d *decoder) bool { return d.number("x", "9223372036854775808") == 0 },
		"a version above 65535": func(d *decoder) bool { return d.version("x", "65536") == 0 },
		"an instant that is none": func(d *decoder) bool {
			return d.instant("x", "soon").IsZero()
		},
		"an absent instant":       func(d *decoder) bool { return !d.instant("x", nil).After(time.Unix(0, 0)) },
		"a flag of two":           func(d *decoder) bool { return !d.boolean("x", "2") },
		"an empty digest":         func(d *decoder) bool { return d.digest("x", "") == nil },
		"a digest that is none":   func(d *decoder) bool { return d.digest("x", "a+/=") == nil },
		"methods that are none":   func(d *decoder) bool { return d.methods("null") == nil },
		"methods of another type": func(d *decoder) bool { return d.methods("[1]") != nil || d.err != nil },
		"proofs that are none":    func(d *decoder) bool { return d.proofs("null") == nil },
		"a proof with no id":      func(d *decoder) bool { return d.proofs(`[{"k":1,"id":"="}]`) == nil },
		"a proof of a later kind": func(d *decoder) bool { return d.proofs(`[{"k":7,"id":""}]`) == nil },
		"no list":                 func(d *decoder) bool { return len(d.list("x", 2)) == 2 },
		"a short list":            func(d *decoder) bool { return len(d.list([]any{"x"}, 2)) == 2 },
		"no integer":              func(d *decoder) bool { return d.integer("1") == 0 },
	} {
		var d decoder
		if empty := read(&d); !empty || d.err == nil {
			t.Errorf("%s: an empty value %v, %v; want one and an error", name, empty, d.err)
		}
	}
}
