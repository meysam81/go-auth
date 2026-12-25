package recovery_test

import (
	"crypto/rand"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/recovery"
)

// crockford is the alphabet written a second time: the digits and the capital
// letters without I, L, O and U.
func crockford() string {
	var all strings.Builder
	for r := '0'; r <= '9'; r++ {
		all.WriteRune(r)
	}
	for r := 'A'; r <= 'Z'; r++ {
		if !strings.ContainsRune("ILOU", r) {
			all.WriteRune(r)
		}
	}
	return all.String()
}

// encodeByBits is the encoding written a second time: the bits are read one by
// one, the most significant first, and five of them name a character.
func encodeByBits(raw [10]byte) string {
	n, letters := new(big.Int).SetBytes(raw[:]), crockford()
	var out strings.Builder
	for char := range 16 {
		value := 0
		for bit := range 5 {
			value = value<<1 | int(n.Bit(79-5*char-bit))
		}
		out.WriteByte(letters[value])
	}
	return out.String()
}

func TestAlphabet_IsCrockford(t *testing.T) {
	t.Parallel()
	want := crockford()
	if len(want) != 32 {
		t.Fatalf("the test's alphabet has %d characters", len(want))
	}
	// Each character is the encoding of its own index in the first five bits.
	for i := range want {
		if got := recovery.Encode([10]byte{byte(i << 3)}); got[0] != want[i] {
			t.Errorf("the value %d is written %q, want %q", i, got[0], want[i])
		}
	}
}

func TestEncode_MatchesTheDefinition(t *testing.T) {
	t.Parallel()
	inputs := make([][10]byte, 2, 1100)
	for i := range inputs[1] {
		inputs[1][i] = 0xff
	}
	for bit := range 80 {
		var one [10]byte
		one[bit/8] = 0x80 >> (bit % 8)
		inputs = append(inputs, one)
	}
	for range 1000 {
		var raw [10]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, raw)
	}
	for _, raw := range inputs {
		if got, want := recovery.Encode(raw), encodeByBits(raw); got != want || len(got) != 16 {
			t.Fatalf("%x is encoded as %q, want %q", raw, got, want)
		}
	}
}

func TestDisplay_FourGroupsOfFour(t *testing.T) {
	t.Parallel()
	for _, canonical := range []string{crockford()[:16], crockford()[16:]} {
		shown := recovery.Display(canonical)
		if len(shown) != 19 || shown[4] != '-' || shown[9] != '-' || shown[14] != '-' || strings.ReplaceAll(shown, "-", "") != canonical {
			t.Errorf("a code is shown as %q, want four groups of four", shown)
		}
		if got, ok := recovery.Normalise(shown); !ok || got != canonical {
			t.Errorf("Normalise(%q) = %q, %v", shown, got, ok)
		}
	}
}

// fullWidth returns s with every printable ASCII character in its full-width
// form.
func fullWidth(s string) string {
	return strings.Map(func(r rune) rune {
		if r > ' ' && r <= '~' {
			return r + 0xfee0
		}
		return r
	}, s)
}

// dropped are the separators, one of each kind a keyboard, a word processor or a
// copied page puts into a code.
var dropped = []rune{
	' ', '\t', '\n', '\v', '\f', '\r', '\u0085', '\u00a0', '\u1680', '\u2003', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000',
	'\u00ad', '\u200b', '\u200e', '\u202e', '\u2060', '\ufeff', '\U000e0020',
	'-', '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212', '\ufe58', '\ufe63', '\uff0d',
}

func TestNormaliseConfusables(t *testing.T) {
	t.Parallel()
	low, high := crockford()[:16], crockford()[16:]
	accepted := func(typed, want string) {
		t.Helper()
		if got, ok := recovery.Normalise(typed); !ok || got != want {
			t.Errorf("Normalise(%+q) = %q, %v, want %q", typed, got, ok, want)
		}
	}
	for _, canonical := range []string{low, high} {
		accepted(canonical, canonical)
		accepted(strings.ToLower(canonical), canonical)
		accepted(fullWidth(canonical), canonical)
		accepted(fullWidth(strings.ToLower(canonical)), canonical)
	}
	for typed, digit := range map[string]string{
		"O": "0", "o": "0", "\uff2f": "0", "\uff4f": "0",
		"I": "1", "i": "1", "L": "1", "l": "1", "\uff29": "1", "\uff4c": "1",
	} {
		for at := range 16 {
			accepted(high[:at]+typed+high[at+1:], high[:at]+digit+high[at+1:])
		}
		accepted(strings.Repeat(typed, 16), strings.Repeat(digit, 16))
	}
	for _, r := range dropped {
		separator := string(r)
		accepted(separator+high, high)
		accepted(high+separator, high)
		accepted(high[:1]+separator+high[1:8]+separator+separator+high[8:], high)
	}
	for r := rune(0xff01); r <= 0xff5e; r++ {
		wide, okWide := recovery.Normalise(high[:15] + string(r))
		ascii, okASCII := recovery.Normalise(high[:15] + string(r-0xfee0))
		if wide != ascii || okWide != okASCII {
			t.Errorf("%U gives %q, %v and its ASCII form %q, %v", r, wide, okWide, ascii, okASCII)
		}
	}
}

// typedAs is the rule for one character written a second time, as a table: the
// character it stands for, "" for one that is dropped, and false for one that no
// code holds.
func typedAs() map[rune]string {
	table := map[rune]string{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.In(r, unicode.White_Space, unicode.Cf) {
			table[r] = ""
		}
	}
	for _, r := range "-\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d" {
		table[r] = ""
	}
	add := func(r rune, as string) { table[r], table[r+0xfee0] = as, as }
	for _, r := range crockford() {
		add(r, string(r))
		if r >= 'A' {
			add(r+'a'-'A', string(r))
		}
	}
	for _, r := range "Oo" {
		add(r, "0")
	}
	for _, r := range "IiLl" {
		add(r, "1")
	}
	return table
}

// Every character there is, in the place of the last one of a code and behind a
// whole one: what the rule does not name is refused.
func TestNormalise_EveryCharacter(t *testing.T) {
	t.Parallel()
	table, prefix := typedAs(), strings.Repeat("7", 15)
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		as, known := table[r]
		got, ok := recovery.Normalise(prefix + string(r))
		if want := known && as != ""; ok != want || want && got != prefix+as || !want && got != "" {
			t.Fatalf("a code that ends in %U gives %q, %v, want %q, %v", r, got, ok, as, want)
		}
		got, ok = recovery.Normalise(prefix + "7" + string(r))
		if want := known && as == ""; ok != want || want && got != prefix+"7" || !want && got != "" {
			t.Fatalf("%U behind a code gives %q, %v, want it dropped: %v", r, got, ok, want)
		}
	}
}

// refusedInputs are what no code can be, by name. None is longer than 256 bytes.
func refusedInputs() map[string]string {
	good := crockford()[16:]
	inputs := map[string]string{
		"empty":                     "",
		"separators only":           strings.Repeat("- ", 16),
		"15 characters":             good[:15],
		"17 characters":             good + "7",
		"17 with separators":        recovery.Display(good) + "-7",
		"two codes":                 good + good,
		"an invalid byte at first":  "\xff" + good,
		"an invalid byte in place":  good[:7] + "\xff" + good[8:],
		"an invalid byte at last":   good + "\xff",
		"a truncated character":     good + "\xe2\x80",
		"a surrogate in three byte": good + "\xed\xa0\x80",
	}
	for name, r := range map[string]rune{
		"U": 'U', "u": 'u', "full-width U": '\uff35', "underscore": '_', "dot": '.', "slash": '/', "plus": '+', "NUL": 0,
		"long s": '\u017f', "dotless i": '\u0131', "Kelvin sign": '\u212a', "Cyrillic A": '\u0410', "Arabic-Indic digit": '\u0661',
		"combining acute": '\u0301', "double vertical line": '\u2016', "hyphen bullet": '\u2043', "small dash's neighbor": '\ufe59',
		"before full-width": '\uff00', "after full-width": '\uff5f', "replacement": '\ufffd',
	} {
		inputs[name+" in place"] = good[:7] + string(r) + good[8:]
		inputs[name+" added"] = good[:7] + string(r) + good[7:]
	}
	return inputs
}

func TestNormalise_Refuses(t *testing.T) {
	t.Parallel()
	for name, typed := range refusedInputs() {
		if got, ok := recovery.Normalise(typed); ok || got != "" {
			t.Errorf("%s: Normalise(%+q) = %q, %v, want nothing and false", name, typed, got, ok)
		}
	}
}

// The attack: send megabytes in place of a code and make each request scan and
// copy them (CWE-770).
//
//nolint:paralleltest // it measures the allocations of the whole process
func TestOversizeCodeInputRefused(t *testing.T) {
	good := crockford()[16:]
	padded := func(size int) string { return good + strings.Repeat(" ", size-len(good)) }
	if got, ok := recovery.Normalise(padded(256)); !ok || got != good {
		t.Errorf("256 bytes: %q, %v, want the code", got, ok)
	}
	if got, ok := recovery.Normalise(padded(257)); ok || got != "" {
		t.Errorf("257 bytes: %q, %v, want nothing and false", got, ok)
	}
	huge := strings.Repeat(good, 8<<20/len(good))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 1000 {
		if _, ok := recovery.Normalise(huge); ok {
			t.Fatal("8 MiB were accepted as a code")
		}
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used >= 1<<20 {
		t.Errorf("1000 refusals of 8 MiB allocated %d bytes, want less than 1 MiB", used)
	}
	// Within the limit it stops at a seventeenth character, and grows nothing.
	most := huge[:256]
	if allocs := testing.AllocsPerRun(100, func() { recovery.Normalise(most) }); allocs > 1 {
		t.Errorf("256 characters allocate %v times, want at most once", allocs)
	}
}
