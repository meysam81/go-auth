//nolint:misspell // Equalise is the published name of a method
package hash

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// kind is a stored string of one row of the work table, and the runs of a call
// with an input of 8 bytes.
type kind struct {
	name, encoded string
	runs          []run
}

// workTable returns the rows of the work table for one shape of a policy: each
// place in order, Params, the listed sets, bcrypt, and the one extra run.
func workTable(listed []Argon2id, imported bool, inputLen int) []kind {
	argon := func(costs ...Argon2id) []run {
		out := make([]run, 0, len(costs))
		for _, c := range costs {
			out = append(out, ArgonRun(c, inputLen))
		}
		return out
	}
	places := argon(append([]Argon2id{CheapParams}, listed...)...)
	withBcrypt := func(cost int) []run {
		if !imported {
			return places
		}
		return append(slices.Clone(places), BcryptRun(cost, min(inputLen, 72)))
	}
	attempt := withBcrypt(4)
	extra := func(c Argon2id) []run { return append(slices.Clone(attempt), ArgonRun(c, inputLen)) }
	unlisted := func(c Argon2id) []run {
		if slices.Contains(listed, c) {
			return attempt
		}
		return extra(c)
	}
	return []kind{
		{"as Hash writes it", GoldenCurrent, attempt},
		{"argon2id at the first other set", GoldenListed0, unlisted(CheapListed[0])},
		{"argon2id at the second other set", GoldenListed1, unlisted(CheapListed[1])},
		{"argon2id at a set nobody lists", GoldenUnlisted, extra(Argon2id{MemoryKiB: 256, Time: 2, Threads: 2})},
		{"bcrypt at dummyCost", GoldenBcrypt4, withBcrypt(4)},
		{"bcrypt at another cost", GoldenBcrypt5, withBcrypt(5)},
		{"unreadable", "unreadable", attempt},
		{"no string", "", attempt},
	}
}

func forEveryPolicy(t *testing.T, f func(t *testing.T, listed []Argon2id, imported bool, p *Policy)) {
	t.Helper()
	for _, imported := range []bool{true, false} {
		for n := range 3 {
			listed := CheapListed[:n]
			p := cheap(t, func(c *Config) {
				if c.Other = StoredAlso(listed...); n == 0 {
					c.Other = NoOtherParams()
				}
				if !imported {
					c.Bcrypt = NoBcrypt()
				}
			})
			f(t, listed, imported, p)
		}
	}
}

func TestWorkTable(t *testing.T) {
	t.Parallel()
	forEveryPolicy(t, func(t *testing.T, listed []Argon2id, imported bool, p *Policy) {
		t.Helper()
		runs := record(p)
		for _, k := range workTable(listed, imported, 8) {
			want := k.runs
			if !imported && strings.HasPrefix(k.name, "bcrypt") {
				want = workTable(listed, imported, 8)[0].runs // unreadable there
			}
			res, err := p.Verify(t.Context(), []byte("password"), k.encoded)
			if got := runs(); !slices.Equal(got, want) {
				t.Errorf("%d listed, bcrypt %v, %s: ran %+v, want %+v", len(listed), imported, k.name, got, want)
			}
			readable := k.encoded != "" && k.encoded != "unreadable" && (imported || !strings.HasPrefix(k.name, "bcrypt"))
			if (err == nil) != readable || res.NeedsRehash != (readable && k.encoded != GoldenCurrent) {
				t.Errorf("%d listed, bcrypt %v, %s: Verify = %+v, %v", len(listed), imported, k.name, res, err)
			}
		}
		if err := p.Equalise(t.Context(), []byte("password")); !errors.Is(err, ErrMismatch) {
			t.Errorf("Equalise: %v", err)
		}
		if got, want := runs(), workTable(listed, imported, 8)[0].runs; !slices.Equal(got, want) {
			t.Errorf("%d listed, bcrypt %v: Equalise ran %+v, want %+v", len(listed), imported, got, want)
		}
		if _, err := p.Hash(t.Context(), NewPassword{Password: []byte("password"), MinRunes: 8}); err != nil {
			t.Error(err)
		}
		if got, want := runs(), []run{ArgonRun(CheapParams, 8)}; !slices.Equal(got, want) {
			t.Errorf("Hash ran %+v, want %+v", got, want)
		}
	})
}

// runsOf returns the runs of one Verify and its error.
func runsOf(t *testing.T, p *Policy, runs func() []run, password, encoded string) ([]run, error) {
	t.Helper()
	_, err := p.Verify(t.Context(), []byte(password), encoded)
	return runs(), err
}

// Attack: past a sign-in ceiling a right guess and a wrong one get one answer,
// and are told apart by the time they take (CWE-208).
func TestMatchIsNotVisibleInKDFWork(t *testing.T) {
	t.Parallel()
	type pair struct{ name, encoded, right, wrong string }
	pairs := []pair{
		{"NUL on bcrypt", GoldenBcryptNUL, "a\x00b", "a\x00c"},
		{"72 bytes on bcrypt", GoldenBcrypt72, LongPassword[:72], LongPassword[1:73]},
	}
	for _, k := range workTable(nil, true, 8) {
		if k.encoded != "" && k.encoded != "unreadable" {
			pairs = append(pairs, pair{k.name, k.encoded, "password", "passwore"})
		}
	}
	forEveryPolicy(t, func(t *testing.T, listed []Argon2id, imported bool, p *Policy) {
		t.Helper()
		runs := record(p)
		for _, tc := range pairs {
			right, rightErr := runsOf(t, p, runs, tc.right, tc.encoded)
			wrong, wrongErr := runsOf(t, p, runs, tc.wrong, tc.encoded)
			if !slices.Equal(right, wrong) || len(right) == 0 {
				t.Errorf("%d listed, bcrypt %v, %s: a match ran %+v, a mismatch %+v", len(listed), imported, tc.name, right, wrong)
			}
			if readable := imported || !strings.HasPrefix(tc.encoded, "$2"); (rightErr == nil) != readable || wrongErr == nil {
				t.Errorf("%d listed, bcrypt %v, %s: errors %v and %v", len(listed), imported, tc.name, rightErr, wrongErr)
			}
		}
		// Refused either way, so only the runs could tell.
		over := LongPassword[:73]
		first, firstErr := runsOf(t, p, runs, over, GoldenBcrypt72)
		second, secondErr := runsOf(t, p, runs, "x"+over[1:], GoldenBcrypt72)
		if !slices.Equal(first, second) || !errors.Is(firstErr, ErrMismatch) || !errors.Is(secondErr, ErrMismatch) {
			t.Errorf("73 bytes on bcrypt: ran %+v (%v) when the first 72 are right, %+v (%v) when not", first, firstErr, second, secondErr)
		}
		first, firstErr = runsOf(t, p, runs, "password\x00password", GoldenBcrypt4)
		second, secondErr = runsOf(t, p, runs, "password\x00passwore", GoldenBcrypt4)
		if !slices.Equal(first, second) || !errors.Is(firstErr, ErrMismatch) || !errors.Is(secondErr, ErrMismatch) {
			t.Errorf("a repeated input on bcrypt: ran %+v (%v) when its key is right, %+v (%v) when not", first, firstErr, second, secondErr)
		}
	})
}

// Attack: the time of an answer tells an account that is unknown, unreadable,
// imported or not yet rehashed from the rest (CWE-208).
func TestAccountKindIsNotVisibleInKDFWork(t *testing.T) {
	t.Parallel()
	forEveryPolicy(t, func(t *testing.T, listed []Argon2id, imported bool, p *Policy) {
		t.Helper()
		runs := record(p)
		stored := slices.Concat([]string{"unreadable", "", GoldenCurrent, GoldenBcrypt4}, []string{GoldenListed0, GoldenListed1}[:len(listed)])
		for _, n := range []int{1, 72, 73, 256} {
			password := strings.Repeat("x", n)
			if err := p.Equalise(t.Context(), []byte(password)); !errors.Is(err, ErrMismatch) {
				t.Fatalf("Equalise: %v", err)
			}
			want := runs()
			for _, encoded := range stored {
				if got, err := runsOf(t, p, runs, password, encoded); !slices.Equal(got, want) || !errors.Is(err, ErrMismatch) {
					t.Errorf("%d listed, bcrypt %v, %d bytes, string %.12q: ran %+v (%v), Equalise %+v", len(listed), imported, n, encoded, got, err, want)
				}
			}
			if len(want) != len(p.dummies) {
				t.Errorf("Equalise made %d runs for %d places", len(want), len(p.dummies))
			}
		}
	})
}

func TestRefusedInputRunsNoKDF(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	for name, password := range map[string][]byte{"nil": nil, "empty": {}, "MaxBytes + 1": make([]byte, 257)} {
		for _, k := range workTable(CheapListed, true, 8) {
			if res, err := p.Verify(t.Context(), password, k.encoded); !errors.Is(err, ErrMismatch) || res != (Result{}) {
				t.Errorf("%s password, %s: Verify = %+v, %v", name, k.name, res, err)
			}
		}
		if err := p.Equalise(t.Context(), password); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s password: Equalise = %v", name, err)
		}
		if got := runs(); len(got) != 0 {
			t.Errorf("%s password ran %+v", name, got)
		}
	}
	if err := p.Equalise(t.Context(), make([]byte, 256)); !errors.Is(err, ErrMismatch) || len(runs()) != 4 {
		t.Errorf("a password of MaxBytes: %v, want every run", err)
	}
}

func TestNoBcryptRunsNoBcrypt(t *testing.T) {
	t.Parallel()
	p := cheap(t, func(c *Config) { c.Bcrypt = NoBcrypt() })
	runs := record(p)
	got, err := runsOf(t, p, runs, "password", GoldenBcrypt4)
	if !errors.Is(err, ErrMismatch) {
		t.Errorf("Verify of a bcrypt string = %v, want ErrMismatch", err)
	}
	for _, r := range got {
		if r.algorithm != "argon2id" {
			t.Errorf("ran %+v", r)
		}
	}
	if len(got) != 3 {
		t.Errorf("%d runs, want 3", len(got))
	}
}

// Attack: input over 72 bytes answers faster for a bcrypt account, whose
// comparison is skipped (the class of CVE-2025-22228).
func TestOverLongInputDoesBcryptWork(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	over := LongPassword[:73]
	want, err := runsOf(t, p, runs, over, GoldenCurrent)
	if !errors.Is(err, ErrMismatch) || !slices.Contains(want, BcryptRun(4, 72)) {
		t.Errorf("73 bytes ran %+v (%v), want bcrypt with 72 bytes among them", want, err)
	}
	for _, encoded := range []string{GoldenBcrypt72, GoldenBcrypt4, "unreadable"} {
		if got, err := runsOf(t, p, runs, over, encoded); !slices.Equal(got, want) || !errors.Is(err, ErrMismatch) {
			t.Errorf("73 bytes on %.7q: ran %+v (%v), want %+v", encoded, got, err, want)
		}
	}
}

func TestUnlistedStringCostsOneRunMore(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	if err := p.Equalise(t.Context(), []byte("password")); !errors.Is(err, ErrMismatch) {
		t.Fatal(err)
	}
	attempt := runs()
	made := func(c Argon2id, saltBytes, tagBytes int) string {
		return madeString(p, "password", c, saltBytes, tagBytes)
	}
	other := Argon2id{MemoryKiB: 128, Time: 1, Threads: 1}
	for name, tc := range map[string]struct {
		encoded string
		more    []run
	}{
		"other parameters":                {made(other, 16, 32), []run{ArgonRun(other, 8)}},
		"Params with a salt of 8 bytes":   {made(CheapParams, 8, 32), []run{ArgonRun(CheapParams, 8)}},
		"Params with a tag of 16 bytes":   {made(CheapParams, 16, 16), []run{ArgonRun(CheapParams, 8)}},
		"a listed set, salt of 64 bytes":  {made(CheapListed[1], 64, 32), nil},
		"a listed set, tag of 16 bytes":   {made(CheapListed[0], 16, 16), nil},
		"Params, salt 16 and tag 32":      {made(CheapParams, 16, 32), nil},
		"Params with a tag of 64 bytes":   {made(CheapParams, 16, 64), []run{ArgonRun(CheapParams, 8)}},
		"other parameters, long salt/tag": {made(other, 64, 64), []run{ArgonRun(other, 8)}},
	} {
		want := append(slices.Clone(attempt), tc.more...)
		for _, password := range []string{"password", "passwore"} {
			got, err := runsOf(t, p, runs, password, tc.encoded)
			if !slices.Equal(got, want) || (err == nil) != (password == "password") {
				t.Errorf("%s, %s: ran %+v (%v), want %+v", name, password, got, err, want)
			}
		}
	}
}

// madeString is the argon2id string of password at any cost and lengths.
func madeString(p *Policy, password string, cost Argon2id, saltBytes, tagBytes int) string {
	s := stored{cost: cost, salt: random(saltBytes), tag: make([]byte, tagBytes)}
	silent := &Policy{cfg: p.cfg}
	s.tag = silent.derive([]byte(password), &s).tag
	return s.encode()
}

func TestDummiesDifferPerPolicy(t *testing.T) {
	t.Parallel()
	first, second := cheap(t), cheap(t)
	seen := map[string]bool{}
	for _, d := range slices.Concat(first.dummies, second.dummies) {
		salt := string(d.salt)
		if d.isBcrypt() {
			salt = d.encoded[7:29]
			if s, err := parse(d.encoded, 1024); err != nil || s.bcryptCost != 4 {
				t.Errorf("the bcrypt dummy is read as %+v, %v", s, err)
			}
		}
		if len(salt) < 16 || seen[salt] {
			t.Errorf("a dummy salt of %d bytes, seen before: %v", len(salt), seen[salt])
		}
		seen[salt] = true
	}
	if len(seen) != 8 {
		t.Errorf("%d dummy salts, want 4 for each policy", len(seen))
	}
}

func TestNewEncodedSaltIsFresh(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	old := map[string]bool{string(salt8): true, string(counted): true}
	for _, d := range p.dummies {
		old[string(d.salt)] = true
	}
	fresh := map[string]bool{}
	for range 20 {
		for _, encoded := range []string{GoldenBcrypt4, GoldenListed1, GoldenUnlisted} {
			res, err := p.Verify(t.Context(), []byte("password"), encoded)
			if err != nil {
				t.Fatal(err)
			}
			s, err := parse(res.NewEncoded, 1024)
			if err != nil || len(s.salt) != 16 || old[string(s.salt)] {
				t.Fatalf("NewEncoded has the salt %x (%v)", s.salt, err)
			}
			fresh[string(s.salt)] = true
		}
	}
	if len(fresh) != 60 {
		t.Errorf("%d salts in 60 strings", len(fresh))
	}
}

// tampered returns s with one bit of its tag flipped.
func tampered(t *testing.T, encoded string) string {
	t.Helper()
	s, err := parse(encoded, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if s.isBcrypt() {
		tag, err := bcrypt64.DecodeString(encoded[29:])
		if err != nil {
			t.Fatal(err)
		}
		tag[0] ^= 1
		return encoded[:29] + bcrypt64.EncodeToString(tag)
	}
	s.tag[0] ^= 1
	return s.encode()
}

// Attack: the result of a run made for its time alone is taken for an answer.
func TestDummyMatchIsDiscarded(t *testing.T) {
	t.Parallel()
	golden := []string{GoldenCurrent, GoldenListed0, GoldenListed1, GoldenBcrypt4}
	plant := func(places ...int) *Policy {
		p := cheap(t)
		for _, i := range places {
			s, err := parse(golden[i], 1024)
			if err != nil {
				t.Fatal(err)
			}
			p.dummies[i] = s
		}
		return p
	}
	others := make([]string, 0, 7)
	others = append(others, "unreadable", "")
	for _, encoded := range slices.Concat(golden, []string{GoldenUnlisted}) {
		others = append(others, tampered(t, encoded))
	}
	for _, places := range [][]int{{0}, {1}, {2}, {3}, {0, 1, 2, 3}} {
		p := plant(places...)
		if err := p.Equalise(t.Context(), []byte("password")); !errors.Is(err, ErrMismatch) {
			t.Errorf("dummies %v match: Equalise = %v", places, err)
		}
		for i, encoded := range others {
			if res, err := p.Verify(t.Context(), []byte("password"), encoded); !errors.Is(err, ErrMismatch) || res != (Result{}) {
				t.Errorf("dummies %v match: Verify of string %d = %+v, %v", places, i, res, err)
			}
		}
		for _, i := range places { // the plant is live
			if !p.derive([]byte("password"), &p.dummies[i]).matched {
				t.Errorf("the dummy planted at place %d does not match", i)
			}
			if _, err := p.Verify(t.Context(), []byte("password"), golden[i]); err != nil {
				t.Errorf("the string planted at place %d, as a stored one: %v", i, err)
			}
		}
	}
}

// The runs of a call are made in one order, and the input of every argon2id run
// is the whole password.
func TestEveryRunGetsTheInput(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	password := bytes.Repeat([]byte{'x'}, 100)
	if err := p.Equalise(t.Context(), password); !errors.Is(err, ErrMismatch) {
		t.Fatal(err)
	}
	want := []run{ArgonRun(CheapParams, 100), ArgonRun(CheapListed[0], 100), ArgonRun(CheapListed[1], 100), BcryptRun(4, 72)}
	if got := runs(); !slices.Equal(got, want) {
		t.Errorf("ran %+v, want %+v", got, want)
	}
}

// Attack: the run made where there is no bcrypt string is cheaper than the
// bcrypt strings of the population, and time tells an unknown account from an
// imported one (CWE-208). The cost is read from the string the KDF is given, at
// a dummyCost above the lowest.
func TestBcryptDummyRunsAtDummyCost(t *testing.T) {
	t.Parallel()
	for _, cost := range []int{5, 7} {
		p := cheap(t, func(c *Config) { c.Bcrypt = ImportBcrypt(cost) })
		dummy := p.dummies[len(p.dummies)-1]
		if s, err := parse(dummy.encoded, 1024); err != nil || s.bcryptCost != cost {
			t.Errorf("ImportBcrypt(%d): the string of the dummy is read at cost %d, %v", cost, s.bcryptCost, err)
		}
		runs := record(p)
		if err := p.Equalise(t.Context(), bytes.Repeat([]byte{'x'}, 8)); !errors.Is(err, ErrMismatch) {
			t.Fatal(err)
		}
		if got := runs(); !slices.Contains(got, BcryptRun(cost, 8)) {
			t.Errorf("ImportBcrypt(%d): Equalise ran %+v", cost, got)
		}
	}
}

// Attack: input that holds a NUL byte earns no rehash, and a shortcut that then
// leaves out the run at Params answers faster for an imported account than for
// any other, to whoever sends such input (CWE-208).
func TestNULInputCostsWhatAnyInputCosts(t *testing.T) {
	t.Parallel()
	forEveryPolicy(t, func(t *testing.T, listed []Argon2id, imported bool, p *Policy) {
		t.Helper()
		runs := record(p)
		for _, input := range []string{"password\x00password", "password\x00passwore", "\x00", "a\x00b", LongPassword[:71] + "\x00"} {
			password := []byte(input)
			if err := p.Equalise(t.Context(), password); !errors.Is(err, ErrMismatch) {
				t.Fatal(err)
			}
			want := runs()
			for _, encoded := range []string{"unreadable", "", GoldenCurrent, GoldenBcrypt4, GoldenBcryptNUL, GoldenBcrypt71} {
				if _, err := p.Verify(t.Context(), password, encoded); err != nil && !errors.Is(err, ErrMismatch) {
					t.Fatal(err)
				}
				if got := runs(); !slices.Equal(got, want) {
					t.Errorf("%d listed, bcrypt %v, %q on %.12q: ran %+v, want %+v", len(listed), imported, input, encoded, got, want)
				}
			}
		}
	})
}

// Attack: two inputs that sign in to one bcrypt string. bcrypt puts a NUL after
// its input and repeats the whole to 72 bytes, so some inputs that hold a NUL
// give the key of a shorter one (CWE-287, CWE-158). What bcrypt itself matches is
// measured here with golang.org/x/crypto v0.59.0, on strings that the Python
// package bcrypt 5.0.0 made and matches in the same way.
func TestRepeatedInputNeverMatchesBcrypt(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	long := LongPassword[:71]
	full := strings.Repeat("password\x00", 8) // 72 bytes
	for _, tc := range []struct {
		encoded         string
		only            string // the one input that signs in; "" is none
		repeated, other []string
	}{
		{GoldenBcrypt4, "password", []string{"password\x00password", full[:26], full[:71], full},
			[]string{"password\x00", "\x00password", "passwordpassword", "password\x00pass", full[:27], full[:70]}},
		{GoldenBcryptNUL, "a\x00b", []string{"a\x00b\x00a\x00b", strings.Repeat("a\x00b\x00", 18)},
			[]string{"a", "a\x00", "a\x00b\x00", "a\x00b\x00a", "a\x00ba\x00b"}},
		{GoldenBcrypt71, long, []string{long + "\x00"}, []string{long[:70], long + "a"}},
		{GoldenBcryptEmpty, "", []string{"\x00", "\x00\x00", strings.Repeat("\x00", 71), strings.Repeat("\x00", 72)}, []string{"a", "\x00a"}},
	} {
		s, err := parse(tc.encoded, 1024)
		if err != nil {
			t.Fatal(err)
		}
		check := func(input string, library, want bool) {
			t.Helper()
			if got := (&Policy{cfg: p.cfg}).derive([]byte(input), &s).matched; got != library {
				t.Errorf("%q on the string of %q: bcrypt itself answers %v, want %v", input, tc.only, got, library)
			}
			if _, err := p.Verify(t.Context(), []byte(input), tc.encoded); (err == nil) != want || err != nil && !errors.Is(err, ErrMismatch) {
				t.Errorf("%q on the string of %q: Verify = %v, want a match: %v", input, tc.only, err, want)
			}
		}
		check(tc.only, true, tc.only != "")
		for _, input := range tc.repeated {
			check(input, true, false)
		}
		for _, input := range tc.other {
			check(input, false, false)
		}
	}
}

// Of all inputs with one key, the shortest is read and every other is refused.
// The key is written out here in another way: the input and a NUL, repeated.
func TestOneInputPerBcryptKey(t *testing.T) {
	t.Parallel()
	inputs := []string{""}
	for start := 0; len(inputs[start]) < 10; start++ {
		inputs = append(inputs, inputs[start]+"a", inputs[start]+"\x00")
	}
	for _, text := range []string{strings.Repeat("password\x00", 8), strings.Repeat("a\x00b\x00", 18), LongPassword[:71] + "\x00", strings.Repeat("\x00", 72)} {
		for n := range len(text) + 1 {
			inputs = append(inputs, text[:n])
		}
	}
	key := func(input string) string { return strings.Repeat(input+"\x00", 72)[:72] }
	shortest := map[string]int{}
	for _, input := range inputs {
		if n, seen := shortest[key(input)]; !seen || len(input) < n {
			shortest[key(input)] = len(input)
		}
	}
	refused := 0
	for _, input := range inputs {
		want := shortest[key(input)] < len(input)
		if want {
			refused++
		}
		if got := repeatsShorter([]byte(input)); got != want {
			t.Errorf("repeatsShorter(%q) = %v, want %v", input, got, want)
		}
	}
	if refused == 0 || refused == len(inputs) {
		t.Errorf("%d of %d inputs repeat a shorter one", refused, len(inputs))
	}
}
