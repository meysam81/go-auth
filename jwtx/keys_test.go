package jwtx_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

// refusedKeys wants an error that holds every part, and no set.
func refusedKeys(t *testing.T, keys []jwtx.Key, parts ...string) {
	t.Helper()
	set, err := jwtx.NewKeySet(keys...)
	if err == nil || set != nil {
		t.Fatalf("NewKeySet = %v, %v; want no set and an error", set, err)
	}
	for _, part := range append(parts, "jwtx: ") {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not hold %q", err, part)
		}
	}
}

// stubSigner answers with fixed values.
type stubSigner struct {
	public crypto.PublicKey
	answer []byte
	err    error
}

func (s stubSigner) Public() crypto.PublicKey { return s.public }

func (s stubSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.answer, s.err
}

func TestNewKeySet_Refuses(t *testing.T) {
	t.Parallel()

	ec, ed, rs := ecKeys()[0], edKeys()[0], rsaKeys()[0]
	good := active("k1", jwtx.ES256, ec)
	edit := func(f func(*jwtx.Key)) []jwtx.Key {
		k := good
		f(&k)
		return []jwtx.Key{k}
	}
	withID := func(id string) []jwtx.Key { return edit(func(k *jwtx.Key) { k.ID = id }) }
	withAlg := func(a jwtx.Algorithm) []jwtx.Key { return edit(func(k *jwtx.Key) { k.Algorithm = a }) }
	withState := func(s keyring.State) []jwtx.Key { return edit(func(k *jwtx.Key) { k.State = s }) }
	withSigner := func(s crypto.Signer) []jwtx.Key { return edit(func(k *jwtx.Key) { k.Signer = s }) }
	public := func(a jwtx.Algorithm, p crypto.PublicKey) []jwtx.Key {
		return []jwtx.Key{{ID: "k1", Algorithm: a, State: keyring.VerifyOnly, Public: p}}
	}
	for name, tc := range map[string]struct {
		keys []jwtx.Key
		want []string
	}{
		"no key":              {nil, []string{"at least one key"}},
		"repeated id":         {[]jwtx.Key{good, verifyOnly("k1", jwtx.EdDSA, ed)}, []string{`"k1"`, "twice"}},
		"two active":          {[]jwtx.Key{good, active("k2", jwtx.EdDSA, ed)}, []string{`"k1"`, `"k2"`, "both active"}},
		"two active, one off": {[]jwtx.Key{good, verifyOnly("k3", jwtx.RS256, rs), active("k2", jwtx.EdDSA, ed)}, []string{"both active"}},
		"id empty":            {withID(""), []string{`""`, "1 to 32"}},
		"id of 33":            {withID(strings.Repeat("a", 33)), []string{"33 bytes"}},
		"id with space":       {withID("k 1"), []string{"k 1", "letters"}},
		"id with slash":       {withID("k/1"), []string{"k/1", "letters"}},
		"id with colon":       {withID("k:1"), []string{"letters"}},
		"id with at":          {withID("k@1"), []string{"letters"}},
		"id with bracket":     {withID("k[1"), []string{"letters"}},
		"id with backquote":   {withID("k`1"), []string{"letters"}},
		"id with brace":       {withID("k{1"), []string{"letters"}},
		"id with comma":       {withID("k,1"), []string{"letters"}},
		"id with quote":       {withID(`k"1`), []string{"letters"}},
		"id with NUL":         {withID("k\x001"), []string{"letters"}},
		"id with newline":     {withID("k1\n"), []string{"letters"}},
		"id not ASCII":        {withID("k\x80"), []string{"letters"}},
		"algorithm unset":     {withAlg(jwtx.AlgorithmUnset), []string{`"k1"`, "algorithm 0"}},
		"algorithm HS256":     {withAlg(jwtx.HS256), []string{`"k1"`, "RingKeys"}},
		"algorithm 5":         {withAlg(5), []string{"algorithm 5"}},
		"algorithm 255":       {withAlg(255), []string{"algorithm 255"}},
		"state unset":         {withState(keyring.StateUnset), []string{`"k1"`, "state"}},
		"state 3":             {withState(3), []string{`"k1"`, "state"}},
		"active, no signer":   {withSigner(nil), []string{`"k1"`, "needs a signer"}},
		"typed-nil ECDSA":     {withSigner((*ecdsa.PrivateKey)(nil)), []string{`"k1"`, "holds no key"}},
		"typed-nil RSA":       {withSigner((*rsa.PrivateKey)(nil)), []string{"holds no key"}},
		"typed-nil Ed25519":   {withSigner(ed25519.PrivateKey(nil)), []string{"holds no key"}},
		"short Ed25519":       {withSigner(ed[:63]), []string{"holds no key"}},
		"zero ECDSA signer":   {withSigner(&ecdsa.PrivateKey{}), []string{"signer's public key"}},
		"no public":           {public(jwtx.ES256, nil), []string{`"k1"`, "ecdsa.PublicKey"}},
		"nil ECDSA public":    {public(jwtx.ES256, (*ecdsa.PublicKey)(nil)), []string{"P-256"}},
		"nil RSA public":      {public(jwtx.RS256, (*rsa.PublicKey)(nil)), []string{"2048"}},
		"nil Ed25519 public":  {public(jwtx.EdDSA, ed25519.PublicKey(nil)), []string{"32 bytes, not 0"}},
		"ECDSA by value":      {public(jwtx.ES256, reflect.ValueOf(ec.PublicKey).Interface()), []string{"*ecdsa.PublicKey, not ecdsa.PublicKey"}},
		"RSA by value":        {public(jwtx.RS256, rs.PublicKey), []string{"*rsa.PublicKey, not rsa.PublicKey"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refusedKeys(t, tc.keys, tc.want...)
		})
	}
}

// Attack: a 40-character secret typed into the id field reaches the log inside
// the constructor's error (CWE-532).
func TestNewKeySet_LongIDIsNotRepeated(t *testing.T) {
	t.Parallel()

	k := active(strings.Repeat("s", 40), jwtx.ES256, ecKeys()[0])
	if _, err := jwtx.NewKeySet(k); err == nil || strings.Contains(err.Error(), "sss") {
		t.Errorf("error = %v; want one that states the length only", err)
	}
}

// Attack: a key used under an algorithm it was not made for (RFC 8725 section 3.1).
func TestNewKeySet_KeyTypeMustFitAlgorithm(t *testing.T) {
	t.Parallel()

	signers := []crypto.Signer{ecKeys()[0], edKeys()[0], rsaKeys()[0]}
	for a, alg := range []jwtx.Algorithm{jwtx.ES256, jwtx.EdDSA, jwtx.RS256} {
		for s, signer := range signers {
			for _, k := range []jwtx.Key{active("k1", alg, signer), verifyOnly("k1", alg, signer)} {
				set, err := jwtx.NewKeySet(k)
				if fits := a == s; fits != (err == nil) || fits != (set != nil) {
					t.Errorf("algorithm %d with %T: %v", alg, k.Public, err)
				}
			}
		}
	}
}

// modulus is an odd number of the given length; nobody knows its factors.
func modulus(bits int) *big.Int {
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	return n.SetBit(n, 0, 1)
}

// Attack: a modulus short enough to factor (RFC 7518 section 3.3).
func TestNewKeySet_WeakRSARefused(t *testing.T) {
	t.Parallel()

	key := func(n *big.Int) []jwtx.Key {
		return []jwtx.Key{{ID: "k1", Algorithm: jwtx.RS256, State: keyring.VerifyOnly, Public: &rsa.PublicKey{N: n, E: 65537}}}
	}
	for _, n := range []*big.Int{nil, new(big.Int), modulus(1024), modulus(2047)} {
		refusedKeys(t, key(n), `"k1"`, "2048 bits")
	}
	for _, bits := range []int{2048, 2049} {
		if _, err := jwtx.NewKeySet(key(modulus(bits))...); err != nil {
			t.Errorf("%d bits: %v", bits, err)
		}
	}
}

// A key that crypto/rsa verifies nothing under is an error at construction, not
// a refusal of every request (RFC 8725 section 3.4). Under the exponent 1 every
// padded digest is its own signature.
func TestNewKeySet_UnusableRSARefused(t *testing.T) {
	t.Parallel()

	key := func(n *big.Int, e int) []jwtx.Key {
		return []jwtx.Key{{ID: "k1", Algorithm: jwtx.RS256, State: keyring.VerifyOnly, Public: &rsa.PublicKey{N: n, E: e}}}
	}
	good := rsaKeys()[0].N
	for _, e := range []int64{math.MinInt32, -65537, -3, -1, 0, 1, 2, 4, 65536, math.MaxInt32 - 1, math.MaxInt32 + 1, math.MaxInt32 + 2, math.MaxInt64} {
		// An int of 32 bits holds no exponent above the bound.
		if narrow := int(e); int64(narrow) == e {
			refusedKeys(t, key(good, narrow), `"k1"`, "an odd exponent from 3 to 2147483647")
		}
	}
	for _, e := range []int{3, 5, 65537, math.MaxInt32} {
		mustSet(t, key(good, e)...)
	}
	refusedKeys(t, key(new(big.Int).Sub(good, big.NewInt(1)), 65537), `"k1"`, "an odd modulus")
	refusedKeys(t, key(new(big.Int).Neg(good), 65537), `"k1"`, "a modulus of at least 2048 bits")
}

// Attack: a point on another curve leaks or fixes the key (RFC 8725 section 3.4,
// invalid curve).
func TestNewKeySet_ECDSACurveAndPoint(t *testing.T) {
	t.Parallel()

	good := &ecKeys()[0].PublicKey
	x, y := good.X, good.Y //nolint:staticcheck // SA1019: the bad points are built from them
	off := new(big.Int).Xor(y, big.NewInt(1))
	for name, k := range map[string]*ecdsa.PublicKey{
		"P-224":           &must(ecdsa.GenerateKey(elliptic.P224(), rand.Reader)).PublicKey,
		"P-384":           &must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)).PublicKey,
		"P-521":           &must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader)).PublicKey,
		"off the curve":   {Curve: elliptic.P256(), X: x, Y: off},
		"zero point":      {Curve: elliptic.P256(), X: new(big.Int), Y: new(big.Int)},
		"negative X":      {Curve: elliptic.P256(), X: new(big.Int).Neg(x), Y: y},
		"negative Y":      {Curve: elliptic.P256(), X: x, Y: new(big.Int).Neg(y)},
		"X over 32 bytes": {Curve: elliptic.P256(), X: new(big.Int).Lsh(x, 256), Y: y},
		"nil X":           {Curve: elliptic.P256(), Y: y},
		"nil Y":           {Curve: elliptic.P256(), X: x},
		"nil curve":       {X: x, Y: y},
		"generic curve":   {Curve: elliptic.P256().Params(), X: x, Y: y},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refusedKeys(t, []jwtx.Key{{ID: "k1", Algorithm: jwtx.ES256, State: keyring.VerifyOnly, Public: k}}, `"k1"`, "P-256")
		})
	}
}

// Attack: ed25519.Verify panics on a public key of any other length, so one bad
// key would turn every request into a crash.
func TestNewKeySet_Ed25519KeyLength(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 31, 32, 33, 64} {
		k := jwtx.Key{ID: "k1", Algorithm: jwtx.EdDSA, State: keyring.VerifyOnly, Public: ed25519.PublicKey(make([]byte, n))}
		if n == 32 {
			// Zeroed bytes are a point of small order, so the right length is a real key.
			k.Public = edKeys()[0].Public()
			mustSet(t, k)
			continue
		}
		refusedKeys(t, []jwtx.Key{k}, `"k1"`, fmt.Sprintf("32 bytes, not %d", n))
	}
}

// A constructor answers with an error, never with a panic: a short Ed25519 key
// behind a pointer reaches its Public method (CWE-248).
func TestNewKeySet_ShortEd25519PointerSignerRefused(t *testing.T) {
	t.Parallel()

	good := edKeys()[0]
	for _, n := range []int{0, 8, 31, 32, 63, 65} {
		short := append(slices.Clone(good), 0)[:n]
		refusedKeys(t, []jwtx.Key{{ID: "k1", Algorithm: jwtx.EdDSA, State: keyring.Active, Signer: &short, Public: good.Public()}}, "the signer holds no key")
	}
	refusedKeys(t, []jwtx.Key{{ID: "k1", Algorithm: jwtx.EdDSA, State: keyring.Active, Signer: (*ed25519.PrivateKey)(nil), Public: good.Public()}}, "the signer holds no key")
	mustSet(t, active("k1", jwtx.EdDSA, &good))
}

// A signer beside a verify-only key is checked and then left out.
func TestNewKeySet_VerifyOnlyKeyMayHoldItsSigner(t *testing.T) {
	t.Parallel()

	k := active("k1", jwtx.ES256, ecKeys()[0])
	k.State = keyring.VerifyOnly
	mustSet(t, k)
}

func TestNewKeySet_SignerMustMatchPublic(t *testing.T) {
	t.Parallel()

	for i, alg := range []jwtx.Algorithm{jwtx.ES256, jwtx.EdDSA, jwtx.RS256} {
		own := []crypto.Signer{ecKeys()[0], edKeys()[0], rsaKeys()[0]}
		other := []crypto.Signer{ecKeys()[1], edKeys()[1], rsaKeys()[1]}
		for _, signer := range []crypto.Signer{other[i], own[(i+1)%3], stubSigner{}} {
			for _, state := range []keyring.State{keyring.Active, keyring.VerifyOnly} {
				k := active("k1", alg, own[i])
				k.State, k.Signer = state, signer
				refusedKeys(t, []jwtx.Key{k}, `"k1"`, "the signer's public key is not Public")
			}
		}
	}
}

func TestNewKeySet_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()

	ec, ed, rs := ecKeys()[0], edKeys()[0], rsaKeys()[0]
	mustSet(t, active("a", jwtx.ES256, ec), verifyOnly("A", jwtx.EdDSA, ed), verifyOnly(strings.Repeat("z", 32), jwtx.RS256, rs))
	mustSet(t, verifyOnly("k1", jwtx.ES256, ec), verifyOnly("k2", jwtx.EdDSA, ed))
	for chunk := range slices.Chunk([]byte(letters), 32) {
		mustSet(t, active(string(chunk), jwtx.ES256, ec))
	}
	for _, c := range letters {
		mustSet(t, active(string(c), jwtx.ES256, ec))
	}
}

func TestRingKeys_Refuses(t *testing.T) {
	t.Parallel()

	for _, ring := range []*keyring.Ring{nil, {}} {
		if set, err := jwtx.RingKeys(ring, "access"); err == nil || set != nil || !strings.HasPrefix(err.Error(), "jwtx: ") {
			t.Errorf("RingKeys of %v = %v, %v; want an error", ring, set, err)
		}
	}
	ring := mustRing(t, ringKey("k1", 0, keyring.Active))
	for _, name := range badFamilies {
		if set, err := jwtx.RingKeys(ring, name); err == nil || set != nil || !strings.HasPrefix(err.Error(), "jwtx: a family is 1 to 32") {
			t.Errorf("RingKeys for family %q = %v, %v; want an error", name, set, err)
		}
	}
	for _, name := range goodFamilies {
		if _, err := jwtx.RingKeys(ring, name); err != nil {
			t.Errorf("RingKeys for family %q: %v", name, err)
		}
	}
}

var (
	badFamilies = []string{
		"", strings.Repeat("a", 33), "Access", "acceSs", "a_b", "a/b", "a:b", "a`b", "a{b", "a+b", "a b", "access\n", "\u00e9", "a\x80",
	}
	goodFamilies = []string{"a", strings.Repeat("z", 32), "a.b-c", "0", "09az"}
)

// reaches follows every pointer, field and element and calls no method, as a
// structural dumper does.
func reaches(v reflect.Value, secret []byte, seen map[uintptr]bool) bool {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return false
		}
		seen[v.Pointer()] = true
		return reaches(v.Elem(), secret, seen)
	case reflect.Interface:
		return !v.IsNil() && reaches(v.Elem(), secret, seen)
	case reflect.Struct:
		for i := range v.NumField() {
			if reaches(v.Field(i), secret, seen) {
				return true
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if reaches(it.Value(), secret, seen) {
				return true
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return slices.Equal(v.Bytes(), secret)
		}
		// The words of a big.Int.
		if v.Type().Elem().Kind() == reflect.Uint {
			n := new(big.Int)
			for i := range slices.Backward(make([]struct{}, v.Len())) {
				n.Or(n.Lsh(n, 64), new(big.Int).SetUint64(v.Index(i).Uint()))
			}
			return n.Cmp(new(big.Int).SetBytes(secret)) == 0
		}
		for i := range v.Len() {
			if reaches(v.Index(i), secret, seen) {
				return true
			}
		}
	default:
	}
	return false
}

func ecScalar() []byte { return must(ecKeys()[0].Bytes()) }

// dumped wants no private key in what fmt prints of v, nor within reach of a
// dumper that walks it.
func dumped(t *testing.T, name string, v any) {
	t.Helper()
	secrets := map[string][]byte{"ECDSA": ecScalar(), "Ed25519": edKeys()[0], "RSA": rsaKeys()[0].D.Bytes(), "ring": ringSecrets()[0]}
	for kind, secret := range secrets {
		if reaches(reflect.ValueOf(v), secret, map[uintptr]bool{}) {
			t.Errorf("reflection over %s reaches the %s key", name, kind)
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
			out := fmt.Sprintf(verb, v)
			for _, spelled := range []string{fmt.Sprintf("%x", secret), fmt.Sprintf("%d", new(big.Int).SetBytes(secret)), string(secret), strings.Trim(fmt.Sprintf("%d", secret), "[]")} {
				if strings.Contains(out, spelled) {
					t.Errorf("%s of %s prints the %s key", verb, name, kind)
				}
			}
		}
	}
}

// Attack: a test failure or a debug dump writes a private key to a log (CWE-532).
func TestKeySet_DumpReachesNoPrivateKey(t *testing.T) {
	t.Parallel()

	type holder struct {
		Set   *jwtx.KeySet
		inner jwtx.KeySet
	}
	for name, set := range map[string]*jwtx.KeySet{
		"ES256": mustSet(t, active("k1", jwtx.ES256, ecKeys()[0])),
		"EdDSA": mustSet(t, active("k1", jwtx.EdDSA, edKeys()[0])),
		"RS256": mustSet(t, active("k1", jwtx.RS256, rsaKeys()[0])),
		"HS256": mustRingKeys(t, mustRing(t, ringKey("k1", 0, keyring.Active)), "access"),
	} {
		dumped(t, name+" pointer", set)
		dumped(t, name+" value", *set)
		dumped(t, name+" in a struct", holder{Set: set, inner: *set})
	}
	for name, planted := range map[string]struct {
		value  any
		secret []byte
	}{
		"ECDSA": {[]any{map[string]any{"k": ecKeys()[0]}}, ecScalar()},
		"RSA":   {struct{ k *rsa.PrivateKey }{rsaKeys()[0]}, rsaKeys()[0].D.Bytes()},
	} {
		if !reaches(reflect.ValueOf(planted.value), planted.secret, map[uintptr]bool{}) {
			t.Errorf("the walk does not find a planted %s key", name)
		}
	}
}

// The constructor compares the public key of the caller without its sign bit and
// never writes into it.
func TestNewKeySet_Ed25519PublicKeyUntouched(t *testing.T) {
	t.Parallel()

	var public ed25519.PublicKey
	var private ed25519.PrivateKey
	for len(public) == 0 || public[ed25519.PublicKeySize-1]&0x80 == 0 {
		var err error
		if public, private, err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	before := bytes.Clone(public)
	key := active("k1", jwtx.EdDSA, private)
	key.Public = public
	mustSet(t, key)
	if !bytes.Equal(public, before) {
		t.Errorf("NewKeySet wrote into the public key of the caller")
	}
}
