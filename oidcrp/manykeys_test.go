package oidcrp_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// strangers are n published keys of nobody, each with these further members.
func strangers(t *testing.T, n int, more string) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		out[i] = publicKey(newKey(t), more)
	}
	return out
}

// counted checks that the refusal says how many keys fitted, and quotes none.
func counted(t *testing.T, err error, keys int) {
	t.Helper()
	if err == nil || !strings.HasSuffix(strings.SplitN(err.Error(), "\n", 2)[0], ": "+strconv.Itoa(keys)+" keys fit the ID token") {
		t.Errorf("%v; want a refusal that counts %d keys", err, keys)
	}
}

// CWE-407: each key a token is checked against costs memory in proportion to the token,
// so a set of many keys that all fit it must cost no more than a set of one. It is not
// parallel, because it counts what the whole process allocates.
func TestKeys_ManyThatFitCostNoMoreThanOne(t *testing.T) { //nolint:paralleltest // see above
	const size, runs = 1 << 20, 3
	stranger := newKey(t)
	for name, tc := range map[string]struct{ published, header string }{
		"one kid for all": {`"kid":"same","use":"sig"`, `{"alg":"ES256","kid":"same"}`},
		"no kid":          {`"use":"sig"`, unnamed},
	} {
		cost := func(keys int) uint64 {
			w := newWireWith(t, oidcrp.OIDC, nil, boundsOf(0, 4<<20))
			w.reply("/keys", http.StatusOK, keySet(strangers(t, keys, tc.published)...))
			pad := map[string]string{"pad": `"` + strings.Repeat("a", size) + `"`}
			least := ^uint64(0)
			for range runs { // the least of them, so that a passing cost of the runtime is not counted
				w.clock.move(2 * time.Hour)
				var before, after runtime.MemStats
				w.log.take()
				b := w.begin()
				w.answerWith(signES256(t, stranger, tc.header, w.claims(asked(t, b).Get("nonce"), pad)))
				request := w.back(b)
				w.log.take()
				runtime.ReadMemStats(&before)
				res, err := w.finish(request)
				runtime.ReadMemStats(&after)
				w.invalid(t, res, err, audit.ReasonSignature)
				if keys > 1 {
					counted(t, err, keys)
				}
				least = min(least, after.TotalAlloc-before.TotalAlloc)
			}
			return least
		}
		one, all := cost(1), cost(128)
		t.Logf("%s: %d bytes allocated with 1 key, %d with 128", name, one, all)
		if 2*all > 3*one {
			t.Errorf("%s: 128 keys cost %.1f times one key", name, float64(all)/float64(one))
		}
	}
}

// Four keys that fit are tried, the last of them too. A fifth refuses the token,
// although the key that signed it is among them.
func TestKeys_FourAreTriedAndFiveRefuse(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ published, header string }{
		"no kid":          {`"use":"sig"`, unnamed},
		"one kid for all": {`"kid":"same","use":"sig"`, `{"alg":"ES256","kid":"same"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for others, ok := range map[int]bool{3: true, 4: false} {
				w := newWire(t, oidcrp.OIDC)
				w.reply("/keys", http.StatusOK, keySet(append(strangers(t, others, tc.published), publicKey(w.key, tc.published))...))
				res, err := w.signedBy(w.key, tc.header)
				if ok {
					w.accepted(t, res, err)
					continue
				}
				w.invalid(t, res, err, audit.ReasonSignature)
				counted(t, err, others+1)
			}
		})
	}

	// The keys that are read again because no held key fits are counted as well.
	t.Run("after a refetch", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		res, err := w.signIn(nil)
		w.accepted(t, res, err)
		const published = `"kid":"k2"`
		next := newKey(t)
		w.reply("/keys", http.StatusOK, keySet(append(strangers(t, 4, published), publicKey(next, published))...))
		res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
		w.invalid(t, res, err, audit.ReasonSignature)
		counted(t, err, 5)
		if n := w.seen("/keys"); n != 2 {
			t.Errorf("the key set was read %d times, want 2", n)
		}
	})
}

// Only the keys that fit are counted: a set of 128 of which one can have signed the
// token is no reason to refuse it.
func TestKeys_OthersOfTheSetAreNotCounted(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	published := func(k any) string {
		raw, err := jose.JSONWebKey{Key: k, Use: "sig"}.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	set := make([]string, 0, 128)
	for range 32 {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ed, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, published(p384.Public()), published(ed))
	}
	set = append(set, strangers(t, 32, `"alg":"ES384"`)...)
	set = append(set, strangers(t, 31, `"use":"enc"`)...)
	set = append(set, publicKey(w.key, `"use":"sig"`))
	if len(set) != 128 {
		t.Fatalf("%d keys, want 128", len(set))
	}
	w.reply("/keys", http.StatusOK, keySet(set...))
	res, err := w.signedBy(w.key, unnamed)
	w.accepted(t, res, err)
}

// The mock publishes the same: 128 keys under the id of the token, or without any.
func TestKeys_SharedKeyIDOfTheMock(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		for _, omit := range []bool{false, true} {
			r := newRig(t, p)
			if omit {
				r.idp.OmitKeyID()
			}
			res, err := r.attacked(oidcrptest.SharedKeyID)
			r.invalid(t, res, err, audit.ReasonSignature)
			counted(t, err, 128)
		}
	})
}
