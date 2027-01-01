package oidcrp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"math/bits"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
)

// padded is a fetch of a document with an issuer of n bytes.
func padded(n int) fetchDocument {
	return func(context.Context) (*document, error) {
		return &document{metadata: metadata{issuer: strings.Repeat("a", n)}}, nil
	}
}

// keep reads a document of n bytes for a provider and requires every bound.
func (d *documents) keep(t *testing.T, provider, url string, n int) {
	t.Helper()
	if _, err := d.get(t.Context(), provider, place{url: url}, instant, padded(n)); err != nil {
		t.Fatal(err)
	}
	if d.weight() > maxHeld || d.share(provider) > maxShare || d.order.Len() > maxDocuments || d.order.Len() != len(d.entries) {
		t.Fatalf("%s holds %d bytes of %d in %d documents", provider, d.share(provider), d.weight(), d.order.Len())
	}
}

func (d *documents) keeps(url string) bool { _, ok := d.entries[place{url: url}]; return ok }

// The attack: the operator of one provider changes its URLs without end. It drives out its
// own documents, and none of the others', in every state of the cache.
func TestCache_OneProviderDrivesOutNobodyElse_CWE770(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ others, size, hostile int }{
		"small documents, the count full":  {maxDocuments - 10, 100, 0},
		"large documents, the count free":  {40, maxShare/2 - 2*documentWeight, maxShare / 2},
		"large documents, the weight full": {130, maxShare/2 - 2*documentWeight, maxShare/2 - documentWeight},
	} {
		d := newDocuments(1 << 40)
		for i := range tc.others {
			d.keep(t, "honest-"+strconv.Itoa(i), "honest-"+strconv.Itoa(i), tc.size)
		}
		held := d.order.Len()
		for i := range 600 {
			d.keep(t, "hostile", "hostile-"+strconv.Itoa(i), tc.hostile)
		}
		left := 0
		for i := range tc.others {
			if d.keeps("honest-" + strconv.Itoa(i)) {
				left++
			}
		}
		// Once everything is full, the one who comes last takes at most its own share.
		if want := held - (maxShare/(tc.size+documentWeight) + 1); left != held && (d.weight() < maxHeld-maxShare || left < want) {
			t.Errorf("%s: %d of %d honest documents are left", name, left, held)
		}
	}
}

// A provider that holds little loses nothing to one that holds more.
func TestCache_TheHeaviestGivesWay_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	d.keep(t, "light", "light", 100) // the least recently used of all
	for i := range 2 * maxHeld / maxShare {
		d.keep(t, "heavy-"+strconv.Itoa(i), strconv.Itoa(i), maxShare-2*documentWeight)
	}
	if !d.keeps("light") {
		t.Error("the lightest provider gave way")
	}
	// The same by count: many small ones of one provider, and one of each other.
	d = newDocuments(1 << 40)
	for i := range maxDocuments - 1 {
		d.keep(t, "one-"+strconv.Itoa(i), "one-"+strconv.Itoa(i), maxShare/64)
	}
	for i := range 50 {
		d.keep(t, "many", "many-"+strconv.Itoa(i), 0)
	}
	if left := d.order.Len(); left != maxDocuments || !d.keeps("one-0") || !d.keeps("many-49") || d.keeps("many-48") {
		t.Errorf("%d documents, the oldest of the others left: %t", left, !d.keeps("one-0"))
	}
}

// A connection may name the URL of another provider. That one keeps the document when the
// first is over its share, and also after it was read again.
func TestCache_ASharedDocumentStaysForItsOtherUser_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	d.keep(t, "hostile", "shared", 100)
	d.keep(t, "honest", "shared", 100)
	at := place{url: "shared"}
	_, h := d.find(at)
	if doc, err := d.refetch(t.Context(), "hostile", at, h.doc, instant, padded(100)); err != nil || doc == nil {
		t.Fatalf("the hostile provider asks again: %v, %v", doc, err)
	}
	for i := range 400 {
		d.keep(t, "hostile", strconv.Itoa(i), maxShare/4)
	}
	if !d.keeps("shared") {
		t.Fatal("the document left with the share of the hostile provider")
	}
	if d.share("honest") != documentWeight+len("shared")+100 {
		t.Errorf("the honest provider holds %d bytes", d.share("honest"))
	}
	// Alone, it leaves with its one user.
	for i := range 400 {
		d.keep(t, "honest", "h"+strconv.Itoa(i), maxShare/4)
	}
	if d.keeps("shared") {
		t.Error("a document that nobody uses is held")
	}
}

// A document that another provider read counts for the one that uses it too, which makes
// room for it among its own.
func TestCache_AUsedDocumentCountsForItsUser_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	d.keep(t, "other", "theirs", maxShare/2)
	d.keep(t, "p", "first", maxShare/2)
	d.keep(t, "p", "theirs", maxShare/2)
	if d.keeps("first") || !d.keeps("theirs") || d.share("p") > maxShare {
		t.Errorf("the provider holds %d bytes, its first document is held: %t", d.share("p"), d.keeps("first"))
	}
}

// A document remembers eight providers. A ninth one uses it unprotected: it leaves with the
// shares of the other eight.
func TestCache_ADocumentRemembersEightProviders(t *testing.T) {
	t.Parallel()
	for users, stays := range map[int]bool{8: true, 9: false} {
		d := newDocuments(1 << 40)
		for i := range users {
			d.keep(t, strconv.Itoa(i), "shared", 100)
		}
		for i := range users - 1 {
			for j := range 5 {
				d.keep(t, strconv.Itoa(i), strconv.Itoa(i)+"-"+strconv.Itoa(j), maxShare/4)
			}
		}
		if d.keeps("shared") != stays {
			t.Errorf("all but the last of %d users went over their shares: the document is held %t, want %t", users, !stays, stays)
		}
	}
}

// Only so many users are remembered, so that one URL named by every connection holds no
// list of them all.
func TestCache_UsersOfADocumentAreBounded_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	for i := range 3 * maxUsers {
		for range 2 {
			d.keep(t, strconv.Itoa(i), "u", 1)
		}
	}
	_, h := d.find(place{url: "u"})
	if len(h.users) != maxUsers {
		t.Errorf("%d users, want %d", len(h.users), maxUsers)
	}
	// However many of them read it again, the first one that used it stays.
	for i := range 2 * maxUsers {
		if _, err := d.refetch(t.Context(), "new-"+strconv.Itoa(i), place{url: "u"}, h.doc, instant, padded(1)); err != nil {
			t.Fatal(err)
		}
		if _, h = d.find(place{url: "u"}); len(h.users) != maxUsers || h.users[0] != "0" {
			t.Fatalf("after refetch %d: %v", i+1, h.users)
		}
	}
}

// What is too old to be used is dropped by the next call for any document, within a
// minute, and by the next document that is stored. So are the floors, which hold a URL.
func TestCache_ExpiredEntriesLeave_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(refetchFloor)
	d.keep(t, "p", "old", 1)
	_, h := d.find(place{url: "old"})
	if _, err := d.refetch(t.Context(), "p", place{url: "old"}, h.doc, instant, padded(1)); err != nil {
		t.Fatal(err)
	}
	last := instant.Add(refetchFloor - 1)
	if _, err := d.get(t.Context(), "q", place{url: "other"}, last, padded(1)); err != nil {
		t.Fatal(err)
	}
	if !d.keeps("old") || len(d.floors) != 1 {
		t.Errorf("one instant early: kept %t, %d floors", d.keeps("old"), len(d.floors))
	}
	// A call that finds its own document is enough.
	d.swept = instant
	if _, err := d.get(t.Context(), "q", place{url: "other"}, instant.Add(refetchFloor), nil); err != nil {
		t.Fatal(err)
	}
	if d.keeps("old") || !d.keeps("other") || len(d.floors) != 0 {
		t.Errorf("too old: kept %t, the other %t, %d floors", d.keeps("old"), d.keeps("other"), len(d.floors))
	}
}

// A document over the share of a provider serves the call that read it and is not kept,
// nor is the older one of its place.
func TestCache_AHeavyDocumentIsUsedAndNotKept_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	at := place{url: "u"}
	full := maxShare - documentWeight - len(at.url)
	d.keep(t, "p", at.url, full)
	if _, h := d.find(at); h == nil || h.weight != maxShare {
		t.Fatal("a document of exactly the share is not kept")
	}
	_, h := d.find(at)
	d.keep(t, "q", "of q", 1)
	doc, err := d.refetch(t.Context(), "q", at, h.doc, instant, padded(full+1))
	if err != nil || doc == nil || len(doc.metadata.issuer) != full+1 {
		t.Fatalf("the heavy document: %v", err)
	}
	if d.keeps(at.url) || !d.keeps("of q") {
		t.Errorf("the heavy document is held: %t, the other one of its provider: %t", d.keeps(at.url), d.keeps("of q"))
	}
}

// The bound on all of them is reached and not passed: what comes to it exactly is held.
func TestCache_TotalIsReached(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	for i := range maxHeld / maxShare {
		url := strconv.Itoa(i)
		d.keep(t, url, url, maxShare-documentWeight-len(url))
	}
	if d.weight() != maxHeld || !d.keeps("0") {
		t.Errorf("%d of %d bytes are held, the first document: %t", d.weight(), maxHeld, d.keeps("0"))
	}
	d.keep(t, "one more", "u", 0)
	if d.keeps("0") {
		t.Error("the least recently used of the heaviest documents stayed")
	}
}

// The cache weighs a document by what is kept of it. A modulus written with leading zero
// octets, which RFC 7518 section 6.3.1.1 does not allow, is read into a number that keeps
// the padded length while its size stays that of the key: one provider had a thousand
// times its share held (CWE-770).
func TestCache_APaddedModulusIsNotKeptUnweighed_CWE770(t *testing.T) {
	t.Parallel()
	const padding = 1 << 16
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(append(make([]byte, padding), k.N.Bytes()...))
	keys, err := parseKeys([]byte(`{"keys":[{"kty":"RSA","use":"sig","n":"` + n + `","e":"AQAB"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	doc := &document{keys: keys}
	kept := 0
	for _, key := range doc.keys {
		if public, ok := key.public.(*rsa.PublicKey); ok { // a fix that passes the key over keeps nothing
			kept += cap(public.N.Bits()) * bits.UintSize / 8
		}
	}
	if weight := doc.weigh(place{kind: keysDocument, url: "https://idp.example.com/keys"}); kept > weight {
		t.Errorf("a document weighed %d bytes keeps %d bytes of modulus", weight, kept)
	}
}

// Every string a provider writes is weighed, and every key.
func TestCache_WeighsWhatItHolds(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a", 1000)
	at := place{url: "https://a.test"}
	empty := (&document{}).weigh(at)
	if empty != documentWeight+len(at.url) {
		t.Errorf("an empty document weighs %d", empty)
	}
	modulus := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 4095), E: 65537}
	for name, tc := range map[string]struct {
		doc  *document
		want int
	}{
		"issuer":        {&document{metadata: metadata{issuer: text}}, 1000},
		"authorization": {&document{metadata: metadata{authorization: text}}, 1000},
		"token":         {&document{metadata: metadata{token: text}}, 1000},
		"jwks":          {&document{metadata: metadata{jwks: text}}, 1000},
		"endSession":    {&document{metadata: metadata{endSession: text}}, 1000},
		"methods":       {&document{metadata: metadata{methods: []string{text, ""}}}, 1000 + 2*stringWeight},
		"kid":           {&document{keys: []signingKey{{id: text}}}, keyWeight + 1000},
		"alg":           {&document{keys: []signingKey{{alg: text}}}, keyWeight + 1000},
		"key issuer":    {&document{keys: []signingKey{{issuer: text}}}, keyWeight + 1000},
		"an RSA key":    {&document{keys: []signingKey{{public: modulus}}}, keyWeight + 512},
	} {
		if got := tc.doc.weigh(at) - empty; got != tc.want {
			t.Errorf("%s: %d bytes, want %d", name, got, tc.want)
		}
	}
}

// Many providers sign in at once: the bounds hold after each document is stored,
// whatever the order.
func TestCache_BoundsHoldUnderConcurrentSignIns_CWE770(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDocuments(1 << 40)
		for i := range 400 {
			provider := "p" + strconv.Itoa(i%200)
			go func() {
				if _, err := d.get(t.Context(), provider, place{url: strconv.Itoa(i)}, instant, padded(maxShare/2)); err != nil {
					t.Error(err)
				}
				d.mu.Lock()
				defer d.mu.Unlock()
				if d.weight() > maxHeld || d.share(provider) > maxShare {
					t.Errorf("%s holds %d of %d bytes", provider, d.share(provider), d.weight())
				}
			}()
			if i%7 == 0 {
				runtime.Gosched()
			}
		}
		synctest.Wait()
		if d.weight() < maxHeld-maxShare {
			t.Errorf("only %d bytes are held", d.weight())
		}
	})
}

// Whichever providers read whichever documents: the bounds hold after each, every document
// has a user, and one provider that holds less than any other keeps what it read last.
func FuzzDocuments_BoundsHold(f *testing.F) {
	f.Add([]byte{0, 1, 255, 1, 1, 9, 0, 2, 255})
	f.Add([]byte{3, 7, 0, 4, 7, 0, 3, 7, 250, 4, 8, 250})
	f.Fuzz(func(t *testing.T, steps []byte) {
		d := newDocuments(1 << 40)
		d.keep(t, "light", "light", 0)
		for len(steps) >= 3 {
			d.keep(t, "p"+strconv.Itoa(int(steps[0])), strconv.Itoa(int(steps[1])), int(steps[2])<<10)
			steps = steps[3:]
			for at := range d.entries {
				if _, h := d.find(at); len(h.users) == 0 || len(h.users) > maxUsers || h.weight != h.doc.weigh(at) {
					t.Fatalf("%v has %d users and the weight %d", at, len(h.users), h.weight)
				}
			}
		}
		if !d.keeps("light") {
			t.Fatal("the lightest provider lost its document")
		}
	})
}
