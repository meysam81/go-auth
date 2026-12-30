package oidcrp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/audit"
)

var errDown = errors.New("the key endpoint is down")

// serves is a fetch that answers doc, and fails without one.
func serves(doc *document) fetchDocument {
	return func(context.Context) (*document, error) {
		if doc == nil {
			return nil, errDown
		}
		return doc, nil
	}
}

// Between the moment a sign-in takes the key set and the moment it asks for another one,
// a second connection reads a newer set and the request of a third fails. The newer set is
// what the sign-in gets, and nobody knows whether it is still the published one: a key it
// lacks is an outage and no forged signature (CWE-755). What the newer set can answer, it
// does. The others run inside the wait of the sign-in for its first set.
func TestSigned_ANewerSetBesideAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}
	public, private := key()
	other, _ := key()
	named := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "new")
	p := Provider{ID: "p", Issuer: "https://a.test", Algorithms: []string{algEdDSA}}
	at := place{kind: keysDocument, url: "https://a.test/keys"}
	for name, tc := range map[string]struct {
		newer   signingKey
		options *jose.SignerOptions
		fails   bool // the request of the third connection
		want    string
	}{
		"the newer set lacks the key":                        {signingKey{id: "old", public: other}, named, true, "outage"},
		"the newer set verifies no token without a kid":      {signingKey{id: "old", public: other}, nil, true, "outage"},
		"the newer set has the key":                          {signingKey{id: "new", public: public}, named, true, "accepted"},
		"the newer set has the key of a token without a kid": {signingKey{id: "new", public: public}, nil, true, "accepted"},
		"the newer set has another key of that id":           {signingKey{id: "new", public: other}, named, true, "refused"},
		"the third request succeeds":                         {signingKey{id: "old", public: other}, named, false, "refused"},
	} {
		c := &Client{documents: newDocuments(time.Hour)}
		d := c.documents
		ended := make(chan struct{})
		close(ended)
		first := &document{keys: []signingKey{{id: "old", public: other}}, fetched: instant}
		d.inflight[at] = &fetching{done: ended, doc: first}
		newer := &document{keys: []signingKey{tc.newer}}
		waits := 0
		others := func() {
			waits++
			delete(d.inflight, at)
			if doc, err := d.refetch(t.Context(), "second", at, first, instant, serves(newer)); err != nil || doc != newer {
				t.Errorf("%s: the second connection: %v, %v", name, doc, err)
			}
			last := serves(nil)
			if !tc.fails {
				last = serves(&document{keys: newer.keys})
			}
			if _, err := d.refetch(t.Context(), "third", at, newer, instant, last); (err != nil) != tc.fails {
				t.Errorf("%s: the third connection: %v", name, err)
			}
		}
		raw := signJOSE(t, algEdDSA, private, `{"iss":"https://a.test"}`, tc.options)
		payload, err := c.signed(waiting{t.Context(), others}, p, metadata{jwks: at.url}, raw, instant)
		if waits != 1 {
			t.Fatalf("%s: the others ran %d times, want once", name, waits)
		}
		switch tc.want {
		case "accepted":
			if payload == nil || err != nil {
				t.Errorf("%s: %q, %v", name, payload, err)
			}
		case "refused":
			if payload != nil || reasonOf(t, err) != audit.ReasonSignature {
				t.Errorf("%s: %q, %v", name, payload, err)
			}
		default:
			var no *refusal
			if payload != nil || !errors.Is(err, errNotRead) || errors.As(err, &no) {
				t.Errorf("%s: %q, %v, want an outage", name, payload, err)
			}
		}
	}
}

// A key set over the share of its provider is read for every sign-in and never held, so
// no entry of the cache can say that a later request failed.
func TestCache_AnOutageOfASetThatIsNotHeld_CWE755(t *testing.T) {
	t.Parallel()
	d := newDocuments(time.Hour)
	at := place{kind: keysDocument, url: "u"}
	take := func(provider string) *document {
		t.Helper()
		doc, err := d.get(t.Context(), provider, at, instant, padded(maxShare))
		if _, h := d.find(at); err != nil || h != nil {
			t.Fatalf("the set is held: %t, %v", h != nil, err)
		}
		return doc
	}
	ask := func(provider string, tried *document, fetch fetchDocument) (*document, error) {
		return d.refetch(t.Context(), provider, at, tried, instant, fetch)
	}
	if doc, err := ask("a", take("a"), padded(maxShare)); doc == nil || err != nil {
		t.Fatalf("the first request: %v", err)
	}
	tried := take("a")
	if doc, err := ask("a", tried, serves(nil)); doc != nil || err != nil {
		t.Errorf("the floor is closed and every request succeeded: %v", err)
	}
	if _, err := ask("b", take("b"), serves(nil)); !errors.Is(err, errDown) {
		t.Fatalf("the request that fails: %v", err)
	}
	if doc, err := ask("a", tried, serves(nil)); doc != nil || !errors.Is(err, errNotRead) {
		t.Errorf("after the request of another connection failed: %v", err)
	}
	// Reading the other kind of document at that URL says nothing about the set.
	discovery := place{url: at.url}
	if _, err := d.get(t.Context(), "b", discovery, instant, serves(&document{})); err != nil {
		t.Fatal(err)
	}
	if doc, err := ask("a", tried, serves(nil)); doc != nil || !errors.Is(err, errNotRead) {
		t.Errorf("after another document was read: %v", err)
	}
	if doc, err := ask("a", take("a"), serves(nil)); doc != nil || err != nil {
		t.Errorf("after a set was read again: %v", err)
	}
	// With no room for one more floor nobody has noted what became of the last request.
	for i := range maxFloors {
		d.spend(floorKey{provider: strconv.Itoa(i)}, instant)
	}
	if doc, err := ask("new", tried, serves(nil)); doc != nil || !errors.Is(err, errNotRead) {
		t.Errorf("without a floor of its own: %v", err)
	}
}

// Whatever the order in which four sign-ins of three connections take a key set and ask
// for another one, whichever requests fail, and whether the set is held or too heavy: an
// answer that lets a token be refused is given exactly when the last request succeeded.
func FuzzDocuments_AnOutageIsNoRefusal(f *testing.F) {
	const refetches, fails, heavy = 1 << 4, 1 << 5, 1 << 6
	f.Add([]byte{0, 1 | refetches, 2 | refetches | fails, 0 | refetches})
	f.Add([]byte{heavy, heavy | refetches, 1 | heavy, 1 | refetches | fails, 0 | refetches})
	f.Add([]byte{0, 0 | refetches, 0, 1 | fails | 3<<2, 0 | refetches})
	f.Fuzz(func(t *testing.T, steps []byte) {
		d := newDocuments(2 * time.Minute)
		at := place{kind: keysDocument, url: "u"}
		var tried [4]*document
		now, down := instant, false
		for i, step := range steps {
			slot := step & 3
			now = now.Add([...]time.Duration{0, time.Second, 30 * time.Second, 2 * time.Minute}[step>>2&3])
			provider := strconv.Itoa(int(slot) % 3)
			fetch := func(context.Context) (*document, error) {
				if down = step&fails != 0; down {
					return nil, errDown
				}
				doc := &document{}
				if step&heavy != 0 {
					doc.metadata.issuer = string(make([]byte, maxShare))
				}
				return doc, nil
			}
			if step&refetches == 0 || tried[slot] == nil {
				if doc, err := d.get(t.Context(), provider, at, now, fetch); err == nil {
					tried[slot] = doc
				}
				continue
			}
			doc, err := d.refetch(t.Context(), provider, at, tried[slot], now, fetch)
			if (err != nil) != down {
				t.Fatalf("step %d: document %t, error %v, the last request failed: %t", i, doc != nil, err, down)
			}
		}
	})
}
