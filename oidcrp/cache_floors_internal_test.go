package oidcrp

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/audit"
)

// fillFloors leaves no room for one more floor: each of as many providers as it takes asked
// for all the key sets it may. The last floor goes through spend, the others are written.
func (d *documents) fillFloors(t testing.TB, now time.Time) {
	t.Helper()
	key := func(i int) floorKey {
		return floorKey{provider: "other-" + strconv.Itoa(i/maxOwnFloors), at: place{kind: keysDocument, url: strconv.Itoa(i)}}
	}
	for i := range maxFloors - 1 {
		d.floors[key(i)] = floor{asked: now}
	}
	if got := d.spend(key(maxFloors-1), now); got != floorOpened || len(d.floors) != maxFloors {
		t.Fatalf("the last floor: %d, %d floors", got, len(d.floors))
	}
}

// One provider names a new URL for its keys at every sign-in. It may ask for so many of
// them in a minute and no more, and another provider, which never asked again, still gets
// the keys that it has just rotated to (CWE-770).
func TestCache_OneProviderClosesTheFloorsToNobodyElse_CWE770(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	at := place{kind: keysDocument, url: "honest"}
	held, err := d.get(t.Context(), "honest", at, instant, serves(&document{}))
	if err != nil {
		t.Fatal(err)
	}
	over := 0
	for i := range maxFloors {
		moved := place{kind: keysDocument, url: strconv.Itoa(i)}
		again, askErr := d.refetch(t.Context(), "hostile", moved, held, instant, serves(&document{}))
		if i < maxOwnFloors && (again == nil || askErr != nil) {
			t.Fatalf("request %d, within the share: %v", i+1, askErr)
		}
		if i >= maxOwnFloors && (again != nil || !errors.Is(askErr, errNotRead)) {
			over++
		}
	}
	if over != 0 {
		t.Errorf("%d requests over the share were made or refused, want an outage for each", over)
	}
	rotated := &document{}
	if doc, askErr := d.refetch(t.Context(), "honest", at, held, instant, serves(rotated)); doc != rotated || askErr != nil {
		t.Errorf("a provider that never asked again: the new set %t, %v; %d floors", doc == rotated, askErr, len(d.floors))
	}
	// A minute after its last request the other one may ask again too.
	moved := place{kind: keysDocument, url: "moved"}
	if doc, askErr := d.refetch(t.Context(), "hostile", moved, held, instant.Add(refetchFloor), serves(rotated)); doc != rotated || askErr != nil {
		t.Errorf("a minute later: the new set %t, %v", doc == rotated, askErr)
	}
}

// A key set is due to be read again and there is no room to note the request, because the
// table is full or the provider is over its share. Nobody asked what the provider publishes
// now, so a token whose key the held set lacks is an outage and no forged signature
// (CWE-755): the refusal is what the "signature" event is recorded from.
func TestSigned_NoRoomForAFloorIsNoRefusal_CWE755(t *testing.T) {
	t.Parallel()
	held, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, rotated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{ID: "p", Issuer: "https://a.test", Algorithms: []string{algEdDSA}}
	at := place{kind: keysDocument, url: "https://a.test/keys"}
	signed := map[string]string{
		"with a kid":    signJOSE(t, algEdDSA, rotated, `{"iss":"https://a.test"}`, (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "new")),
		"without a kid": signJOSE(t, algEdDSA, rotated, `{"iss":"https://a.test"}`, nil),
	}
	for name, tc := range map[string]struct {
		fill    func(d *documents)
		refused bool
	}{
		"a full table": {func(d *documents) { d.fillFloors(t, instant) }, false},
		"a provider over its share": {func(d *documents) {
			for i := range maxOwnFloors {
				d.spend(floorKey{provider: p.ID, at: place{kind: keysDocument, url: strconv.Itoa(i)}}, instant)
			}
		}, false},
		// The set was read again less than a minute ago, and that is what is judged.
		"a closed floor": {func(d *documents) { d.spend(floorKey{provider: p.ID, at: at}, instant) }, true},
	} {
		for which, raw := range signed {
			c := &Client{documents: newDocuments(time.Hour)}
			c.documents.hold(p.ID, at, &document{keys: []signingKey{{id: "old", public: held}}, fetched: instant})
			tc.fill(c.documents)
			payload, err := c.signed(t.Context(), p, metadata{jwks: at.url}, raw, instant)
			if tc.refused {
				if payload != nil || reasonOf(t, err) != audit.ReasonSignature {
					t.Errorf("%s, %s: %v, want the refusal", name, which, err)
				}
				continue
			}
			var no *refusal
			if payload != nil || !errors.Is(err, errNotRead) || errors.As(err, &no) || errors.Is(err, ErrInvalidCallback) {
				t.Errorf("%s, %s: %v, want an outage", name, which, err)
			}
		}
	}
}

// The same for a set that is too heavy to be held.
func TestCache_NoRoomForTheFloorOfASetThatIsNotHeld_CWE755(t *testing.T) {
	t.Parallel()
	d := newDocuments(time.Hour)
	d.fillFloors(t, instant)
	at := place{kind: keysDocument, url: "u"}
	if doc, err := d.refetch(t.Context(), "new", at, &document{}, instant, serves(&document{})); doc != nil || !errors.Is(err, errNotRead) {
		t.Errorf("a set %t, %v, want an outage", doc != nil, err)
	}
}

// A floor holds back for a minute, whichever way the clock went. Past it the floor takes no
// room: neither in the table nor in the share of its provider.
func TestCache_AnOldFloorTakesNoRoom(t *testing.T) {
	t.Parallel()
	next := floorKey{at: place{kind: keysDocument, url: "next"}}
	for name, tc := range map[string]struct {
		fill     func(d *documents)
		provider string
	}{
		"the table": {func(d *documents) { d.fillFloors(t, instant) }, "new"},
		"the share": {func(d *documents) {
			for i := range maxOwnFloors {
				d.spend(floorKey{provider: "p", at: place{kind: keysDocument, url: strconv.Itoa(i)}}, instant)
			}
		}, "p"},
	} {
		for after, want := range map[time.Duration]spent{
			0: floorNoRoom, refetchFloor - 1: floorNoRoom, 1 - refetchFloor: floorNoRoom, refetchFloor: floorOpened, -refetchFloor: floorOpened,
		} {
			d := newDocuments(time.Hour)
			tc.fill(d)
			full := len(d.floors)
			key := next
			key.provider = tc.provider
			if got := d.spend(key, instant.Add(after)); got != want {
				t.Errorf("%s, %v after it was filled: %d, want %d", name, after, got, want)
			}
			if want == floorNoRoom && len(d.floors) != full {
				t.Errorf("%s, %v after it was filled: %d floors, want %d", name, after, len(d.floors), full)
			}
		}
	}
}
