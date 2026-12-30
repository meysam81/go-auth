package oidcrp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

var instant = time.Unix(2246936767, 0)

// counted is a fetch that counts and answers after d.
func counted(n *int, d time.Duration, err error) fetchDocument {
	return func(context.Context) (*document, error) {
		*n++
		time.Sleep(d) // on the clock of the bubble
		if err != nil {
			return nil, err
		}
		return &document{metadata: metadata{issuer: strconv.Itoa(*n)}}, nil
	}
}

func TestCache_ConcurrentFetchesJoined(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, n := newDocuments(time.Hour), 0
		got := make(chan *document, 32)
		for range 32 {
			go func() {
				doc, err := d.get(t.Context(), "p", place{url: "u"}, instant, counted(&n, time.Second, nil))
				if err != nil {
					t.Error(err)
				}
				got <- doc
			}()
		}
		first := <-got
		for range 31 {
			if <-got != first {
				t.Error("two callers got two documents")
			}
		}
		if n != 1 || len(d.inflight) != 0 {
			t.Errorf("%d fetches, %d left in flight", n, len(d.inflight))
		}
	})
}

// A caller that hangs up fails its own call and no other.
func TestCache_FirstCallerCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, n := newDocuments(time.Hour), 0
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan error, 1)
		detached := func(ctx context.Context) (*document, error) {
			doc, err := counted(&n, time.Second, nil)(ctx)
			if err != nil || ctx.Err() != nil {
				return nil, errors.Join(err, ctx.Err())
			}
			return doc, nil
		}
		go func() { _, err := d.get(ctx, "p", place{url: "u"}, instant, detached); first <- err }()
		synctest.Wait()
		go func() { _, err := d.get(t.Context(), "p", place{url: "u"}, instant, detached); second <- err }()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("the caller that hung up: %v", err)
		}
		if err := <-second; err != nil || n != 1 {
			t.Errorf("the other caller: %v after %d fetches", err, n)
		}
	})
}

func TestCache_FailureNotCached(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, n := newDocuments(time.Hour), 0
		fault := errors.New("no answer")
		if doc, err := d.get(t.Context(), "p", place{url: "u"}, instant, counted(&n, 0, fault)); !errors.Is(err, fault) || doc != nil {
			t.Errorf("a failed fetch: %v, %v", doc, err)
		}
		if _, err := d.get(t.Context(), "p", place{url: "u"}, instant, counted(&n, 0, nil)); err != nil || n != 2 {
			t.Errorf("after it: %v, %d fetches", err, n)
		}
		// A failed refetch keeps the document that is held.
		tried, err := d.get(t.Context(), "p", place{url: "u"}, instant, counted(&n, 0, nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = d.refetch(t.Context(), "p", place{url: "u"}, tried, instant, counted(&n, 0, fault)); !errors.Is(err, fault) {
			t.Errorf("a failed refetch: %v", err)
		}
		if held, err := d.get(t.Context(), "p", place{url: "u"}, instant, counted(&n, 0, nil)); err != nil || held != tried {
			t.Errorf("after a failed refetch: %v, %v", held, err)
		}
	})
}

func TestCache_LeastRecentlyUsedLeaves(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, n := newDocuments(time.Hour), 0
		get := func(url string) {
			if _, err := d.get(t.Context(), "of "+url, place{url: url}, instant, counted(&n, 0, nil)); err != nil {
				t.Fatal(err)
			}
		}
		for i := range maxDocuments {
			get(strconv.Itoa(i))
		}
		get("0") // used, so 1 is the oldest
		if n != maxDocuments {
			t.Fatalf("%d fetches for %d documents", n, maxDocuments)
		}
		get("new")
		if d.order.Len() != maxDocuments || len(d.entries) != maxDocuments {
			t.Errorf("%d and %d documents are held", d.order.Len(), len(d.entries))
		}
		n = 0
		get("0")
		if n != 0 {
			t.Error("a document in use left")
		}
		get("1")
		if n != 1 {
			t.Error("the least recently used document stayed")
		}
		// One URL as two kinds of document is two entries.
		if _, err := d.get(t.Context(), "p", place{kind: keysDocument, url: "1"}, instant, counted(&n, 0, nil)); err != nil || n != 2 {
			t.Errorf("a key set is read from a discovery document: %v, %d fetches", err, n)
		}
	})
}

func TestCache_AgeIsADistance(t *testing.T) {
	t.Parallel()
	for age, again := range map[time.Duration]bool{
		0: false, time.Hour - 1: false, time.Hour: true, 1 - time.Hour: false, -time.Hour: true, -365 * 24 * time.Hour: true,
	} {
		d, n := newDocuments(time.Hour), 0
		for _, now := range []time.Time{instant, instant.Add(age)} {
			if _, err := d.get(t.Context(), "p", place{url: "u"}, now, counted(&n, 0, nil)); err != nil {
				t.Fatal(err)
			}
		}
		if (n == 2) != again {
			t.Errorf("%v after the fetch: %d fetches", age, n)
		}
		if again && !d.entries[place{url: "u"}].Value.(*held).doc.fetched.Equal(instant.Add(age)) { //nolint:errcheck,forcetypeassert // the list holds nothing else
			t.Errorf("%v: the new document has the age of the old one", age)
		}
	}
}

func TestCache_RefetchFloor(t *testing.T) {
	t.Parallel()
	d, n := newDocuments(time.Hour), 0
	at := place{kind: keysDocument, url: "u"}
	ask := func(provider string, tried *document, now time.Time) *document {
		t.Helper()
		doc, err := d.refetch(t.Context(), provider, at, tried, now, counted(&n, 0, nil))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	tried, err := d.get(t.Context(), "p", at, instant, counted(&n, 0, nil))
	if err != nil {
		t.Fatal(err)
	}
	next := ask("a", tried, instant)
	if next == nil || next == tried || n != 2 {
		t.Fatalf("the first refetch: %v after %d fetches", next, n)
	}
	// A caller that tried the old document gets the new one without a fetch.
	if again := ask("a", tried, instant); again != next || n != 2 {
		t.Errorf("a caller with the old document: %v, %d fetches", again, n)
	}
	for _, d := range []time.Duration{0, time.Minute - 1, 1 - time.Minute} {
		if got := ask("a", next, instant.Add(d)); got != nil || n != 2 {
			t.Errorf("%v later: %v, %d fetches", d, got, n)
		}
	}
	other := ask("b", next, instant)
	if other == nil || n != 3 {
		t.Errorf("another provider is held to the floor of the first: %d fetches", n)
	}
	if got := ask("a", other, instant.Add(time.Minute)); got == nil || n != 4 {
		t.Errorf("a minute later: %v, %d fetches", got, n)
	}
}

// The floors are bounded, and at the bound nothing is refetched early.
func TestCache_FloorsAreBounded(t *testing.T) {
	t.Parallel()
	d := newDocuments(time.Hour)
	for i := range maxFloors {
		if !d.spend(floorKey{provider: fmt.Sprint(i)}, instant) {
			t.Fatalf("floor %d is closed", i)
		}
	}
	if d.spend(floorKey{provider: "new"}, instant.Add(time.Minute-1)) || len(d.floors) != maxFloors {
		t.Errorf("past the bound: %d floors", len(d.floors))
	}
	if !d.spend(floorKey{provider: "new"}, instant.Add(time.Minute)) || len(d.floors) != 1 {
		t.Errorf("old floors stay: %d", len(d.floors))
	}
}

// A refetch joins a fetch under way and spends no floor for it.
func TestCache_RefetchJoins(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, n := newDocuments(time.Hour), 0
		at := place{url: "u"}
		tried, err := d.get(t.Context(), "p", at, instant, counted(&n, 0, nil))
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan *document, 2)
		for _, provider := range []string{"a", "b"} {
			go func() {
				doc, err := d.refetch(t.Context(), provider, at, tried, instant, counted(&n, time.Second, nil))
				if err != nil {
					t.Error(err)
				}
				got <- doc
			}()
			synctest.Wait()
		}
		if a, b := <-got, <-got; a != b || a == nil || n != 2 || len(d.floors) != 1 {
			t.Errorf("two refetches at once: same %v, %d fetches, %d floors", a == b, n, len(d.floors))
		}
	})
}

// The bound on the held documents is a bound on URLs: a document read again takes the
// place of the older one and no second one.
func TestCache_ReadAgainTakesOnePlace(t *testing.T) {
	t.Parallel()
	d := newDocuments(time.Minute)
	at := place{kind: keysDocument, url: "https://issuer.test/keys"}
	for range 3 {
		d.hold("p", at, &document{fetched: instant})
	}
	if d.order.Len() != 1 || len(d.entries) != 1 {
		t.Errorf("%d documents in the order, %d by place, want 1 and 1", d.order.Len(), len(d.entries))
	}
}
