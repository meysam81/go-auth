package oidcrp

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

// Three sign-ins of two providers wait on one refetch that fails. None of them gets a
// verdict, nor does a later one whose floor is closed.
func TestCache_RefetchWaitersOfAFailedRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDocuments(1 << 40)
		at := place{kind: keysDocument, url: "u"}
		ok := func(context.Context) (*document, error) { return &document{}, nil }
		held, err := d.get(t.Context(), "p", at, instant, ok)
		if err != nil {
			t.Fatal(err)
		}
		down, release := errors.New("down"), make(chan struct{})
		failing := func(context.Context) (*document, error) {
			<-release
			return nil, down
		}
		got := make(chan error, 3)
		for _, provider := range []string{"p", "p", "q"} {
			go func() {
				doc, err := d.refetch(t.Context(), provider, at, held, instant, failing)
				if doc != nil {
					err = errors.New("a document with a failed read")
				}
				got <- err
			}()
		}
		synctest.Wait()
		close(release)
		for range 3 {
			if err := <-got; !errors.Is(err, down) {
				t.Errorf("a waiter: %v", err)
			}
		}
		// A provider that only joined may ask once itself; either way the answer is a fault.
		for _, provider := range []string{"p", "q", "p", "q"} {
			if doc, err := d.refetch(t.Context(), provider, at, held, instant, failing); doc != nil || err == nil {
				t.Errorf("after the failed read, %s: %v, %v", provider, doc, err)
			}
		}
		if _, err := d.refetch(t.Context(), "p", at, held, instant, failing); !errors.Is(err, errNotRead) {
			t.Errorf("behind a closed floor: %v", err)
		}
	})
}

// One URL named as metadata and as a key set is read twice and kept apart.
func TestCache_OneURLTwoKinds(t *testing.T) {
	t.Parallel()
	d := newDocuments(1 << 40)
	reads := 0
	fetch := func(context.Context) (*document, error) {
		reads++
		return &document{}, nil
	}
	a, err := d.get(t.Context(), "p", place{kind: metadataDocument, url: "u"}, instant, fetch)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.get(t.Context(), "p", place{kind: keysDocument, url: "u"}, instant, fetch)
	if err != nil || a == b || reads != 2 {
		t.Errorf("%d reads, same %t, %v", reads, a == b, err)
	}
}
