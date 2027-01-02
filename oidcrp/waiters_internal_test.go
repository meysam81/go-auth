package oidcrp

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

// The first of three callers that wait on one fetch gives up. The others get what the
// fetch read, or its fault, and the one that left gets a fault of its own.
func TestCache_FirstWaiterCancels(t *testing.T) {
	t.Parallel()
	down := errors.New("down")
	for name, fault := range map[string]error{"read": nil, "failed": down} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDocuments(1 << 40)
				release := make(chan struct{})
				fetches := 0
				fetch := func(ctx context.Context) (*document, error) {
					fetches++
					<-release
					if err := errors.Join(ctx.Err(), fault); err != nil {
						return nil, err
					}
					return &document{}, nil
				}
				first, cancel := context.WithCancel(t.Context())
				left, stayed := make(chan error, 1), make(chan error, 2)
				call := func(ctx context.Context, to chan error) {
					_, err := d.get(ctx, "p", place{url: "u"}, instant, fetch)
					to <- err
				}
				go call(first, left)
				synctest.Wait()
				go call(t.Context(), stayed)
				go call(t.Context(), stayed)
				synctest.Wait()
				cancel()
				if err := <-left; !errors.Is(err, context.Canceled) {
					t.Errorf("the one that left: %v", err)
				}
				close(release)
				for range 2 {
					if err := <-stayed; !errors.Is(err, fault) || (fault == nil && err != nil) {
						t.Errorf("one that stayed: %v", err)
					}
				}
				if fetches != 1 {
					t.Errorf("%d fetches", fetches)
				}
			})
		})
	}
}
