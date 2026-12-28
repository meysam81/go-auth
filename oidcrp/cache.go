package oidcrp

import (
	"container/list"
	"context"
	"sync"
	"time"
)

const (
	maxDocuments = 1024
	refetchFloor = time.Minute
	// maxFloors bounds the memory of the floor. Past it nothing is refetched early
	// until an entry is a minute old.
	maxFloors = 4 * maxDocuments
)

// document is what one URL held. It is never changed after it is stored, so its
// pointer names one fetch.
type document struct {
	metadata metadata
	keys     []signingKey
	fetched  time.Time
}

type documentKind uint8

const (
	metadataDocument documentKind = iota
	keysDocument
)

// place is where a document came from. The kind is part of it: one URL named as
// both documents never lends the reading of one to the other.
type place struct {
	kind documentKind
	url  string
}

type fetchDocument func(context.Context) (*document, error)

// documents caches what was read, never the body. The now of the caller ages it.
type documents struct {
	ttl time.Duration

	mu       sync.Mutex
	entries  map[place]*list.Element // of *held
	order    *list.List              // the most recently used first
	inflight map[place]*fetching
	floors   map[floorKey]time.Time
}

type held struct {
	at  place
	doc *document
}

type fetching struct {
	done chan struct{}
	doc  *document
	err  error
}

type floorKey struct {
	provider string
	at       place
}

func newDocuments(ttl time.Duration) *documents {
	return &documents{
		ttl: ttl, entries: map[place]*list.Element{}, order: list.New(),
		inflight: map[place]*fetching{}, floors: map[floorKey]time.Time{},
	}
}

// apart is the distance of two instants. An age is a distance, so a clock that
// was ahead and was corrected keeps neither a withdrawn key nor a closed floor.
func apart(a, b time.Time) time.Duration { return a.Sub(b).Abs() }

// get returns the document at a place, fetched at most ttl from now.
func (d *documents) get(ctx context.Context, at place, now time.Time, fetch fetchDocument) (*document, error) {
	d.mu.Lock()
	if e, ok := d.entries[at]; ok {
		if doc := e.Value.(*held).doc; apart(now, doc.fetched) < d.ttl { //nolint:errcheck,forcetypeassert // the list holds nothing else
			d.order.MoveToFront(e)
			d.mu.Unlock()
			return doc, nil
		}
	}
	f := d.start(ctx, at, now, fetch)
	d.mu.Unlock()
	return f.wait(ctx)
}

// refetch returns a document other than tried, or nil when this provider may
// not ask again yet. Each pair of provider and place asks at most once a minute,
// a failed request included, so a connection that names the keys of another
// provider cannot spend what that provider needs.
func (d *documents) refetch(ctx context.Context, provider string, at place, tried *document, now time.Time, fetch fetchDocument) (*document, error) {
	d.mu.Lock()
	if e, ok := d.entries[at]; ok {
		if doc := e.Value.(*held).doc; doc != tried { //nolint:errcheck,forcetypeassert // the list holds nothing else
			d.mu.Unlock()
			return doc, nil
		}
	}
	if d.inflight[at] == nil && !d.spend(floorKey{provider: provider, at: at}, now) {
		d.mu.Unlock()
		return nil, nil //nolint:nilnil // no document and no fault: the floor is closed
	}
	f := d.start(ctx, at, now, fetch)
	d.mu.Unlock()
	return f.wait(ctx)
}

// spend opens the floor of key once a minute. The caller holds the lock.
func (d *documents) spend(key floorKey, now time.Time) bool {
	if last, ok := d.floors[key]; ok && apart(now, last) < refetchFloor {
		return false
	}
	if len(d.floors) >= maxFloors {
		for k, last := range d.floors {
			if apart(now, last) >= refetchFloor {
				delete(d.floors, k)
			}
		}
		if len(d.floors) >= maxFloors {
			return false
		}
	}
	d.floors[key] = now
	return true
}

// start joins the fetch under way or begins one. The fetch is detached from the
// context of the call that began it: a caller that gives up must not fail the
// others. The Timeout of the HTTP client ends it. The caller holds the lock.
func (d *documents) start(ctx context.Context, at place, now time.Time, fetch fetchDocument) *fetching {
	if f := d.inflight[at]; f != nil {
		return f
	}
	f := &fetching{done: make(chan struct{})}
	d.inflight[at] = f
	go func() {
		f.doc, f.err = fetch(context.WithoutCancel(ctx))
		d.mu.Lock()
		defer d.mu.Unlock()
		delete(d.inflight, at)
		if f.err == nil {
			f.doc.fetched = now
			d.hold(at, f.doc)
		}
		close(f.done)
	}()
	return f
}

// hold stores doc; the least recently used leaves first. The caller holds the lock.
func (d *documents) hold(at place, doc *document) {
	if e, ok := d.entries[at]; ok {
		e.Value = &held{at: at, doc: doc}
		d.order.MoveToFront(e)
		return
	}
	if d.order.Len() == maxDocuments {
		oldest := d.order.Back()
		delete(d.entries, d.order.Remove(oldest).(*held).at) //nolint:errcheck,forcetypeassert // the list holds nothing else
	}
	d.entries[at] = d.order.PushFront(&held{at: at, doc: doc})
}

func (f *fetching) wait(ctx context.Context) (*document, error) {
	select {
	case <-f.done:
		if f.err != nil {
			return nil, f.err
		}
		return f.doc, nil
	case <-ctx.Done():
		return nil, infra("wait for a document of the provider", ctx.Err())
	}
}
