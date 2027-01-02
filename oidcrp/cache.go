package oidcrp

import (
	"container/list"
	"context"
	"crypto/rsa"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	maxDocuments = 1024
	// maxHeld bounds the memory of the documents, and maxShare what of it the documents
	// that one provider asked for may take: 128 keys of 4096 bits with ordinary ids are
	// 134 KiB. A document over that is used and not kept.
	maxHeld  = 16 << 20
	maxShare = 256 << 10
	// What a document and a key weigh beside their strings and the modulus: the maps, the
	// list and the structs.
	documentWeight = 1 << 10
	keyWeight      = 512
	stringWeight   = 16
	// maxUsers is how many providers a document remembers that asked for it.
	maxUsers     = 8
	refetchFloor = time.Minute
	// maxFloors bounds the memory of the floors, and maxOwnFloors what one provider may
	// take of them, so that one which names a new URL for its keys at every sign-in closes
	// the table to nobody but itself. Only a key set is asked for again before its age, so a
	// provider whose URL stays needs one floor in a minute; the others are for a URL that
	// moves. It takes maxFloors/maxOwnFloors providers, 1024, to fill the table, and they
	// keep it full for as long as they ask again each minute. A floor holds the id of a
	// provider and a URL of at most maxEndpoint bytes; nothing else bounds the bytes.
	maxFloors    = 4 * maxDocuments
	maxOwnFloors = 4
)

// document is what one URL held. What was read is never changed after it is stored, so
// its pointer names one fetch.
type document struct {
	metadata metadata
	keys     []signingKey
	fetched  time.Time
}

// weigh returns about how many bytes doc holds, read from at. Every string of it was
// written by the provider and has no length of its own.
func (doc *document) weigh(at place) int {
	m := &doc.metadata
	held := documentWeight + len(at.url)
	for _, s := range []string{m.issuer, m.authorization, m.token, m.jwks, m.endSession} {
		held += len(s)
	}
	for _, s := range m.methods {
		held += stringWeight + len(s)
	}
	for _, k := range doc.keys {
		held += keyWeight + len(k.id) + len(k.alg) + len(k.issuer)
		if public, ok := k.public.(*rsa.PublicKey); ok {
			held += public.Size()
		}
	}
	return held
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
//
// It is bounded by count and by weight. A document counts in full for each provider that
// asked for it, and a provider over its share loses its own least recently used ones: a
// document that another one uses stays for that one. When everything held is over a
// bound, the provider that holds the most of it gives way, so one that changes its URLs
// or its documents again and again drives out nobody who holds less.
type documents struct {
	ttl time.Duration

	mu       sync.Mutex
	entries  map[place]*list.Element // of *held
	order    *list.List              // the most recently used first
	inflight map[place]*fetching
	floors   map[floorKey]floor
	swept    time.Time // when what is too old was last dropped
}

type held struct {
	at     place
	doc    *document
	weight int
	users  []string // the providers that asked for it, at least one
	stale  bool     // the last request for the place failed
}

// join returns the users with provider among them, unless there are too many.
func (h *held) join(provider string) []string {
	if len(h.users) >= maxUsers || slices.Contains(h.users, provider) {
		return h.users
	}
	return append(h.users, provider)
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

// floor is the last time a provider asked again for a document.
type floor struct {
	asked time.Time
	// stale is that of held, for a document that is not held: the last request for the
	// place failed, whoever made it.
	stale bool
}

// errNotRead is why a key set that was read cannot answer for a key it lacks.
var errNotRead = errors.New("the key set could not be read again, and the next request is not due yet")

func newDocuments(ttl time.Duration) *documents {
	return &documents{
		ttl: ttl, entries: map[place]*list.Element{}, order: list.New(),
		inflight: map[place]*fetching{}, floors: map[floorKey]floor{},
	}
}

// apart is the distance of two instants. An age is a distance, so a clock that
// was ahead and was corrected keeps neither a withdrawn key nor a closed floor.
func apart(a, b time.Time) time.Duration { return a.Sub(b).Abs() }

// find returns the document at a place and its entry. The caller holds the lock.
func (d *documents) find(at place) (*list.Element, *held) {
	e, ok := d.entries[at]
	if !ok {
		return nil, nil
	}
	return e, e.Value.(*held) //nolint:errcheck,forcetypeassert // the list holds nothing else
}

// get returns the document at a place for a provider, fetched at most ttl from now.
func (d *documents) get(ctx context.Context, provider string, at place, now time.Time, fetch fetchDocument) (*document, error) {
	d.mu.Lock()
	d.expire(now, refetchFloor)
	if e, h := d.find(at); h != nil && apart(now, h.doc.fetched) < d.ttl {
		d.order.MoveToFront(e)
		if !slices.Contains(h.users, provider) {
			h.users = h.join(provider)
			d.fit(provider)
		}
		d.mu.Unlock()
		return h.doc, nil
	}
	f := d.start(ctx, provider, at, now, fetch)
	d.mu.Unlock()
	return f.wait(ctx)
}

// refetch returns a document other than tried, or nil when this provider may
// not ask again yet. Each pair of provider and place asks at most once a minute,
// a failed request included, so a connection that names the keys of another
// provider cannot spend what that provider needs. While the last request for the place
// failed, whoever made it, nobody knows what the provider publishes now: that is an
// error, beside the document when a newer one than tried is held. The caller may take
// what that one answers, and never what it lacks for a refusal. A request that was due
// and found no room for its floor is that error too: nobody asked.
func (d *documents) refetch(ctx context.Context, provider string, at place, tried *document, now time.Time, fetch fetchDocument) (*document, error) {
	d.mu.Lock()
	_, h := d.find(at)
	if h != nil && h.doc != tried {
		defer d.mu.Unlock()
		return h.doc, unread(h.stale) //nolint:nilnil // the document answers first, see above
	}
	key := floorKey{provider: provider, at: at}
	if d.inflight[at] == nil {
		switch d.spend(key, now) {
		case floorClosed:
			defer d.mu.Unlock()
			if h != nil {
				return nil, unread(h.stale)
			}
			return nil, unread(d.floors[key].stale)
		case floorNoRoom:
			defer d.mu.Unlock()
			return nil, unread(true)
		case floorOpened:
		}
	}
	f := d.start(ctx, provider, at, now, fetch)
	d.mu.Unlock()
	return f.wait(ctx)
}

// unread is the error of a place whose last request failed, or was due and not made.
func unread(stale bool) error {
	if !stale {
		return nil
	}
	return infra("read the signing keys", errNotRead)
}

// note keeps for every provider whether the last request for a place failed. A document
// that is stored after it starts anew. The caller holds the lock.
func (d *documents) note(at place, failed bool) {
	if _, h := d.find(at); h != nil {
		h.stale = failed
	}
	for key, last := range d.floors {
		if key.at == at {
			d.floors[key] = floor{asked: last.asked, stale: failed}
		}
	}
}

// spent is what became of a wish to ask again.
type spent uint8

const (
	floorNoRoom spent = iota // the request is due, and there is no room to note it
	floorClosed              // this provider asked for the place less than a minute ago
	floorOpened
)

// spend opens the floor of key once a minute, by the instants of the callers. A call whose
// now is a minute or more from the instant of a floor, such as a sign-in that has lasted
// that long, lifts that floor and opens its own, which the next call lifts again. The
// caller holds the lock.
func (d *documents) spend(key floorKey, now time.Time) spent {
	d.lift(now)
	if _, ok := d.floors[key]; ok {
		return floorClosed
	}
	own := 0
	for k := range d.floors {
		if k.provider == key.provider {
			own++
		}
	}
	if own >= maxOwnFloors || len(d.floors) >= maxFloors {
		return floorNoRoom
	}
	d.floors[key] = floor{asked: now}
	return floorOpened
}

// lift drops the floors that are a minute old: they hold nobody back, and take no room
// from a provider that needs one. The age is a distance. So a clock that steps back by less
// than a minute keeps a floor for up to two, one that steps back by less than two can keep
// it for up to three, and a now from before the floor by a minute or more drops it. The
// caller holds the lock.
func (d *documents) lift(now time.Time) {
	for k, last := range d.floors {
		if apart(now, last.asked) >= refetchFloor {
			delete(d.floors, k)
		}
	}
}

// expire drops the documents and the floors that are too old to be used, if every has
// passed since it last did. The caller holds the lock.
func (d *documents) expire(now time.Time, every time.Duration) {
	if apart(now, d.swept) < every {
		return
	}
	d.swept = now
	d.lift(now)
	for at := range d.entries {
		if e, h := d.find(at); apart(now, h.doc.fetched) >= d.ttl {
			d.drop(e)
		}
	}
}

// start joins the fetch under way or begins one. The fetch is detached from the
// context of the call that began it: a caller that gives up must not fail the
// others. The Timeout of the HTTP client ends it. The caller holds the lock.
func (d *documents) start(ctx context.Context, provider string, at place, now time.Time, fetch fetchDocument) *fetching {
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
		d.note(at, f.err != nil)
		if f.err == nil {
			f.doc.fetched = now
			d.hold(provider, at, f.doc)
		}
		close(f.done)
	}()
	return f
}

// hold stores doc for a provider in the place of an older one, and makes room for it. The
// caller holds the lock.
func (d *documents) hold(provider string, at place, doc *document) {
	d.expire(doc.fetched, 0)
	users := []string{provider}
	if e, h := d.find(at); h != nil {
		// It is the document of each of them still, and none is pushed out by others that
		// read it again.
		users = h.join(provider)
		d.drop(e)
	}
	weight := doc.weigh(at)
	if weight > maxShare {
		return
	}
	d.entries[at] = d.order.PushFront(&held{at: at, doc: doc, weight: weight, users: users})
	for _, user := range users {
		d.fit(user)
	}
	for more := true; more && d.order.Len() > maxDocuments; {
		more = d.release(d.most(func(l load) int { return l.count }))
	}
	for more := true; more && d.weight() > maxHeld; {
		more = d.release(d.most(func(l load) int { return l.weight }))
	}
}

// load is what the documents a provider asked for come to.
type load struct{ count, weight int }

func (d *documents) loads() map[string]load {
	out := make(map[string]load)
	for at := range d.entries {
		_, h := d.find(at)
		for _, user := range h.users {
			l := out[user]
			out[user] = load{count: l.count + 1, weight: l.weight + h.weight}
		}
	}
	return out
}

// weight is what all documents weigh, each of them once.
func (d *documents) weight() int {
	sum := 0
	for at := range d.entries {
		_, h := d.find(at)
		sum += h.weight
	}
	return sum
}

// share is what the documents of one provider weigh.
func (d *documents) share(provider string) int {
	sum := 0
	for at := range d.entries {
		if _, h := d.find(at); slices.Contains(h.users, provider) {
			sum += h.weight
		}
	}
	return sum
}

// most returns the provider that holds the most by a measure. Of several it is the one
// whose document was used the longest ago.
func (d *documents) most(by func(load) int) string {
	loads, found, most := d.loads(), "", -1
	for e := d.order.Back(); e != nil; e = e.Prev() {
		for _, user := range e.Value.(*held).users { //nolint:errcheck,forcetypeassert // the list holds nothing else
			if n := by(loads[user]); n > most {
				found, most = user, n
			}
		}
	}
	return found
}

// fit takes documents from a provider until those it has left are within its share.
func (d *documents) fit(provider string) {
	for more := true; more && d.share(provider) > maxShare; {
		more = d.release(provider)
	}
}

// release takes the least recently used document from a provider, and reports false when
// it has none. The document leaves when no other provider has asked for it.
func (d *documents) release(provider string) bool {
	for e := d.order.Back(); e != nil; e = e.Prev() {
		h := e.Value.(*held) //nolint:errcheck,forcetypeassert // the list holds nothing else
		if i := slices.Index(h.users, provider); i >= 0 {
			if h.users = slices.Delete(h.users, i, i+1); len(h.users) == 0 {
				d.drop(e)
			}
			return true
		}
	}
	return false
}

func (d *documents) drop(e *list.Element) {
	delete(d.entries, d.order.Remove(e).(*held).at) //nolint:errcheck,forcetypeassert // the list holds nothing else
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
