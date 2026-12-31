package sqltest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// The middlewares of httpmw against real databases: every fault of the store is an outage
// and no refusal, and a session that ends between the check of an access token and the read
// of its family is refused.

func liveSQL(t *testing.T, d db) (liveStore, func()) {
	t.Helper()
	p := d.migrated(t, options{conns: 8})
	s, err := sqlstore.NewSessionStore(p.handle(t))
	if err != nil {
		t.Fatal(err)
	}
	return s, func() { _ = p.Close() } //nolint:errcheck // the test wants it gone
}

func TestAccessLive_Faults(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { st, done := liveSQL(t, d); liveFaults(t, st, done) })
}

func TestAccessLive_HeldBetweenVerifyAndFamily(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { st, _ := liveSQL(t, d); heldRevocation(t, st) })
}

func TestAccessLive_IdleAgreement(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { st, _ := liveSQL(t, d); idleAgreement(t, st) })
}

func TestAccessLive_MarkLostAndRegained(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { st, _ := liveSQL(t, d); markLost(t, st) })
}

func TestAccessLive_HalfRollout(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { st, _ := liveSQL(t, d); halfRollout(t, st) })
}

// liveStore is what a store does that the tests wrap.
type liveStore interface {
	session.RotatingStore
	session.Toucher
	session.Purger
}

// refusedEvents counts the audit events of a refusal.
type refusedEvents struct{ n atomic.Int64 }

func (r *refusedEvents) Log(_ context.Context, e audit.Event) error {
	if _, ok := e.(audit.SessionRefused); ok {
		r.n.Add(1)
	}
	return nil
}

// accounts is the application's credential table.
type accounts struct {
	mu    sync.Mutex
	state map[string]amr.CredentialState
	hook  func(ctx context.Context) error // runs before a read
}

func (a *accounts) CredentialState(ctx context.Context, subject string) (amr.CredentialState, error) {
	a.mu.Lock()
	hook := a.hook
	a.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return amr.CredentialState{}, err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.state[subject]; ok {
		return s, nil
	}
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

func (a *accounts) set(subject string, s amr.CredentialState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		a.state = map[string]amr.CredentialState{}
	}
	a.state[subject] = s
}

func (a *accounts) on(hook func(ctx context.Context) error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hook = hook
}

type rig struct {
	t      *testing.T
	st     liveStore
	cr     *accounts
	log    *refusedEvents
	m      *session.Manager
	ring   *keyring.Ring
	issuer *jwtx.Issuer[struct{}]
	verify *jwtx.Verifier[struct{}]
	now    atomic.Int64
	// stores runs between jwtx.Verify and the family read.
	stores atomic.Pointer[func() (session.Store, error)]

	access, opaque func(http.Handler) http.Handler
}

var start = time.Date(2090, 1, 2, 3, 4, 5, 0, time.UTC)

func (r *rig) clock() time.Time { return start.Add(time.Duration(r.now.Load())) }

func id(t *testing.T) string {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "live-" + hex.EncodeToString(b)
}

// liveAnswer is what one request came to.
type liveAnswer struct {
	how string
	err error
	s   session.Session
}

type liveAnswerKey struct{}

func newRig(t *testing.T, st liveStore, touch time.Duration, given ...*keyring.Ring) *rig {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(b)), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	if len(given) == 1 {
		ring = given[0]
	}
	r := &rig{t: t, st: st, cr: &accounts{}, log: &refusedEvents{}, ring: ring}
	r.m, err = session.New(session.Config{
		Ring: ring, Audit: r.log, Policy: amr.Standard(), Lifetime: 12 * time.Hour, Idle: time.Hour, Deadline: 30 * time.Second,
		TouchEvery: touch, Revocation: session.LiveSessions(0), Rotation: session.Rotating(session.NoGrace, 0, 1000000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwtx.RingKeys(ring, "access")
	if err != nil {
		t.Fatal(err)
	}
	cfg := jwtx.Config{Family: "access", Issuer: "https://auth.example", Audience: "api", Lifetime: 24 * time.Hour, Keys: keys}
	if r.issuer, err = jwtx.NewIssuer[struct{}](cfg); err != nil {
		t.Fatal(err)
	}
	if r.verify, err = jwtx.NewVerifier[struct{}](cfg); err != nil {
		t.Fatal(err)
	}
	stores := func(*http.Request) (session.Store, session.CredentialReader, error) {
		if f := r.stores.Load(); f != nil {
			s, storeErr := (*f)()
			return s, r.cr, storeErr
		}
		return r.st, r.cr, nil
	}
	// Every request of these tests carries where its answer goes.
	of := func(q *http.Request) *liveAnswer {
		a, ok := q.Context().Value(liveAnswerKey{}).(*liveAnswer)
		if !ok {
			t.Error("a request without a place for its answer")
			return &liveAnswer{}
		}
		return a
	}
	no := http.HandlerFunc(func(_ http.ResponseWriter, q *http.Request) { of(q).how = "unauthorized" })
	down := func(_ http.ResponseWriter, q *http.Request, err error) {
		a := of(q)
		a.how, a.err = "unavailable", err
	}
	from := []httpmw.Extractor{httpmw.Bearer()}
	if r.access, err = httpmw.NewAccessMiddleware(httpmw.AccessConfig[struct{}]{
		Extractors: from, Verifier: r.verify, Manager: r.m, Stores: stores, Unauthorized: no, Unavailable: down, Now: r.clock,
	}); err != nil {
		t.Fatal(err)
	}
	if r.opaque, err = httpmw.NewSessionMiddleware(httpmw.SessionConfig{
		Extractors: from, Manager: r.m, Stores: stores, Unauthorized: no, Unavailable: down, Now: r.clock,
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) send(ctx context.Context, mw func(http.Handler) http.Handler, bearer string) liveAnswer {
	a := &liveAnswer{}
	q := httptest.NewRequestWithContext(context.WithValue(ctx, liveAnswerKey{}, a), http.MethodGet, "https://api.example/", nil)
	q.Header.Set("Authorization", "Bearer "+bearer)
	mw(http.HandlerFunc(func(_ http.ResponseWriter, q *http.Request) {
		a.how = "admitted"
		a.s, _ = httpmw.SessionFrom(q.Context())
	})).ServeHTTP(httptest.NewRecorder(), q)
	return *a
}

func (r *rig) token(subject, family string) string {
	tok, _, err := r.issuer.Issue(jwtx.Claims[struct{}]{Subject: subject, SessionID: family}, r.clock())
	if err != nil {
		r.t.Fatal(err)
	}
	return tok.Reveal()
}

func (r *rig) tryMint(subject, replaces string) (session.Issued, error) {
	ctx := context.Background()
	since, err := r.m.Fingerprint(ctx, r.cr, subject)
	if err != nil {
		return session.Issued{}, err
	}
	state, err := r.cr.CredentialState(ctx, subject)
	if err != nil {
		return session.Issued{}, err
	}
	_ = state
	return r.m.Mint(ctx, r.st, r.cr, session.AdmitAll(), session.MintRequest{
		Subject: subject, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: r.clock(), Phase: session.PhaseSignIn, Replaces: replaces,
	}, r.clock())
}

func (r *rig) mint(subject string) session.Issued {
	r.t.Helper()
	i, err := r.tryMint(subject, "")
	if err != nil {
		r.t.Fatal(err)
	}
	return i
}

func (r *rig) want(what string, a liveAnswer, how string) {
	r.t.Helper()
	if a.how != how {
		r.t.Errorf("%s: %s (%v), want %s", what, a.how, a.err, how)
	}
}

// broken makes one method of the session store fail with err.
type broken struct {
	liveStore
	method string
	err    error
}

func (b broken) Get(ctx context.Context, f string) (session.Record, error) {
	if b.method == "Get" {
		return session.Record{}, b.err
	}
	return b.liveStore.Get(ctx, f)
}

func (b broken) Lookup(ctx context.Context, d []keyring.Digest) (session.Record, session.TokenRow, error) {
	if b.method == "Lookup" {
		return session.Record{}, session.TokenRow{}, b.err
	}
	return b.liveStore.Lookup(ctx, d)
}

func (b broken) Touch(ctx context.Context, f string, at time.Time) error {
	if b.method == "Touch" {
		return b.err
	}
	return b.liveStore.Touch(ctx, f, at)
}

func liveFaults(t *testing.T, st liveStore, closeAll func()) {
	r := newRig(t, st, time.Minute)
	subject := id(t)
	i := r.mint(subject)
	ctx := context.Background()
	r.now.Store(int64(2 * time.Minute)) // a visit is due
	jwt := r.token(subject, i.Session.Family)
	both := func(what string, ctx context.Context) {
		r.want("access, "+what, r.send(ctx, r.access, jwt), "unavailable")
		r.want("session, "+what, r.send(ctx, r.opaque, i.Token.Reveal()), "unavailable")
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	both("a canceled request", gone)
	late, stop := context.WithDeadline(ctx, time.Unix(1, 0))
	defer stop()
	both("a deadline that passed", late)

	sentinels := map[string]error{
		"ErrInvalidSession": session.ErrInvalidSession, "ErrInvalidToken": jwtx.ErrInvalidToken, "ErrRefused": session.ErrRefused,
		"DeadlineExceeded": context.DeadlineExceeded, "EOF": io.EOF, "ErrDuplicate": store.ErrDuplicate,
		"ErrNotFound beside a verdict": errors.Join(store.ErrNotFound, session.ErrInvalidSession),
	}
	for name, sentinel := range sentinels {
		wrapped := fmt.Errorf("the outage: %w", sentinel)
		for _, method := range []string{"Get", "Lookup", "Touch"} {
			f := func() (session.Store, error) { return broken{st, method, wrapped}, nil }
			r.stores.Store(&f)
			if method != "Lookup" {
				r.want("access, "+method+" "+name, r.send(ctx, r.access, jwt), "unavailable")
			}
			if method != "Get" {
				r.want("session, "+method+" "+name, r.send(ctx, r.opaque, i.Token.Reveal()), "unavailable")
			}
		}
		f := func() (session.Store, error) { return nil, wrapped }
		r.stores.Store(&f)
		both("Stores "+name, ctx)
		r.stores.Store(nil)
		r.cr.on(func(context.Context) error { return wrapped })
		both("CredentialReader "+name, ctx)
		r.cr.on(nil)
	}
	// The request is canceled between the family read and the reader, and between the
	// reader and Touch, with the real store underneath.
	for _, where := range []string{"reader", "after the reader"} {
		for name, mw := range map[string]func(http.Handler) http.Handler{"access": r.access, "session": r.opaque} {
			bearer := jwt
			if name == "session" {
				bearer = i.Token.Reveal()
			}
			c, cancel := context.WithCancel(ctx)
			r.cr.on(func(ctx context.Context) error {
				cancel()
				if where == "reader" {
					return ctx.Err()
				}
				return nil // the Touch that follows meets the canceled context
			})
			r.want(name+", canceled in the "+where, r.send(c, mw, bearer), "unavailable")
			r.cr.on(nil)
		}
	}
	if n := r.log.n.Load(); n != 0 {
		t.Errorf("%d refusals audited during outages", n)
	}
	r.want("access, after the outage", r.send(ctx, r.access, jwt), "admitted")
	r.want("session, after the outage", r.send(ctx, r.opaque, i.Token.Reveal()), "admitted")
	closeAll()
	r.now.Store(int64(10 * time.Minute))
	both("a closed client", ctx)
	if n := r.log.n.Load(); n != 0 {
		t.Errorf("%d refusals audited during outages", n)
	}
}

// heldRevocation ends a session after jwtx.Verify passed and before the family is read.
func heldRevocation(t *testing.T, st liveStore) {
	r := newRig(t, st, time.Minute)
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	during := func(what, subject, family string, end func()) {
		t.Helper()
		jwt := r.token(subject, family)
		ran := false
		f := func() (session.Store, error) { end(); ran = true; return r.st, nil }
		r.stores.Store(&f)
		a := r.send(ctx, r.access, jwt)
		r.stores.Store(nil)
		if !ran {
			t.Fatalf("%s: the hold did not happen", what)
		}
		r.want(what, a, "unauthorized")
	}

	s := id(t)
	a, b := r.mint(s), r.mint(s)
	during("RevokeSubject with except", s, a.Session.Family, func() {
		_, err := r.m.RevokeSubject(ctx, r.st, s, b.Session.Family, r.clock())
		must(err)
	})
	r.want("the excepted family", r.send(ctx, r.access, r.token(s, b.Session.Family)), "admitted")

	s = id(t)
	a = r.mint(s)
	during("reuse detection", s, a.Session.Family, func() {
		_, err := r.m.Refresh(ctx, r.st, r.cr, session.AdmitAll(), a.Token, r.clock())
		must(err)
		_, err = r.m.Refresh(ctx, r.st, r.cr, session.AdmitAll(), a.Token, r.clock())
		if !errors.Is(err, session.ErrInvalidSession) {
			t.Fatalf("reuse: %v", err)
		}
	})

	s = id(t)
	a = r.mint(s)
	during("Purge", s, a.Session.Family, func() { must(r.m.Purge(ctx, r.st, s, r.clock())) })

	s = id(t)
	a = r.mint(s)
	during("a replacing sign-in", s, a.Session.Family, func() {
		_, err := r.tryMint(s, a.Session.Family)
		must(err)
	})

	s = id(t)
	a = r.mint(s)
	during("a lost re-key", s, a.Session.Family, func() {
		since, err := r.m.Fingerprint(ctx, r.cr, s)
		must(err)
		_, err = r.m.Reauthenticate(ctx, lostRekey{r.st}, r.cr, session.AdmitAll(), session.ReauthRequest{
			Family: a.Session.Family, Subject: s, Since: since, AuthTime: r.clock(), Methods: []amr.Method{amr.PWD},
			Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		}, r.clock())
		if err == nil {
			t.Fatal("the re-key was not lost")
		}
	})

	s = id(t)
	a = r.mint(s)
	during("a password change", s, a.Session.Family, func() {
		state, err := r.cr.CredentialState(ctx, s)
		must(err)
		state.Epoch = 2
		state.Password = amr.Held(amr.PasswordVersion(2))
		r.cr.set(s, state)
	})

	// A family that is still pending: the sign-in is held at its second reading.
	s = id(t)
	var pending atomic.Value
	reached, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int64
	r.cr.on(func(context.Context) error {
		// Fingerprint, tryMint's own reading, the first reading of Mint, the second.
		if reads.Add(1) == 4 {
			close(reached)
			<-release
		}
		return nil
	})
	done := make(chan error, 1)
	go func() {
		since, err := r.m.Fingerprint(ctx, r.cr, s)
		if err == nil {
			_, err = r.cr.CredentialState(ctx, s)
		}
		if err == nil {
			_, err = r.m.Mint(ctx, remember{r.st, &pending}, r.cr, session.AdmitAll(), session.MintRequest{
				Subject: s, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
				Since: since, AuthTime: r.clock(), Phase: session.PhaseSignIn,
			}, r.clock())
		}
		done <- err
	}()
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("the mint ended early: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the mint never reached its second reading")
	}
	family, ok := pending.Load().(string)
	if !ok {
		t.Fatal("no family was created")
	}
	r.want("a pending family", r.send(ctx, r.access, r.token(s, family)), "unauthorized")
	close(release)
	must(<-done)
	r.cr.on(nil)
	r.want("the family once active", r.send(ctx, r.access, r.token(s, family)), "admitted")
}

type lostRekey struct{ liveStore }

func (l lostRekey) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if _, err := l.liveStore.Rekey(ctx, k, now); err != nil {
		return false, err
	}
	return false, errors.New("the reply was lost")
}

type remember struct {
	liveStore
	family *atomic.Value
}

func (m remember) Create(ctx context.Context, rec session.Record, row session.TokenRow, now time.Time) error {
	m.family.Store(rec.Family)
	return m.liveStore.Create(ctx, rec, row, now)
}

// idleAgreement keeps a session in use through access tokens alone, past the idle limit, and
// then asks Refresh and both middlewares.
func idleAgreement(t *testing.T, st liveStore) {
	r := newRig(t, st, 30*time.Minute) // the largest TouchEvery the manager takes
	ctx := context.Background()
	s := id(t)
	i := r.mint(s)
	for n := 1; n <= 10; n++ {
		r.now.Store(int64(n) * int64(time.Hour-time.Microsecond))
		r.want(fmt.Sprintf("visit %d", n), r.send(ctx, r.access, r.token(s, i.Session.Family)), "admitted")
	}
	r.want("the session middleware", r.send(ctx, r.opaque, i.Token.Reveal()), "admitted")
	next, err := r.m.Refresh(ctx, r.st, r.cr, session.AdmitAll(), i.Token, r.clock())
	if err != nil {
		t.Fatalf("Refresh of a session kept in use: %v", err)
	}
	limit := next.Session.IdleAt
	r.now.Store(int64(limit.Sub(start)))
	r.want("access at the idle limit", r.send(ctx, r.access, r.token(s, i.Session.Family)), "unauthorized")
	r.want("session at the idle limit", r.send(ctx, r.opaque, next.Token.Reveal()), "unauthorized")
	if _, err := r.m.Refresh(ctx, r.st, r.cr, session.AdmitAll(), next.Token, r.clock()); !errors.Is(err, session.ErrInvalidSession) {
		t.Errorf("Refresh at the idle limit: %v", err)
	}
	r.now.Add(-int64(time.Microsecond))
	r.want("access before the idle limit", r.send(ctx, r.access, r.token(s, i.Session.Family)), "admitted")
	r.want("session before the idle limit", r.send(ctx, r.opaque, next.Token.Reveal()), "admitted")
	if _, err := r.m.Refresh(ctx, r.st, r.cr, session.AdmitAll(), next.Token, r.clock()); err != nil {
		t.Errorf("Refresh before the idle limit: %v", err)
	}
}

// markLost loses and regains the multi-factor mark while requests run. phase is odd from the
// commit that removes the passkey to just before the one that restores it, the record
// still carrying the mark at first: no request inside that window may see the mark.
func markLost(t *testing.T, st liveStore) {
	r := newRig(t, st, time.Minute)
	ctx := context.Background()
	s := id(t)
	one, two := []byte(id(t)), []byte(id(t))
	state := func(epoch uint64, keys ...[]byte) amr.CredentialState {
		return amr.CredentialState{
			Epoch: epoch, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.Held(keys...), TOTP: amr.NoneHeld(),
			Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
		}
	}
	typed := amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}
	key := func(id []byte) amr.Proof { return amr.Proof{Kind: amr.PasskeyInput, ID: id} }
	r.cr.set(s, state(1, one, two))
	since, err := r.m.Fingerprint(ctx, r.cr, s)
	if err != nil {
		t.Fatal(err)
	}
	i, err := r.m.Mint(ctx, r.st, r.cr, session.AdmitAll(), session.MintRequest{
		Subject: s, Methods: []amr.Method{amr.PWD, amr.HWK, amr.MFA}, Proofs: []amr.Proof{typed, key(one), key(two)},
		Since: since, AuthTime: r.clock(), Phase: session.PhaseSignIn,
	}, r.clock())
	if err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int64 // odd: the passkey is removed
	var token atomic.Pointer[string]
	current := func(v session.Issued) { x := v.Token.Reveal(); token.Store(&x) }
	current(i)
	jwt := r.token(s, i.Session.Family)
	var stop atomic.Bool
	var seen, lostSeen, lostRuns, lostAdmitted atomic.Int64
	var wg sync.WaitGroup
	defer func() { stop.Store(true); wg.Wait() }()
	for w := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				before := phase.Load()
				var a liveAnswer
				if w%2 == 0 {
					a = r.send(ctx, r.access, jwt)
				} else {
					a = r.send(ctx, r.opaque, *token.Load())
				}
				if a.how == "unavailable" {
					t.Errorf("unavailable: %v", a.err)
					return
				}
				inside := before%2 == 1 && phase.Load() == before
				if inside {
					lostRuns.Add(1)
				}
				if a.how != "admitted" {
					continue
				}
				seen.Add(1)
				if inside {
					lostAdmitted.Add(1)
					for _, m := range a.s.Methods {
						if m == amr.MFA {
							lostSeen.Add(1)
						}
					}
				}
			}
		}()
	}
	await := func(what string, n *atomic.Int64) {
		t.Helper()
		was := n.Load()
		for deadline := time.Now().Add(20 * time.Second); n.Load() < was+24; runtime.Gosched() {
			if time.Now().After(deadline) || t.Failed() {
				t.Fatalf("no overlap: %s", what)
			}
		}
	}
	reauth := func(proofs []amr.Proof, named amr.Proof) session.Issued {
		t.Helper()
		since, err := r.m.Fingerprint(ctx, r.cr, s)
		if err != nil {
			t.Fatal(err)
		}
		v, err := r.m.Reauthenticate(ctx, r.st, r.cr, session.AdmitAll(), session.ReauthRequest{
			Family: i.Session.Family, Subject: s, Since: since, AuthTime: r.clock(), Methods: []amr.Method{amr.PWD, amr.HWK, amr.MFA},
			Proofs: proofs, UserVerified: named,
		}, r.clock())
		if err != nil {
			t.Fatalf("Reauthenticate: %v", err)
		}
		current(v)
		return v
	}
	epoch := uint64(1)
	for range 25 {
		epoch++
		r.cr.set(s, state(epoch, two)) // the passkey that backed the mark is removed
		phase.Add(1)
		await("requests while the record still carries the mark", &lostRuns)
		v := reauth([]amr.Proof{typed, key(two)}, amr.Proof{})
		for _, m := range v.Session.Methods {
			if m == amr.MFA {
				t.Fatal("the mark stayed after its passkey was removed")
			}
		}
		await("admitted requests of the session without the mark", &lostAdmitted)
		phase.Add(1)
		epoch++
		r.cr.set(s, state(epoch, one, two))
		reauth([]amr.Proof{typed, key(one), key(two)}, key(one))
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("admitted %d; %d requests while the passkey was gone, %d of them admitted, %d with the mark", seen.Load(), lostRuns.Load(), lostAdmitted.Load(), lostSeen.Load())
	if lostSeen.Load() != 0 {
		t.Errorf("the handler saw the mark %d times after it was lost", lostSeen.Load())
	}
}

// halfRollout: the session is written by an instance that has promoted k2, and met by
// one that lacks it, then by the same one with the key.
func halfRollout(t *testing.T, st liveStore) {
	ctx := context.Background()
	key := func(id string, state keyring.State, b []byte) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(string(b)), State: state}
	}
	one, two := make([]byte, 32), make([]byte, 32)
	for _, b := range [][]byte{one, two} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	ring := func(keys ...keyring.Key) *keyring.Ring {
		v, err := keyring.New(keys...)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	lacking := newRig(t, st, time.Minute, ring(key("k1", keyring.Active, one)))
	promoted := newRig(t, st, time.Minute, ring(key("k2", keyring.Active, two), key("k1", keyring.VerifyOnly, one)))
	restored := newRig(t, st, time.Minute, ring(key("k1", keyring.Active, one), key("k2", keyring.VerifyOnly, two)))

	s := id(t)
	first := lacking.mint(s) // under k1
	next, err := promoted.m.Refresh(ctx, st, promoted.cr, session.AdmitAll(), first.Token, promoted.clock())
	if err != nil {
		t.Fatal(err)
	}
	family := first.Session.Family
	jwt := lacking.token(s, family) // signed under k1, so the verifier knows it
	lacking.want("access, stamp under k2", lacking.send(ctx, lacking.access, jwt), "unavailable")
	_, err = lacking.m.Refresh(ctx, st, lacking.cr, session.AdmitAll(), first.Token, lacking.clock())
	if err == nil || errors.Is(err, session.ErrInvalidSession) {
		t.Errorf("Refresh of the rotated k1 token without k2: %v, want a fault", err)
	}
	if n := lacking.log.n.Load(); n != 0 {
		t.Errorf("%d refusals audited without the key", n)
	}
	restored.want("access with the key", restored.send(ctx, restored.access, restored.token(s, family)), "admitted")
	restored.want("session with the key", restored.send(ctx, restored.opaque, next.Token.Reveal()), "admitted")

	// The documented side of it: a token that names no key, and an access token whose
	// own signing key is missing.
	lacking.want("an opaque token under k2", lacking.send(ctx, lacking.opaque, next.Token.Reveal()), "unauthorized")
	lacking.want("an access token signed under k2", lacking.send(ctx, lacking.access, promoted.token(s, family)), "unauthorized")
}
