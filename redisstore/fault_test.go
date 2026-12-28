package redisstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// contextOf is for a cleanup, which runs after the context of the test has ended.
func contextOf(testing.TB) context.Context { return context.Background() }

// The client repeats a command when a connection drops, and cannot know whether the
// server ran it. A hit would count twice, and a revoke that ended a session would
// report that there was none (CWE-613).
func TestCommand_IsSentOnce(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	b, p := s.broken(t)
	ctx, key := t.Context(), s.prefix+"count"
	count := newScript("count", noFlags, `return redis.call('INCR', KEYS[1])`)
	if _, err := count.run(ctx, s.shared, []string{key}); err != nil { // cached now
		t.Fatal(err)
	}
	number := func() string {
		t.Helper()
		v, err := s.admin.Get(ctx, key).Result()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	p.drop(true, 0)
	if _, err := count.run(ctx, b.flows.client, []string{key}); err == nil {
		t.Error("a script whose answer is lost: no error")
	}
	if got := p.commands(); number() != "2" || len(got) != 1 {
		t.Errorf("the server ran the script %s times, want 2, one of them through the proxy, which saw %v", number(), got)
	}
	// The same client repeats an ordinary command, so the test would notice.
	p.drop(true, 0)
	if err := b.flows.client.Eval(ctx, count.src, []string{key}).Err(); err != nil {
		t.Errorf("a command of the application: %v", err)
	}
	if got := p.commands(); number() != "4" || len(got) != 2 {
		t.Errorf("a client left to itself: the script ran %s times and the proxy saw %v; the test needs a second try", number(), got)
	}

	p.drop(true, 0)
	c, err := b.counts.Hit(ctx, "k", time.Hour, at)
	infrastructure(t, "a hit whose answer is lost", err)
	if !nothing(c) {
		t.Errorf("it answered %v", c)
	}
	if c, err := s.counts.Peek(ctx, "k", at); c.N != 1 || err != nil {
		t.Errorf("the attempt counted %d times, %v", c.N, err)
	}
}

// A server that was restarted has forgotten the scripts. It says so before it runs
// anything, and the text is sent: the answer of a normal call, and one effect.
func TestScriptFlush_OneEffect(t *testing.T) { //nolint:paralleltest // it empties the script cache of the server
	s := newStores(t)
	for _, c := range calls(t, s, s, at) {
		c.prepare(t)
		if err := s.admin.ScriptFlush(t.Context()).Err(); err != nil {
			t.Fatal(err)
		}
		w := &watch{}
		got, err := c.run(w.in(t.Context()), at)
		if err != nil || !c.good(got) { // a hit answers the count of two
			t.Errorf("%s = %v, %v", c.name, got, err)
		}
		texts := 0
		for _, cmd := range w.names() {
			if cmd == "eval" {
				texts++
			}
		}
		if c.name != "Counter.Reset" && texts == 0 {
			t.Errorf("%s sent %v: the server knew the script", c.name, w.names())
		}
	}
	s.load(t)
}

// Every method, with the connection dropped at each of its commands, before the
// server has it and after it ran it: no value, and an error that is no answer. A
// revoke never reports "nothing to end", and a lookup never "not found".
func TestConnectionDrop_EveryMethodGrantsNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	for _, after := range []bool{false, true} {
		for skip := 0; ; skip++ {
			b, p := s.broken(t)
			reached := 0
			for _, c := range calls(t, s, b, at) {
				c.prepare(t)
				p.drop(after, skip)
				got, err := c.run(t.Context(), at)
				if !p.spent() { // it sends fewer commands than that
					if err != nil || !c.good(got) {
						t.Errorf("%s with no break = %v, %v", c.name, got, err)
					}
					continue
				}
				reached++
				infrastructure(t, c.name, err)
				if !nothing(got) {
					t.Errorf("%s, broken at command %d, after it ran %v: the value %v beside the error", c.name, skip, after, got)
				}
				if n := len(p.commands()); n != skip+1 {
					t.Errorf("%s, broken at command %d: the server saw %d", c.name, skip, n)
				}
			}
			if reached == 0 || skip == 1 {
				break
			}
		}
	}
}

// impatient is a connection to a proxy that withholds an answer. Its client waits long
// for everything else, and gives up as soon as the proxy has the command of a store, so
// the speed of the machine does not matter.
type impatient struct {
	net.Conn
	proxy *proxy
	sent  bool // a command of a store
}

func (c *impatient) Write(b []byte) (int, error) {
	if _, name, err := readCommand(bufio.NewReader(bytes.NewReader(b))); err == nil && slices.Contains(ofStores, name) {
		c.sent = true
	}
	return c.Conn.Write(b)
}

func (c *impatient) SetReadDeadline(t time.Time) error {
	if c.sent {
		select {
		case <-c.proxy.held():
			t = time.Now()
		case <-time.After(time.Minute):
			return errors.New("the command did not reach the proxy")
		}
	}
	return c.Conn.SetReadDeadline(t)
}

// A server that does not answer in time is no answer, and nothing is sent again.
func TestPausedServer_IsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	p := newProxy(t, s.addr)
	c := s.dial(t, func(set *settings) {
		set.retries, set.idle = 5, 0
		set.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := p.dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &impatient{Conn: conn, proxy: p}, nil
		}
	})
	for _, m := range calls(t, s, s.over(c), at) {
		m.prepare(t)
		p.withhold()
		got, err := m.run(t.Context(), at)
		infrastructure(t, m.name, err)
		var late net.Error
		if !errors.As(err, &late) || !late.Timeout() {
			t.Errorf("%s = %v, want the client to give up waiting", m.name, err)
		}
		if !nothing(got) {
			t.Errorf("%s on a server that does not answer: %v", m.name, got)
		}
		if n := len(p.commands()); n != 1 {
			t.Errorf("%s sent %d commands, want one", m.name, n)
		}
	}
}

// refusing answers a script in place of a node that does not hold its keys.
type refusing struct {
	hook
	answer error
}

func (r refusing) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if scriptOf(cmd) == nil {
			return next(ctx, cmd)
		}
		cmd.SetErr(r.answer)
		return r.answer
	}
}

// overOneNode is a cluster client that takes the node at addr for the whole cluster.
func overOneNode(t testing.TB, addr string, edit func(*redis.Client)) *redis.ClusterClient {
	t.Helper()
	c := redis.NewClusterClient(&redis.ClusterOptions{MaxRetries: 5, ContextTimeoutEnabled: true, ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) {
		return []redis.ClusterSlot{{Start: 0, End: 16383, Nodes: []redis.ClusterNode{{Addr: addr}}}}, nil
	}})
	c.OnNewNode(func(n *redis.Client) {
		n.AddHook(hook{})
		if edit != nil {
			edit(n)
		}
	})
	t.Cleanup(func() { _ = c.Close() }) //nolint:errcheck // nothing depends on it
	return c
}

// A command is not repeated, and a redirect is no repetition: the node that sent it
// ran nothing.
func TestCommand_FollowsARedirectWithOneEffect(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	names := s.twoNames(t)
	c := overOneNode(t, names[1], func(n *redis.Client) {
		if n.Options().Addr == names[1] {
			n.AddHook(refusing{answer: errors.New("MOVED 0 " + names[0])})
		}
	})
	w := &watch{}
	n, err := s.over(c).counts.Hit(w.in(t.Context()), "k", time.Hour, at)
	if err != nil || n.N != 1 || len(w.names()) != 2 {
		t.Errorf("a hit that is sent to another node = %v, %v; sent as %v, want it twice", n, err, w.names())
	}
	if got := s.hash(t, s.counts.attemptKey("k"))["n"]; got != "1" {
		t.Errorf("the attempt counted %q, want 1", got)
	}
}

// A node answers TRYAGAIN when the keys of a script are on two nodes, as while the slot
// of the sessions moves. Nothing ran: every method fails, sends its script once and
// grants nothing. The answer is given by the test, because the server of the run is one
// node, which cannot move a slot.
func TestSlotOnTheMove_IsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	// The server words it, so that the client sees the error of a server.
	answer := s.admin.Eval(t.Context(), `return redis.error_reply('TRYAGAIN Multiple keys request during rehashing of slot')`, nil).Err()
	if !redis.HasErrorPrefix(answer, "TRYAGAIN") {
		t.Fatal(answer)
	}
	c := overOneNode(t, s.addr, func(n *redis.Client) { n.AddHook(refusing{answer: answer}) })
	for _, m := range calls(t, s, s.over(c), at) {
		if m.name == "Counter.Reset" {
			continue // one key and no script
		}
		m.prepare(t)
		before := s.image(t)
		w := &watch{}
		got, err := m.run(w.in(t.Context()), at)
		infrastructure(t, m.name, err)
		if !errors.Is(err, answer) || !nothing(got) {
			t.Errorf("%s = %v, %v, want the answer of the node and no value", m.name, got, err)
		}
		if sent := slices.DeleteFunc(w.names(), func(c string) bool { return c == "scan" }); len(sent) != 1 {
			t.Errorf("%s sent %v, want one script once", m.name, sent)
		}
		s.unchanged(t, m.name, before)
	}
}

// A single node that became a replica, as after a failover, and a cluster that lost
// its slots: what writes fails, and what reads gives no answer it does not have.
func TestServerThatRefusesWrites_GrantsNothing(t *testing.T) { //nolint:paralleltest // it changes the role of the server
	s := newStores(t)
	s.load(t)
	c := s.dial(t, nil)
	all := calls(t, s, s.over(c), at)
	for _, m := range all {
		m.prepare(t)
	}
	s.refuseWrites(t)
	for _, m := range all {
		got, err := m.run(t.Context(), at)
		reads := len(m.writes) == 0 && m.name != "Counter.Reset"
		if reads && !s.isCluster { // from data that may be old; the package documentation says so
			if err != nil || !m.good(got) {
				t.Errorf("%s on a replica = %v, %v", m.name, got, err)
			}
			continue
		}
		infrastructure(t, m.name, err)
		if !nothing(got) {
			t.Errorf("%s on a server that refuses writes: %v", m.name, got)
		}
	}
	if s.isCluster {
		return
	}
	// A cluster client asks a replica again, and each time it runs nothing. No other
	// client does.
	before, ring := s.image(t), ringOf(t, nil, s.addr)
	ring.Options().MaxRetries = 5
	for _, again := range []struct {
		client redis.UniversalClient
		sent   int
	}{
		{overOneNode(t, s.addr, nil), 4},
		{ring, 1},
		{s.dial(t, func(set *settings) { set.retries = 5 }), 1},
	} {
		w := &watch{}
		_, err := s.over(again.client).counts.Hit(w.in(t.Context()), "again", time.Hour, at)
		if !redis.HasErrorPrefix(err, "READONLY") || len(w.names()) != again.sent {
			t.Errorf("a hit over a %T on a replica: %v, sent as %v, want it %d times", again.client, err, w.names(), again.sent)
		}
	}
	s.unchanged(t, "a hit sent again to a replica", before)
}

func (s *server) refuseWrites(t testing.TB) {
	t.Helper()
	ctx := t.Context()
	if !s.isCluster {
		t.Cleanup(func() {
			if err := s.admin.Do(contextOf(t), "REPLICAOF", "NO", "ONE").Err(); err != nil {
				t.Errorf("the server is still a replica: %v", err)
			}
		})
		if err := s.admin.Do(ctx, "REPLICAOF", "127.0.0.1", "1").Err(); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Cleanup(func() {
		if err := s.admin.ClusterAddSlotsRange(contextOf(t), 0, 16383).Err(); err != nil {
			t.Errorf("the slots are still gone: %v", err)
		}
		s.awaitCluster(t, "ok")
	})
	if err := s.admin.Do(ctx, "CLUSTER", "DELSLOTSRANGE", 0, 16383).Err(); err != nil {
		t.Fatal(err)
	}
}

func (s *server) awaitCluster(t testing.TB, state string) {
	t.Helper()
	for end := time.Now().Add(patience); ; {
		info, err := s.admin.ClusterInfo(contextOf(t)).Result()
		if err == nil && infoField(info, "cluster_state") == state {
			return
		}
		if time.Now().After(end) {
			t.Errorf("the cluster is not %s after %v: %v", state, patience, err)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// saved is a keyspace as DUMP writes it.
type saved map[string]string

func (s *stores) save(t testing.TB) saved {
	t.Helper()
	out := saved{}
	for _, k := range s.keys(t) {
		v, err := s.admin.Dump(t.Context(), k).Result()
		if err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	return out
}

// restore puts the keyspace back as it was, as a replica that was behind does when it
// takes the place of the server.
func (s *stores) restore(t testing.TB, was saved) {
	t.Helper()
	for _, k := range s.keys(t) {
		if err := s.admin.Del(t.Context(), k).Err(); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range was {
		if err := s.admin.Restore(t.Context(), k, time.Hour, v).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// This is the residual that the package documentation states first: Redis answers
// before a replica has a write. When a failover loses the last write, a lost grant
// grants nothing, and a lost revocation, consumption or count is undone. No store on
// Redis can detect it. The test pins what an application must expect.
func TestFailover_LostWriteIsTheStatedResidual(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	lose := func(write func()) {
		t.Helper()
		was := s.save(t)
		write()
		s.restore(t, was)
	}
	state := func(f *family) session.State { t.Helper(); return s.get(t, f.rec.Family).State }

	// Lost grants.
	s.active(t, subject, at)
	var f *family
	lose(func() { f = s.pending(t, subject, at) })
	if s.held(t, f.head()) {
		t.Error("the token of a lost Create is found")
	}
	f = s.pending(t, subject, at)
	lose(func() { s.activate(t, f, at) })
	if got := state(f); got != session.StatePending {
		t.Errorf("after a lost Activate the family is in state %d", got)
	}
	s.activate(t, f, at)
	lose(func() { s.rotate(t, f, at) })
	if s.held(t, f.digests[1]) || !s.held(t, f.digests[0]) {
		t.Error("after a lost rotation the new token is found, or the old one is not")
	}
	f.digests = f.digests[:1]
	lose(func() { s.rekey(t, f, at, at) })
	if s.held(t, f.digests[1]) || !s.held(t, f.digests[0]) || s.get(t, f.rec.Family).Methods[0] != amr.PWD || len(s.get(t, f.rec.Family).Methods) != 1 {
		t.Error("after a lost re-key the new token is found, or the new methods stay")
	}

	// Lost refusals: this is what cannot be prevented here.
	lose(func() {
		if ok, err := s.sessions.Revoke(ctx, subject, f.rec.Family, at); !ok || err != nil {
			t.Fatal(ok, err)
		}
	})
	if got := state(f); got != session.StateActive {
		t.Errorf("after a lost Revoke the family is in state %d; the documentation says it is active again", got)
	}
	lose(func() {
		if err := s.sessions.Purge(ctx, subject, at); err != nil {
			t.Fatal(err)
		}
	})
	if !s.held(t, f.digests[0]) {
		t.Error("after a lost Purge the token is gone; the documentation says it is back")
	}

	// A token that was replaced, and a session that a reuse ended.
	replaced := s.active(t, name(t, "sub-"), at)
	lose(func() { s.rotate(t, replaced, at) })
	old := replaced.digests[0]
	if _, row, err := s.sessions.Lookup(ctx, digests{old}); err != nil || row.State != session.TokenCurrent {
		t.Errorf("after a lost rotation the old token is in state %d, %v; the documentation says it is current again", row.State, err)
	}
	reused := s.active(t, name(t, "sub-"), at)
	s.rotate(t, reused, at)
	late := at.Add(time.Hour)
	lose(func() {
		s.rotates(t, "a reuse", reused.rotation(t, reused.digests[0], 1, late), late, session.RotateReuseDetected)
		if got := state(reused); got != session.StateRevoked {
			t.Fatalf("a reuse leaves the session in state %d", got)
		}
	})
	if _, row, err := s.sessions.Lookup(ctx, digests{reused.head()}); err != nil || row.State != session.TokenCurrent || state(reused) != session.StateActive {
		t.Errorf("after a lost reuse the session is in state %d, %v; the documentation says it is active again", state(reused), err)
	}

	fl := flow(t, at.Add(time.Hour))
	if err := s.flows.Put(ctx, "f", fl, at); err != nil {
		t.Fatal(err)
	}
	take := func() error { _, err := s.flows.Take(ctx, "f", fl.Kind, at); return err }
	lose(func() {
		if err := take(); err != nil {
			t.Fatal(err)
		}
	})
	if err := take(); err != nil {
		t.Errorf("after a lost Take: %v; the documentation says the flow is there again", err)
	}
	if err := take(); !only(err, store.ErrNotFound) {
		t.Errorf("the Take after it: %v", err)
	}
	hit := func() int {
		c, err := s.counts.Hit(ctx, "k", time.Hour, at)
		if err != nil {
			t.Fatal(err)
		}
		return c.N
	}
	hit()
	lose(func() { hit() })
	if got := hit(); got != 2 {
		t.Errorf("after a lost hit the next one is number %d; the documentation says it is not counted", got)
	}
}

// expire makes the server drop keys as it drops those whose time has come.
func (s *stores) expire(t testing.TB, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if ok, err := s.admin.PExpireAt(t.Context(), k, time.UnixMilli(1)).Result(); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
}

// This is what the package documentation says a step of the clock leaves. A server whose
// clock steps forward and back can have dropped some keys of a session and not the
// others, and a session whose subject set is gone escapes a revoke and a purge
// (CWE-613). That takes a step past the end of the set, a day after the last session of
// the subject; TestServerClock_AStepShorterThanADayHidesNoSession_CWE613 has the shorter
// ones. The clock of the server cannot be moved here, so the test drops the keys that
// were seen to go. It pins what an application must expect, and the remedy.
func TestServerClock_StepIsTheStatedResidual(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	usable := func(f *family) bool {
		t.Helper()
		return s.get(t, f.rec.Family).State == session.StateActive && s.held(t, f.head())
	}

	// The step ends where the set does, and then a millisecond later.
	f, byID := s.active(t, subject, at), s.active(t, subject, at)
	s.rotate(t, f, at)
	end := s.expiry(t, s.sessions.subjectKey(subject))
	s.step(t, end)
	if l, err := s.sessions.List(ctx, subject, at); err != nil || len(l) != 2 {
		t.Errorf("after a step to the end of the set List = %d sessions, %v, want both", len(l), err)
	}
	s.step(t, end+time.Millisecond)

	// The set of the subject went, and the index of a rotated token.
	s.expire(t, s.sessions.indexKey(digestText(f.digests[0])))
	if l, err := s.sessions.List(ctx, subject, at); err != nil || len(l) != 0 {
		t.Errorf("List = %d sessions, %v; the documentation says it finds none", len(l), err)
	}
	if n, err := s.sessions.RevokeSubject(ctx, subject, "", at); err != nil || n != 0 || !usable(f) || !usable(byID) {
		t.Errorf("RevokeSubject = %d, %v; the documentation says it misses the sessions", n, err)
	}
	if s.held(t, f.digests[0]) {
		t.Error("the rotated token is known; the documentation says it is not")
	}
	if ok, err := s.sessions.Revoke(ctx, subject, byID.rec.Family, at); !ok || err != nil || usable(byID) {
		t.Errorf("Revoke by the id = %v, %v; the documentation says it ends the session", ok, err)
	}
	if err := s.sessions.Purge(ctx, subject, at); err != nil || !usable(f) {
		t.Errorf("Purge = %v; the documentation says it misses the session", err)
	}

	// The remedy ends it, and the tombstone still refuses the subject.
	for _, k := range s.keys(t) {
		if strings.HasPrefix(k, s.sessions.familyKey("")) {
			s.expire(t, k)
		}
	}
	if s.held(t, f.head()) {
		t.Error("a session is usable after its key was removed")
	}
	r, row := record(t, subject, at)
	if err := s.sessions.Create(ctx, r, row, at); !only(err, session.ErrPurged) {
		t.Errorf("the sign-in of the purged subject: %v", err)
	}

	// A step forward alone: a count is forgotten.
	for range 3 {
		if _, err := s.counts.Hit(ctx, "k", time.Hour, at); err != nil {
			t.Fatal(err)
		}
	}
	s.expire(t, s.counts.attemptKey("k"))
	if c, err := s.counts.Hit(ctx, "k", time.Hour, at); err != nil || c.N != 1 {
		t.Errorf("Hit = %d, %v; the documentation says it counts from one", c.N, err)
	}
}

// The error of a broken connection names the method and keeps its cause.
func TestErrors_NameTheMethod(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, c := range calls(t, nil, s, at) {
		_, err := c.run(ctx, at)
		if !matches(err, context.Canceled) || !strings.HasPrefix(err.Error(), "redisstore: "+c.name+": ") {
			t.Errorf("%s with a canceled context: %v", c.name, err)
		}
	}
}

var _ redis.UniversalClient = wrapped{}

// The package comment says that with min-replicas-to-write set and no replica
// answering, a revoke fails and says so. This pins it, on the server of the run.
func TestMinReplicas_RefusesARevokeAndATake(t *testing.T) { //nolint:paralleltest // it changes a setting of the server
	s := newStores(t)
	s.load(t)
	ctx, subject := t.Context(), name(t, "sub-")
	f := s.active(t, subject, at)
	fl := flow(t, at.Add(1<<40))
	id := name(t, "flow-")
	if err := s.flows.Put(ctx, id, fl, at); err != nil {
		t.Fatal(err)
	}
	s.configure(t, "min-replicas-to-write", "1")
	ok, err := s.sessions.Revoke(ctx, subject, f.rec.Family, at)
	if ok || err == nil || !strings.Contains(err.Error(), "NOREPLICAS") {
		t.Errorf("Revoke without a replica = %v, %v, want NOREPLICAS", ok, err)
	}
	var got store.Flow
	if got, err = s.flows.Take(ctx, id, fl.Kind, at); err == nil || !strings.Contains(err.Error(), "NOREPLICAS") {
		t.Errorf("Take without a replica = %v, %v, want NOREPLICAS", got, err)
	}
}
