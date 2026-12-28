package main

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

// This file stands between database/sql and the driver. The tests say what happens at a
// statement of the library or of the application, and no hook enters the program.

type phase uint8

const (
	starting phase = iota // before the statement runs
	ended                 // after it ran, its rows read
)

// step is one statement of a connection, or the begin or the end of a transaction.
type step struct {
	phase  phase
	text   string // one space between words, ? for every parameter; BEGIN, BEGIN READ, COMMIT, ROLLBACK
	conn   int64
	pid    int64 // of the server process, on PostgreSQL
	inTx   bool  // the statement is one of a transaction, or ends it
	seq    int64
	failed bool // ended: it answered an error
}

// writes reports a statement that takes a lock the others wait for.
func (s *step) writes(d sqlstore.Dialect) bool {
	if d == sqlstore.SQLite {
		// A transaction that will write takes the only lock when it begins.
		return s.text == "BEGIN" || !s.inTx && !s.control() && !strings.HasPrefix(s.text, "SELECT")
	}
	return !s.control() && !strings.HasPrefix(s.text, "SELECT")
}

func (s *step) control() bool {
	for _, word := range []string{"BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "PRAGMA"} {
		if strings.HasPrefix(s.text, word) {
			return true
		}
	}
	return false
}

var (
	stepSeq    atomic.Int64
	connSeq    atomic.Int64
	parameters = regexp.MustCompile(`\$\d+`)
)

func normalText(text string) string {
	text = strings.Join(strings.Fields(parameters.ReplaceAllString(text, "?")), " ")
	if text == "BEGIN IMMEDIATE" {
		return "BEGIN"
	}
	return text
}

// wrapper sees every step of the pools it was given to.
type wrapper struct {
	mu    sync.Mutex
	hooks []*hook
	log   []step
}

type hook struct {
	run  func(s *step) error
	gone bool
}

// on adds a hook, which runs on the goroutine of the call, and returns what removes it. An
// error it returns at a start takes the place of running the statement, and at an end that of
// its result.
func (w *wrapper) on(run func(s *step) error) func() {
	h := &hook{run: run}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hooks = append(w.hooks, h)
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		h.gone = true
	}
}

func (w *wrapper) emit(s *step) error {
	s.seq = stepSeq.Add(1)
	w.mu.Lock()
	w.log = append(w.log, *s)
	live := make([]*hook, 0, len(w.hooks))
	for _, h := range w.hooks {
		if !h.gone {
			live = append(live, h)
		}
	}
	w.mu.Unlock()
	for _, h := range live {
		if err := h.run(s); err != nil {
			return err
		}
	}
	return nil
}

func (w *wrapper) steps() []step {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]step(nil), w.log...)
}

// connector opens the connections of one pool.
type connector struct {
	open func() (driver.Conn, error)
	of   driver.Driver
	w    *wrapper
	pg   bool
}

func (c *connector) Driver() driver.Driver { return c.of }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := c.open()
	// A shared server may be full for a moment. This is set-up, and nothing is asserted about
	// its time.
	for until := time.Now().Add(overlapLimit); err != nil && strings.Contains(err.Error(), "SQLSTATE 53300") && time.Now().Before(until); {
		time.Sleep(50 * time.Millisecond)
		inner, err = c.open()
	}
	if err != nil {
		return nil, err
	}
	conn := &wrappedConn{Conn: inner, w: c.w, number: connSeq.Add(1)}
	if c.pg {
		if conn.pid, err = serverProcess(ctx, inner); err != nil {
			return nil, errors.Join(err, inner.Close())
		}
	}
	return conn, nil
}

func serverProcess(ctx context.Context, c driver.Conn) (pid int64, err error) {
	q, ok := c.(driver.QueryerContext)
	if !ok {
		return 0, errors.New("the driver has no QueryContext")
	}
	rows, err := q.QueryContext(ctx, `SELECT pg_backend_pid()::bigint`, nil)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	into := make([]driver.Value, 1)
	err = rows.Next(into)
	if err != nil {
		return 0, err
	}
	pid, ok = into[0].(int64)
	if !ok {
		return 0, errors.New("a process id is no number")
	}
	return pid, nil
}

type wrappedConn struct {
	driver.Conn
	w      *wrapper
	number int64
	pid    int64
	inTx   bool
}

// step runs one statement between its two events.
func (c *wrappedConn) step(text string, run func() error) error {
	s := &step{text: normalText(text), conn: c.number, pid: c.pid, inTx: c.inTx}
	if err := c.w.emit(s); err != nil {
		return err
	}
	return c.finish(s, run())
}

func (c *wrappedConn) finish(s *step, err error) error {
	e := *s
	e.phase, e.failed = ended, err != nil
	if err == nil {
		switch {
		case strings.HasPrefix(s.text, "BEGIN"):
			c.inTx = true
		case s.text == "COMMIT", s.text == "ROLLBACK":
			c.inTx = false
		}
	}
	if hookErr := c.w.emit(&e); hookErr != nil {
		return hookErr
	}
	return err
}

func (c *wrappedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	x, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, errors.New("the driver has no ExecContext")
	}
	var res driver.Result
	err := c.step(query, func() (err error) {
		res, err = x.ExecContext(ctx, query, args)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (c *wrappedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("the driver has no QueryContext")
	}
	s := &step{text: normalText(query), conn: c.number, pid: c.pid, inTx: c.inTx}
	if err := c.w.emit(s); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, query, args)
	if err != nil {
		return nil, c.finish(s, err)
	}
	return &wrappedRows{Rows: rows, conn: c, step: s}, nil
}

// wrappedRows ends its statement when the rows end: one that writes and returns rows is not
// done before.
type wrappedRows struct {
	driver.Rows
	conn *wrappedConn
	step *step
	done bool
}

func (r *wrappedRows) Next(into []driver.Value) error {
	err := r.Rows.Next(into)
	if err == nil || r.done {
		return err
	}
	r.done = true
	cause := err
	if errors.Is(err, io.EOF) {
		cause = nil
	}
	if finishErr := r.conn.finish(r.step, cause); finishErr != nil {
		return finishErr
	}
	return err
}

func (r *wrappedRows) Close() error {
	err := r.Rows.Close()
	if r.done {
		return err
	}
	r.done = true
	return r.conn.finish(r.step, err)
}

func (c *wrappedConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("the wrapper sees no prepared statement")
}

func (c *wrappedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	b, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("the driver has no BeginTx")
	}
	text := "BEGIN"
	if opts.ReadOnly {
		text = "BEGIN READ"
	}
	var tx driver.Tx
	began := false
	err := c.step(text, func() (err error) {
		tx, err = b.BeginTx(ctx, opts)
		began = err == nil
		return err
	})
	if err != nil {
		if began { // and a hook said that it did not
			err = errors.Join(err, tx.Rollback())
			c.inTx = false
		}
		return nil, err
	}
	return &wrappedTx{Tx: tx, conn: c}, nil
}

type wrappedTx struct {
	driver.Tx
	conn *wrappedConn
}

// Commit that a hook refuses ends the transaction all the same, as a server does that
// answers a commit with an error.
func (t *wrappedTx) Commit() error {
	ran := false
	err := t.conn.step("COMMIT", func() error {
		ran = true
		return t.Tx.Commit()
	})
	if !ran {
		err = errors.Join(err, t.Tx.Rollback())
		t.conn.inTx = false
	}
	return err
}

func (t *wrappedTx) Rollback() error {
	ran := false
	err := t.conn.step("ROLLBACK", func() error {
		ran = true
		return t.Tx.Rollback()
	})
	if !ran {
		err = errors.Join(err, t.Tx.Rollback())
	}
	t.conn.inTx = false
	return err
}

func (c *wrappedConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *wrappedConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *wrappedConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *wrappedConn) CheckNamedValue(v *driver.NamedValue) error {
	if n, ok := c.Conn.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

// --- the rules of a test

var errInjected = errors.New("injected failure")

// before runs do once, before the next statement that holds text runs. On a pool with one
// connection do works on another instance: this one may be inside a transaction.
func (w *world) before(text string, do func()) {
	w.t.Helper()
	w.once(text, func(s *step) bool { return s.phase == starting }, do)
}

func (w *world) once(text string, at func(s *step) bool, do func()) {
	w.t.Helper()
	var used atomic.Bool
	w.w.on(func(s *step) error {
		if at(s) && strings.Contains(s.text, text) && used.CompareAndSwap(false, true) {
			do()
		}
		return nil
	})
	w.mustMatch(text, &used)
}

func (w *world) mustMatch(text string, used *atomic.Bool) {
	w.t.Helper()
	w.t.Cleanup(func() {
		if !used.Load() {
			w.t.Errorf("no statement held %q: the rule of this test did nothing", text)
		}
	})
}

// after runs do once, when the next statement that holds text and the transaction around it
// have ended.
func (w *world) after(text string, do func()) {
	w.t.Helper()
	var found, used atomic.Bool
	var conn atomic.Int64
	w.w.on(func(s *step) error {
		if s.phase != ended {
			return nil
		}
		if !found.Load() && strings.Contains(s.text, text) && found.CompareAndSwap(false, true) {
			conn.Store(s.conn)
			if s.inTx {
				return nil
			}
		}
		if !found.Load() || s.conn != conn.Load() || s.inTx && s.text != "COMMIT" && s.text != "ROLLBACK" {
			return nil
		}
		if used.CompareAndSwap(false, true) {
			do()
		}
		return nil
	})
	w.mustMatch(text, &used)
}

// fail answers err to every statement that holds text, in place of running it, until undo.
func (w *world) fail(text string, err error) (undo func()) {
	w.t.Helper()
	var used atomic.Bool
	stop := w.w.on(func(s *step) error {
		if s.phase == starting && strings.Contains(s.text, text) {
			used.Store(true)
			return err
		}
		return nil
	})
	w.mustMatch(text, &used)
	return stop
}

// failNth makes the statement with that index, from now on and counted from 0, answer an
// error in place of running. failed reports whether there was one.
func (w *world) failNth(index int) (failed func() bool, stop func()) {
	var next, hit atomic.Int64
	stop = w.w.on(func(s *step) error {
		if s.phase == starting && next.Add(1) == int64(index)+1 {
			hit.Add(1)
			return errInjected
		}
		return nil
	})
	return func() bool { return hit.Load() == 1 }, stop
}

// statements lists what do ran on this instance.
func (w *world) statements(do func()) []string {
	w.t.Helper()
	from := len(w.w.steps())
	do()
	var out []string
	for _, s := range w.w.steps()[from:] {
		if s.phase == starting {
			out = append(out, s.text)
		}
	}
	return out
}

// --- two requests at one moment

// overlapLimit ends a test that hangs. No result depends on it.
const overlapLimit = 2 * time.Minute

const noOverlap = "the overlap did not happen"

// point is where a request stops: before its first write after statements that hold these
// texts have ended, one after another. It holds no lock there, and a program that reads
// first and writes without a condition has already read.
type point struct {
	w     *world
	after []string
}

func (w *world) past(texts ...string) point { return point{w, texts} }

// meet lets the requests go on together, once each stands at its point. Each has an instance
// of its own, so none waits for the connection of another.
func meet(t testing.TB, at ...point) { meetWithin(t, overlapLimit, at...) }

func meetWithin(t testing.TB, limit time.Duration, at ...point) {
	t.Helper()
	together := make(chan struct{})
	var arrived atomic.Int64
	for _, p := range at {
		var stood atomic.Bool
		var passed atomic.Int64
		p.w.w.on(func(s *step) error {
			n := int(passed.Load())
			switch {
			case s.phase == ended && n < len(p.after) && strings.Contains(s.text, p.after[n]):
				passed.Add(1)
			case s.phase == starting && n == len(p.after) && s.writes(p.w.app.dialect) && stood.CompareAndSwap(false, true):
				if arrived.Add(1) == int64(len(at)) {
					close(together)
				}
				wait(t, together, limit, "a request never came to its point")
			}
			return nil
		})
		t.Cleanup(func() {
			if !stood.Load() {
				t.Errorf("%s: a request never came to its point after %q", noOverlap, p.after)
			}
		})
	}
}

func wait(t testing.TB, c <-chan struct{}, limit time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-c:
	case <-timer.C:
		t.Errorf("%s: %s", noOverlap, what)
	}
}

// held is a transaction that stops right after one of its statements, with every lock it has
// taken.
type held struct {
	w        *world
	limit    time.Duration
	reached  chan struct{}
	resume   chan struct{}
	once     sync.Once
	pid      atomic.Int64
	released atomic.Int64
}

func (w *world) hold(text string) *held { return w.holdFor(w.t, overlapLimit, text) }

// holdFirst holds the next transaction right after its first write, whatever that is.
func (w *world) holdFirst() *held { return w.holdFor(w.t, overlapLimit, "") }

func (w *world) holdFor(t testing.TB, limit time.Duration, text string) *held {
	t.Helper()
	h := &held{w: w, limit: limit, reached: make(chan struct{}), resume: make(chan struct{})}
	var used atomic.Bool
	w.w.on(func(s *step) error {
		if s.phase == ended && s.inTx && !s.control() && !strings.HasPrefix(s.text, "SELECT") && strings.Contains(s.text, text) && used.CompareAndSwap(false, true) {
			h.pid.Store(s.pid)
			close(h.reached)
			wait(t, h.resume, limit, "nobody released a transaction that was held")
		}
		return nil
	})
	t.Cleanup(h.release)
	return h
}

func (h *held) wait(t testing.TB) {
	t.Helper()
	wait(t, h.reached, h.limit, "no transaction came to the statement that holds it")
}

func (h *held) release() {
	h.once.Do(func() {
		h.released.Store(stepSeq.Add(1))
		close(h.resume)
	})
}

// running is a request on a goroutine of its own.
type running struct {
	done chan struct{}
	got  answer
}

func started(do func() answer) *running {
	r := &running{done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.got = do()
	}()
	return r
}

func (r *running) join(t testing.TB) answer {
	t.Helper()
	wait(t, r.done, overlapLimit, "a request never ended")
	return r.got
}

// blocked starts a request on another instance and returns once it waits for a lock that h
// holds. It releases nothing. SQLite cannot be asked who waits: there the first write of the
// rival has begun, the write lock is held at that moment, and when the test ends the log must
// show that the write got no further before the release.
func (w *world) blocked(h *held, rival *world, do func() answer) *running {
	w.t.Helper()
	return blockedWithin(w.t, overlapLimit, h, rival, do)
}

func blockedWithin(t testing.TB, limit time.Duration, h *held, rival *world, do func() answer) *running {
	t.Helper()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	if rival.app.dialect == sqlstore.SQLite {
		sent := rival.watchFirstWrite(t, h)
		r := started(do)
		select {
		case <-sent:
		case <-r.done:
			t.Fatalf("%s: the rival ended with %d and wrote nothing", noOverlap, r.got.status)
		case <-timer.C:
			t.Fatalf("%s: the rival never wrote", noOverlap)
		}
		if !h.w.locked() {
			t.Fatalf("%s: nobody holds the write lock", noOverlap)
		}
		return r
	}
	r := started(do)
	for !h.w.blocks(h.pid.Load(), rival.processes()) {
		select {
		case <-r.done:
			t.Fatalf("%s: the rival ended with %d and never waited", noOverlap, r.got.status)
		case <-timer.C:
			t.Fatalf("%s: the rival was never blocked", noOverlap)
		default: // each question is a round trip to the server, so the loop needs no pause
		}
	}
	return r
}

// watchFirstWrite closes the channel when the next write of this instance is sent.
func (w *world) watchFirstWrite(t testing.TB, h *held) <-chan struct{} {
	t.Helper()
	sent := make(chan struct{})
	var first atomic.Bool
	var conn, went atomic.Int64
	w.w.on(func(s *step) error {
		switch {
		case s.phase == starting && s.writes(w.app.dialect) && first.CompareAndSwap(false, true):
			conn.Store(s.conn)
			close(sent)
		case s.phase == ended && first.Load() && s.conn == conn.Load():
			went.CompareAndSwap(0, s.seq)
		}
		return nil
	})
	t.Cleanup(func() {
		if at, let := went.Load(), h.released.Load(); first.Load() && (at == 0 || let == 0 || at < let) {
			t.Errorf("%s: the write of the rival did not wait for the release", noOverlap)
		}
	})
	return sent
}

// processes are the server processes this instance has sent a statement to.
func (w *world) processes() []int64 {
	var out []int64
	for _, s := range w.w.steps() {
		if s.pid != 0 && !slices.Contains(out, s.pid) {
			out = append(out, s.pid)
		}
	}
	return out
}
