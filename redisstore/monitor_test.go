package redisstore

import (
	"bufio"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
)

// line is one command as the server saw it. A command that a script ran follows the
// call of the script and is marked lua.
type line struct {
	lua  bool
	args []string // the name first, in lower case
}

// monitor returns the commands the server ran for call: those that name part, and
// those of the scripts whose call names it.
func (s *server) monitor(t testing.TB, part string, call func()) []line {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // nothing depends on it
	in := bufio.NewReaderSize(conn, 1<<20)
	if _, err := conn.Write([]byte("MONITOR\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	if ok, err := in.ReadString('\n'); err != nil || strings.TrimSpace(ok) != "+OK" {
		t.Fatalf("MONITOR answered %q, %v", ok, err)
	}
	// The reader keeps up with the call, so the server need not keep the lines.
	end := name(t, "end-of-the-call-")
	type result struct {
		lines []line
		err   error
	}
	read := make(chan result, 1)
	go func() {
		var out []line
		ours := false
		for {
			if err := conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
				read <- result{err: err}
				return
			}
			text, err := in.ReadString('\n')
			if err != nil {
				read <- result{err: err}
				return
			}
			if strings.Contains(text, end) {
				read <- result{lines: out}
				return
			}
			l, err := parseLine(text)
			if err != nil {
				read <- result{err: err}
				return
			}
			if !l.lua {
				ours = strings.Contains(text, part)
			}
			if ours {
				out = append(out, l)
			}
		}
	}()
	call()
	if err := s.admin.Echo(t.Context(), end).Err(); err != nil {
		t.Fatal(err)
	}
	got := <-read
	if got.err != nil {
		t.Fatalf("reading MONITOR: %v", got.err)
	}
	return got.lines
}

// parseLine reads `+1700000000.000001 [0 127.0.0.1:1] "SET" "k" "v"`.
func parseLine(text string) (line, error) {
	_, rest, ok := strings.Cut(strings.TrimSpace(text), " [")
	if !ok {
		return line{}, strconv.ErrSyntax
	}
	from, rest, ok := strings.Cut(rest, "] ")
	if !ok {
		return line{}, strconv.ErrSyntax
	}
	l := line{lua: strings.HasSuffix(from, " lua")}
	for rest != "" {
		quoted, err := strconv.QuotedPrefix(rest)
		if err != nil {
			return line{}, err
		}
		arg, err := strconv.Unquote(quoted)
		if err != nil {
			return line{}, err
		}
		l.args = append(l.args, arg)
		rest = strings.TrimPrefix(rest[len(quoted):], " ")
	}
	if len(l.args) == 0 {
		return line{}, strconv.ErrSyntax
	}
	l.args[0] = strings.ToLower(l.args[0])
	return l, nil
}

// places says which arguments of a command are keys: one, or all from it on.
var places = map[string]struct {
	first int
	all   bool
}{
	"get": {1, false}, "set": {1, false}, "hget": {1, false}, "hmget": {1, false}, "hset": {1, false}, "hdel": {1, false}, "hincrby": {1, false},
	"pexpire": {1, false}, "pttl": {1, false}, "zcard": {1, false}, "zadd": {1, false}, "zrange": {1, false}, "zrangebyscore": {1, false}, "zrem": {1, false},
	"sadd": {1, false}, "srem": {1, false}, "sismember": {1, false},
	"del": {1, true}, "unlink": {1, true}, "exists": {1, true}, "mget": {1, true},
}

// A script that touches a key it did not declare works on a single node and breaks on
// a cluster whose slots move. The server shows every command of the suites.
func TestScripts_TouchOnlyDeclaredKeys(t *testing.T) { //nolint:paralleltest // it watches every command of the server
	s := open(t)
	c := raceClient(t)
	byName := map[string]*script{}
	for _, sc := range scripts() {
		byName[sc.sha], byName[sc.src] = sc, sc
	}
	seen := map[string]bool{}
	lines := s.monitor(t, "redisstore-test.", func() {
		t.Run("Flow", flowtest.Suite(flowHarness(t, c)))
		t.Run("Counter", attempttest.Suite(counterHarness(t, c)))
		t.Run("Session", sessiontest.Suite(sessionHarness(t, c)))
	})
	var caller string
	var declared []string
	inside := 0
	for _, l := range lines {
		if !l.lua {
			caller, declared = l.args[0], nil
			if sc := byName[argument(l.args, 1)]; sc != nil {
				caller = sc.name
				seen[sc.name] = true
				count, err := strconv.Atoi(l.args[2])
				if err != nil {
					t.Fatal(err)
				}
				declared = l.args[3 : 3+count]
			}
			continue
		}
		inside++
		at, ok := places[l.args[0]]
		if !ok {
			t.Fatalf("%s runs %s, and the test does not know where its keys are", caller, l.args[0])
		}
		keys := l.args[at.first:]
		if !at.all {
			keys = keys[:1]
		}
		for _, k := range keys {
			if !slices.Contains(declared, k) {
				t.Errorf("%s runs %s on a key it did not declare", caller, l.args[0])
			}
		}
	}
	for _, sc := range scripts() {
		if !seen[sc.name] {
			t.Errorf("the suites never ran %s", sc.name)
		}
	}
	if inside == 0 {
		t.Error("the server showed no command of a script")
	}
}

func argument(args []string, i int) string {
	if i >= len(args) {
		return ""
	}
	return args[i]
}
