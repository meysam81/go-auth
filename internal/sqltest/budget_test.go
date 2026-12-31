package sqltest

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

const (
	// processBudget is how many connections to PostgreSQL one process of this
	// module opens at most: a suite and ten more. A server allows 100 and keeps
	// three, so two processes fit on one.
	processBudget = 44
	// childBudget is that of a child process of mutant.Run, whose pools are small.
	childBudget = 8
	childPool   = 4
	suitePool   = 34 // the 32 callers of a suite, each on its own connection, and two
)

// isChild reports whether mutant.Run started this process.
var isChild = func() bool { _, child := os.LookupEnv("GOAUTH_MUTANT"); return child }()

// waitForALock are the broken stores in which the call that a seam runs waits for a lock of
// the one it interrupts, which goes on when that call has had time to come to it.
var waitForALock = []string{"PurgeDeletesTokensFirst", "CreateWithoutTheLock", "ImportLooksAtItsOwnDigestOnly"}

// In every other one that call never waits. So when it is not back it is slow, and the
// broken call must not go on before it: both of its halves would see the same rows, and
// the suite would find nothing.
func init() {
	name := os.Getenv("GOAUTH_MUTANT")
	switch {
	case !isChild:
	case slices.Contains(waitForALock, name):
		mutant.Patience(10*time.Second, func() {})
	default:
		mutant.Patience(overlapLimit, func() { die(noOverlap) })
	}
}

var (
	connections = newBudget(map[bool]int{false: processBudget, true: childBudget}[isChild])
	opened      = &counter{}
)

// counter counts the open connections to PostgreSQL, and remembers the most there
// ever were.
type counter struct {
	mu        sync.Mutex
	now, most int
}

func (c *counter) add(n int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += n
	c.most = max(c.most, c.now)
}

func (c *counter) highest() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.most
}

// budget hands out shares of a number of connections, first come, first served.
type budget struct {
	mu      sync.Mutex
	size    int
	free    int
	waiting []*request
	holders map[string]bool
}

type request struct {
	n       int
	granted chan struct{}
}

func newBudget(size int) *budget {
	return &budget{size: size, free: size, holders: map[string]bool{}}
}

// take waits until n connections are free and gives them back when tb ends. A test
// asks once, for everything it opens: one that holds a share while it waits for the
// rest can wait for another that does the same.
func (b *budget) take(tb testing.TB, n int) {
	tb.Helper()
	name := tb.Name()
	b.mu.Lock()
	if n > b.size {
		b.mu.Unlock()
		tb.Fatalf("%d connections asked for, and the budget is %d", n, b.size)
	}
	for part := name; ; {
		if b.holders[part] {
			b.mu.Unlock()
			tb.Fatalf("%s holds a share of the connections already: a test asks once, for everything", part)
		}
		cut := strings.LastIndexByte(part, '/')
		if cut < 0 {
			break
		}
		part = part[:cut]
	}
	b.holders[name] = true
	r := &request{n: n, granted: make(chan struct{})}
	b.waiting = append(b.waiting, r)
	b.serve()
	b.mu.Unlock()
	tb.Cleanup(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.holders, name)
		b.free += n
		b.serve()
	})
	<-r.granted
}

// serve grants the requests that fit, in their order: a small one does not overtake
// a large one, which would never get its turn.
func (b *budget) serve() {
	for len(b.waiting) > 0 && b.waiting[0].n <= b.free {
		b.free -= b.waiting[0].n
		close(b.waiting[0].granted)
		b.waiting = b.waiting[1:]
	}
}

func (b *budget) queue() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.waiting)
}

// takeForChildren holds what the children of mutant.Run open on PostgreSQL, a
// budget of theirs for each that runs at a time. A child reserves nothing.
//
// The test that calls it must not be parallel. Its children wait for a slot of
// -parallel, and tests that wait for the connections it holds would keep them all.
func (b *budget) takeForChildren(tb testing.TB, child bool, variants, parallel int) {
	tb.Helper()
	if child {
		return
	}
	n := min(parallel, variants) * childBudget
	if n > b.size {
		tb.Fatalf("%d broken variants at a time need %d connections, and the budget is %d: run with a smaller -parallel", min(parallel, variants), n, b.size)
	}
	b.take(tb, n)
}

func parallelFlag(tb testing.TB) int {
	tb.Helper()
	n, err := strconv.Atoi(flag.Lookup("test.parallel").Value.String())
	if err != nil {
		tb.Fatal(err)
	}
	return n
}

// TestMain runs at most as many broken variants at a time as the budget has room for,
// on a machine of many processors too. It fails a run that ever held more connections
// than its budget, in whichever order its tests ran.
func TestMain(m *testing.M) {
	flag.Parse()
	const atOnce = processBudget / childBudget
	if parallel := flag.Lookup("test.parallel"); parallel.Value.(flag.Getter).Get().(int) > atOnce { //nolint:errcheck // testing declares an int
		if err := parallel.Value.Set(strconv.Itoa(atOnce)); err != nil {
			panic(err)
		}
	}
	focus()
	dir, err := ownRunDir()
	if err != nil {
		panic(err)
	}
	code := m.Run()
	if err = os.RemoveAll(dir); err != nil { // of "" it is nothing
		fmt.Println("FAIL: remove the databases of the run:", err)
		code = 1
	}
	if most := opened.highest(); most > connections.size {
		fmt.Printf("FAIL: %d connections to PostgreSQL were open at once, and the budget is %d\n", most, connections.size)
		code = 1
	}
	os.Exit(code)
}
