//go:build linux || darwin

package sqltest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// stallEnv names, in the environment of a child process, the file whose locks it holds.
const stallEnv = "GOAUTH_TEST_HELPER_STALL"

// TestHelperStall stands for a process that stops while it holds the read marks of
// SQLite's WAL index, until its standard input ends.
func TestHelperStall(t *testing.T) {
	t.Parallel()
	path := os.Getenv(stallEnv)
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: the parent names it
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // the process ends with it
	// Bytes 123 to 127 of the file are the locks on the read marks.
	if err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK, Start: 123, Len: 5}); err != nil {
		t.Fatal(err)
	}
	fmt.Println("held")
	if _, err = io.Copy(io.Discard, os.Stdin); err != nil {
		t.Error(err)
	}
}

// The busy timeout covers the queue of writers and not the short locks of the WAL
// index: SQLite gives those ten seconds of its own. Whoever stops with one of them in
// its hands, on a disk that stands still say, makes every other call fail. It is an
// error of the database like any other, and nothing is written.
func TestBusy_StalledIndexIsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{})
	s := newStores(t, p.handle(t))
	w := seed(t, s, 1)
	was := p.snapshot(t)
	var number, name, path string
	if err := p.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&number, &name, &path); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), bin, "-test.run=^TestHelperStall$") //nolint:gosec // G204: this test binary
	child.Env = append(os.Environ(), stallEnv+"="+path+"-shm")
	resume, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	if line, readErr := bufio.NewReader(out).ReadString('\n'); line != "held\n" {
		t.Fatalf("the child says %q, %v", line, readErr)
	}
	err = s.creds.Insert(t.Context(), w.fresh.credential())
	requireFault(t, "Insert beside a stalled process", nil, err)
	if err == nil || !strings.Contains(err.Error(), "locking protocol") {
		t.Errorf("Insert = %v, want SQLITE_PROTOCOL", err)
	}
	if err = errors.Join(resume.Close(), child.Wait()); err != nil {
		t.Fatal(err)
	}
	p.requireUnchanged(t, "a stalled index", was)
	if err = s.creds.Insert(t.Context(), w.fresh.credential()); err != nil {
		t.Errorf("Insert once the process goes on: %v", err)
	}
}
