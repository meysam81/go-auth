package sqlstore

import (
	"database/sql"
	"errors"
	"testing"
)

// When a context ends, database/sql closes the connection of a transaction on a goroutine
// of its own. A Raw that begins at that moment passes the check for a closed connection
// and then finds none, as it finds none in the zero Conn, and panics (Go 1.26.12): the
// request whose client had gone would have taken down whatever runs it (CWE-362).
func TestDiscard_AConnectionThatIsClosedAtThatMoment(t *testing.T) {
	t.Parallel()
	discard(&sql.Conn{})
}

// What discard keeps back is that alone: the panic of a unit's function goes on.
func TestDiscard_KeepsThePanicOfTheUnit(t *testing.T) {
	t.Parallel()
	errUnit := errors.New("the unit")
	defer func() {
		if r := recover(); r != any(errUnit) {
			t.Errorf("recovered %v, want what the unit panicked with", r)
		}
	}()
	defer discard(&sql.Conn{})
	func() {
		defer func() { discard(&sql.Conn{}) }()
		panic(errUnit)
	}()
}
