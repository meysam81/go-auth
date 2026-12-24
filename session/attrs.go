package session

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// Attrs is application context sealed on the family row; never authorization.
type Attrs struct {
	Version uint16 // the application's schema version
	Data    []byte // at most 4096 bytes
	Rev     uint64 // read it back to SetAttrs
}

// MarshalJSON writes the version and the length, never Data. An application
// that sends Data somewhere reads the field.
func (a Attrs) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Version uint16 `json:"version"`
		Length  int    `json:"length"`
	}{a.Version, len(a.Data)})
}

// String returns the version and the length, never Data.
func (a Attrs) String() string {
	return fmt.Sprintf("session.Attrs[version %d, %d bytes]", a.Version, len(a.Data))
}

// GoString returns what String does.
func (a Attrs) GoString() string { return a.String() }

// Format writes what String returns, for every verb.
func (a Attrs) Format(f fmt.State, _ rune) {
	// A Format method has no way to report a failed write, and the writer fmt
	// passes never fails.
	if _, err := io.WriteString(f, a.String()); err != nil {
		return
	}
}

// LogValue returns the version and the length, never Data.
func (a Attrs) LogValue() slog.Value {
	return slog.GroupValue(slog.Uint64("version", uint64(a.Version)), slog.Int("length", len(a.Data)))
}
