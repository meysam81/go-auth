package session

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
)

// maxAttrs is the most bytes of Attrs.Data.
const maxAttrs = 4096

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

// Format writes what String returns, for every verb but %p and %w: fmt calls no
// method for those on a value that is neither a pointer nor an error, and prints
// the fields. go vet reports both.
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

var errTooLong = fmt.Errorf("session: the attributes are longer than %d bytes", maxAttrs)

// owner is the associated data of sealed attributes: a value moved to another
// subject, family or version does not open.
func owner(subject, family string, version uint16) []byte {
	return keyring.Frame([]byte(subject), []byte(family), binary.BigEndian.AppendUint16(nil, version))
}

func (m *Manager) sealAttrs(subject, family string, a Attrs) (keyring.Sealed, error) {
	sealed, err := m.cfg.Ring.Seal(purposeAttrs, owner(subject, family, a.Version), a.Data)
	if err != nil {
		return nil, infra("seal the attributes", err)
	}
	return sealed, nil
}

// openAttrs returns the attributes of r, and false when they do not open under the
// key they name, which ends the use of the session: they were moved or altered. A
// key the ring lacks is an infrastructure failure.
func (m *Manager) openAttrs(r *Record) (Attrs, bool, error) {
	a := Attrs{Version: r.AttrsVersion, Rev: r.AttrsRev}
	if len(r.Attrs) == 0 {
		return a, true, nil
	}
	if err := m.judgeable("the sealed attributes", r.Attrs); err != nil {
		return Attrs{}, false, err
	}
	data, err := m.cfg.Ring.Open(purposeAttrs, owner(r.Subject, r.Family, r.AttrsVersion), r.Attrs)
	a.Data = data
	return a, err == nil, nil
}

// SetAttrs seals a and writes it by compare-and-set on a.Rev.
//
// It returns [ErrConflict] when the family moved past a.Rev or has ended: verify
// the session again for the attributes it holds now. s is the session as
// verified.
func (m *Manager) SetAttrs(ctx context.Context, w AttrsWriter, s Session, a Attrs, now time.Time) error {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return err
	case w == nil:
		return errors.New("session: set attributes: the AttrsWriter is nil")
	case !storable(s.Family) || !storable(s.Subject):
		return errors.New("session: set attributes: the Session names no family or no subject")
	case len(a.Data) > maxAttrs:
		return errTooLong
	}
	sealed, err := m.sealAttrs(s.Subject, s.Family, a)
	if err != nil {
		return err
	}
	written, err := w.SetAttrs(ctx, s.Family, a.Rev, sealed, a.Version, now)
	if err != nil {
		return infra("set the attributes", err)
	}
	if !written {
		return ErrConflict
	}
	return nil
}
