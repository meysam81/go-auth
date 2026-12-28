package recovery

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Sheet is one generation of codes.
type Sheet struct {
	// Subject owns the codes: 1 to 255 bytes of UTF-8 without NUL.
	Subject string
	// ID is new for every generation. It is the fingerprint input.
	ID string
	// Digests are the codes, 8 to 20 of them, none in a form that spends.
	Digests []keyring.Digest
	// CreatedAt is when the sheet was generated.
	CreatedAt time.Time
}

// Status of the subject's sheet.
type Status struct {
	// SheetID is the Sheet.ID, never empty in an answer without an error.
	SheetID string
	// Remaining is how many codes are unused, 20 at most. A sheet with none left
	// is still the subject's sheet.
	Remaining int
	// CreatedAt is the Sheet.CreatedAt.
	CreatedAt time.Time
}

// Store holds one sheet per subject.
//
// It never reads a clock: every method that writes or finds a code is given now,
// and refuses a zero one before it touches storage, because the instant is
// written on the sheet and on a spent code, and a zero one reads as never. It
// refuses a subject that is empty, over 255 bytes, not valid UTF-8 or holding a
// NUL byte. Each refusal is an error that matches neither store.ErrNotFound nor
// store.ErrDuplicate. Subjects, ids and digests compare as bytes, and a digest is
// the whole value, version and key id included. Every field comes back as it was
// given, instants to the microsecond. A digest takes up to 66 bytes, an id 22. The
// digests of one call are one code under each key of a ring: one to four.
//
// Take the subject's lock first in every method that writes: a row that exists
// before the first sheet does, or an advisory lock. A row lock on the sheet is
// not enough: a removal that overlaps the first sheet of a subject finds no row
// to wait for and can delete the new codes and leave the sheet, and a caller that
// spends a code and takes the subject's lock later in one transaction deadlocks
// with a replacement. Write the sheet row before the codes are deleted: without
// the lock, two overlapping Replace transactions leave both sheets valid only when
// the codes are deleted before the sheet row is written. This was measured on
// PostgreSQL 17.12 at READ COMMITTED.
//
// The suite that proves a store is authtest/recoverytest.
type Store interface {
	// Replace leaves the subject with exactly the sheet s, every code of it
	// unused, however many callers race. A sheet that names a digest twice is
	// refused and changes nothing, with an error that matches neither
	// store.ErrNotFound nor store.ErrDuplicate: its code could be spent twice. So
	// is one that holds an empty digest, which would count a code that no one has.
	//
	// The SQL shape is one transaction: take the subject's lock; upsert the
	// subject's sheet row, which locks it against Spend; DELETE the subject's
	// codes; insert the new ones. Without transactions it is one script that
	// replaces the subject's key.
	Replace(ctx context.Context, s Sheet, now time.Time) error

	// Find returns the sheet's status if an unused code of the current sheet
	// matches one of the digests, else store.ErrNotFound. It writes nothing.
	//
	// The SQL shape is one SELECT of the codes joined to the sheet row; without
	// transactions, one read.
	Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (Status, error)

	// Spend marks one unused code of the current sheet that matches one of the
	// digests as used at now, and returns the sheet and what remains after it. Of
	// concurrent calls for one code one wins. No such code is store.ErrNotFound.
	//
	// The SQL shape is one transaction, the subject's lock first and then the
	// sheet row:
	//   UPDATE sheets SET id = id WHERE subject = :subject RETURNING id, created_at
	//   UPDATE codes SET used_at = :now
	//   WHERE subject = :subject AND digest IN (:digests) AND used_at IS NULL
	// judged by the affected rows, and then a count of the rest. Without
	// transactions it is one script. A read followed by a write accepts one code
	// twice.
	//
	// It may ride the caller's transaction, which then decides whether the code
	// stays spent.
	Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (Status, error)

	// Status returns the sheet, also when no code of it remains, else
	// store.ErrNotFound. No other error means that there is none.
	Status(ctx context.Context, subject string) (Status, error)

	// Delete removes the sheet and its codes. A subject without a sheet is no
	// error.
	//
	// The SQL shape is one transaction, the subject's lock first and then the
	// sheet row; without transactions, one script.
	Delete(ctx context.Context, subject string, now time.Time) error
}

// Generated is shown once.
type Generated struct {
	// SheetID is the id of the new sheet.
	SheetID string
	// Codes are what a person writes down, in four groups of four.
	Codes []keyring.Secret
}

// Verified is the fact a spent code proves.
type Verified struct {
	Subject   string
	Method    amr.Method // Config.Method
	Proof     amr.Proof  // amr.RecoveryInput and the bytes of the sheet id
	Remaining int        // the codes left on the sheet
	At        time.Time
}

// FingerprintInputs answers the recovery kind of a credential state: a sheet that
// exists is held, whatever remains on it. Call it without a status for a subject
// without a sheet.
//
// A status with an empty sheet id, such as the zero value an adapter passes by
// mistake, leaves the kind unanswered, which refuses the whole state. A store
// that failed is an error of the application's credential reader, never a call
// without a status.
func FingerprintInputs(current ...Status) amr.Inputs {
	held := make([][]byte, 0, len(current))
	for _, s := range current {
		held = append(held, []byte(s.SheetID)) // an empty id makes the answer unanswered
	}
	return amr.Held(held...)
}
