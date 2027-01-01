package session

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Activation commits a pending mint or a pending rotation, named by its token digest.
type Activation struct {
	Family      string
	Digest      keyring.Digest  // the pending token
	Fingerprint amr.Fingerprint // non-empty on a rotation: restamp the family
}

// Rekey replaces the head token of a live family after a proof or a restamp.
type Rekey struct {
	Family           string
	Subject          string
	Generation       uint64   // applies only while this is the head
	Next             TokenRow // TokenCurrent, Generation + 1
	Methods          []amr.Method
	Proofs           []amr.Proof
	Fingerprint      amr.Fingerprint
	AuthTime         time.Time
	DropRotatedSince time.Time // rotated rows with RotatedAt at or after it are deleted
}

// Store is the core. Every method is atomic and linearizable against the writer.
// A store bound to a caller's transaction refuses Create, Activate and Rekey
// (and Rotate and EraseSuccessors, below) before it writes, with an error that
// matches no sentinel. Every other method runs either way.
//
// Every method that takes an instant refuses a zero one, with an error that
// matches no sentinel, before it touches storage: every expired family would
// pass a comparison against it. No method reads a clock. Instants are kept to
// the microsecond, digests are compared as bytes, and subjects and family ids
// are 1 to 255 bytes of valid UTF-8 without a NUL byte, compared as bytes.
//
// Every method that changes a family begins by updating that family's row,
// conditional on its state, which takes the row lock; it reads and writes token
// rows only after that, in the same transaction, so a statement after the lock
// sees what the previous holder committed. The lock order is the subject row,
// then family rows, in every method, so none can deadlock another. A store on
// SQLite begins the transaction immediate. A store without transactions does each
// method as one atomic script under the same conditions; its Purge may take two,
// when no session of the subject is usable after the first and a repeat completes
// it.
type Store interface {
	// Create inserts r and t as given (the manager passes both pending). It returns
	// ErrPurged for a purged subject and store.ErrDuplicate for a held family id or digest.
	//
	// The family and its token exist together or not at all, and never beside the
	// tombstone Purge leaves. The SQL shape is one transaction:
	//   INSERT INTO subjects (subject) VALUES (?)
	//     ON CONFLICT (subject) DO UPDATE ... WHERE purged_at IS NULL  -- no row: ErrPurged
	//   INSERT INTO families ...; INSERT INTO tokens ...
	Create(ctx context.Context, r Record, t TokenRow, now time.Time) error
	// Activate commits a. It reports false when the family is revoked, the
	// pending token is gone, or a pending family is late.
	//
	// It has one winner and never succeeds on a revoked family. The state of the
	// family tells a mint from a rotation. A pending family is a mint:
	//   UPDATE families SET state = active
	//     WHERE family = ? AND state = pending AND activate_by > :now  -- no row: false
	//   UPDATE tokens SET state = current WHERE digest = ? AND family = ? AND state = pending
	// An active and unexpired one is a rotation: lock its row, then
	//   UPDATE tokens SET state = current WHERE digest = ? AND family = ? AND state = pending  -- no row: false
	// set the previous current row rotated with rotated_at = :now, clear the
	// successor of every other rotated row, and on the family raise the
	// generation, set last_seen_at = :now and store the fingerprint.
	Activate(ctx context.Context, a Activation, now time.Time) (bool, error)
	// Get returns the family row, or store.ErrNotFound. It is one SELECT.
	Get(ctx context.Context, family string) (Record, error)
	// Lookup returns the token row matching any digest, compared as bytes, and
	// its family, or store.ErrNotFound. Both come from one snapshot:
	//   SELECT ... FROM tokens JOIN families USING (family) WHERE digest IN (...)
	Lookup(ctx context.Context, digests []keyring.Digest) (Record, TokenRow, error)
	// Rekey swaps the head token by compare-and-set on the generation:
	//   UPDATE families SET generation = generation + 1, methods = ?, proofs = ?,
	//     fingerprint = ?, auth_time = ?, last_seen_at = :now
	//     WHERE family = ? AND subject = ? AND state = active AND generation = ?
	//     AND expires_at > :now  -- no row: false
	// and in the same transaction it deletes the current row, a pending one and
	// the rotated ones with rotated_at >= DropRotatedSince, and inserts Next.
	Rekey(ctx context.Context, k Rekey, now time.Time) (bool, error)
	// Revoke ends one pending or active family of subject; false for another
	// subject's, an unknown and an ended family alike:
	//   UPDATE families SET state = revoked, attrs = NULL, revoked_at = :now
	//     WHERE family = ? AND subject = ? AND state IN (pending, active)
	// and in the same transaction it clears the successors of its tokens. What it
	// writes to end the family does not depend on how often the family rotated.
	Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error)
	// RevokeSubject ends every pending or active family of subject but except,
	// rotations in flight included, and returns how many it ended.
	//
	// It covers every family whose Create committed before the call and blocks a
	// concurrent Create until it commits: it upserts the subject row, keeping
	// purged_at, to take its lock, and then runs the statements of Revoke by
	// subject with AND family <> :except.
	RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error)
}

// RotateOutcome of a Rotate; the zero value refuses.
type RotateOutcome uint8

// The outcomes of Rotate.
const (
	RotateUnknown       RotateOutcome = iota // no such token in the family: refuse, no side effect
	RotateRotated                            // successor written pending; the presented token is still current
	RotateReplayed                           // inside the window: return the same successor
	RotateReuseDetected                      // the store has revoked the family in this step
	RotateRetry                              // another rotation of this token is in flight
	RotateRefused                            // family revoked, pending or expired, or the token never left the process
)

// Rotation asks to rotate the token Presented.
type Rotation struct {
	Family     string
	Presented  keyring.Digest
	Next       TokenRow       // TokenPending, Generation = presented + 1
	Successor  keyring.Sealed // nil when there is no grace
	Grace      time.Duration  // 0: a rotated token is always reuse
	Skew       time.Duration  // clock difference tolerated between instances, at both ends of the window
	PendingFor time.Duration  // Config.Deadline: a younger pending successor answers RotateRetry
}

// RotateResult is the answer of Rotate. Every field but Outcome is set on a replay only.
type RotateResult struct {
	Outcome         RotateOutcome
	Successor       keyring.Sealed // from the presented row
	SuccessorDigest keyring.Digest // the digest of the head token
	Generation      uint64         // of the head token
}

// Rotator is the refresh capability.
type Rotator interface {
	// Rotate is one decision under the family row lock. A replay writes nothing.
	// Refused on a bound handle: a rollback would undo a reuse detection.
	//
	// It locks the family, reads the row of Presented in Family and answers by
	// the first line that applies:
	//
	//   family not active, or now >= ExpiresAt                    RotateRefused
	//   no such token                                             RotateUnknown
	//   token pending                                             RotateRefused
	//   token current, a pending successor with
	//     now < its CreatedAt + PendingFor                        RotateRetry
	//   token current                                             RotateRotated
	//   token rotated, Grace is 0                                 RotateReuseDetected
	//   token rotated, now < RotatedAt - PendingFor - Skew        RotateRefused
	//   token rotated, now < RotatedAt + Grace + Skew, its
	//     generation is the head minus one, Successor present     RotateReplayed
	//   the same, Successor absent                                RotateRefused
	//   token rotated                                             RotateReuseDetected
	//
	// A number that is no RotateOutcome is a fault of the store and no answer.
	//
	// RotateRotated deletes any pending row, inserts Next and sets Successor on
	// the presented row, which stays current. RotateReuseDetected revokes the
	// family as Revoke does. No other outcome writes.
	Rotate(ctx context.Context, r Rotation, now time.Time) (RotateResult, error)
	// EraseSuccessors drops the sealed successors of tokens rotated before the
	// instant and returns how many it dropped. Refused on a bound handle: it locks
	// one family at a time.
	//
	// It finds the families with a successor on a token rotated before the
	// instant; then, one transaction each, it locks the family row and runs
	//   UPDATE tokens SET successor = NULL
	//     WHERE family = ? AND state = rotated AND rotated_at < ?
	//     AND successor IS NOT NULL
	// A token that holds none is neither written nor counted: a family keeps every
	// token it rotated.
	EraseSuccessors(ctx context.Context, rotatedBefore time.Time) (int, error)
}

// RotatingStore is what Refresh demands.
type RotatingStore interface {
	Store
	Rotator
}

// Toucher records the last visit; demanded when Config.TouchEvery is not NoTouch.
type Toucher interface {
	// Touch moves LastSeenAt of an active family forward, never back:
	//   UPDATE families SET last_seen_at = :seen
	//     WHERE family = ? AND state = active AND last_seen_at < :seen
	// No row is no error. It refuses a zero seen.
	Touch(ctx context.Context, family string, seen time.Time) error
}

// Lister reads a subject's families for a device list.
type Lister interface {
	// List returns active families with ExpiresAt after now, Attrs left empty. In
	// SQL it is one SELECT that does not read the attributes. The Redis store takes
	// two trips: a family that begins between them can be missing, so the list can
	// be empty when that family replaces the only one.
	List(ctx context.Context, subject string, now time.Time) ([]Record, error)
}

// Purger erases a subject.
type Purger interface {
	// Purge deletes the subject's families and tokens and leaves a tombstone
	// Create re-checks, as one unit.
	//
	// It upserts the subject row with purged_at, updates every family of the
	// subject, whatever its state, which takes every family lock, and only then
	// deletes the tokens of those families and the families. Tokens deleted
	// before the family is locked would miss the row a rotation is inserting.
	Purge(ctx context.Context, subject string, now time.Time) error
}

// AttrsWriter updates attributes in place.
type AttrsWriter interface {
	// SetAttrs applies only to an active, unexpired family still at rev:
	//   UPDATE families SET attrs = ?, attrs_version = ?, attrs_rev = attrs_rev + 1
	//     WHERE family = ? AND state = active AND attrs_rev = :rev AND expires_at > :now
	SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error)
}

// CredentialReader is the application's view of what a subject holds now.
type CredentialReader interface {
	// CredentialState reads the writer, never a replica; an error is never "holds nothing".
	CredentialState(ctx context.Context, subject string) (amr.CredentialState, error)
}
