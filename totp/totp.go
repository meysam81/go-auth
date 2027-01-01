package totp

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// State of an enrolment. The sealed secret authenticates pending against
// confirmed; Disabled, Failures and LastStep are plain fields the store is
// trusted with. The numbers are persisted and never change.
type State uint8

const (
	// StateUnset is the zero value. It is never stored, and a record that has it
	// is refused.
	StateUnset State = iota
	// Pending is not usable until a code proves possession.
	Pending
	// Enabled is the subject's authenticator.
	Enabled
	// Disabled had too many consecutive failures. It is still held; the subject
	// enrolls again.
	Disabled
)

// Record is one secret of one subject.
type Record struct {
	// Subject owns the secret: 1 to 255 bytes of UTF-8 without NUL.
	Subject string
	// ID is new for every enrolment. It is the fingerprint input.
	ID string
	// Secret is sealed to Subject, ID and whether the record is pending.
	Secret keyring.Sealed
	// State is never StateUnset in a stored record.
	State State
	// LastStep is the highest time step accepted.
	LastStep uint64
	// Failures counts the consecutive attempts not yet cleared by a success.
	Failures int
	// CreatedAt is when the secret was enrolled.
	CreatedAt time.Time
	// ConfirmedAt is zero while the record is pending.
	ConfirmedAt time.Time
	// ExpiresAt is set on a pending record only.
	ExpiresAt time.Time
}

// Store holds, per subject, at most one pending record and one current
// (enabled or disabled) record: the key is subject and slot. The two never have
// the same id, so that an id names one of them in every method that takes it.
//
// It never reads a clock: every method that depends on the time is given now,
// and refuses a zero one before it touches storage, because against the zero
// instant a pending secret never expires. It refuses a subject that is empty,
// over 255 bytes, not valid UTF-8 or holding a NUL byte. Each refusal is an
// error that matches neither store.ErrNotFound nor store.ErrDuplicate. Subjects
// and ids compare as bytes. Every field comes back as it was given, instants to
// the microsecond. A sealed secret takes up to 138 bytes, an id 22.
//
// What CountAttempt and AdvanceStep write is committed when they return,
// whatever happens to the request: a rolled-back failure is a free guess, and a
// rolled-back step is a replayable code. A store bound to a caller's transaction
// refuses AdvanceStep, and CountAttempt on an enabled record; a count on a
// pending record may ride one, so that Confirm can.
//
// The suite that proves a store is authtest/totptest.
type Store interface {
	// PutPending writes r as the pending record of its subject. It replaces any
	// pending record and never touches the current one.
	//
	// The SQL shape is an upsert on the pending slot; without transactions, one
	// write of the pending key.
	PutPending(ctx context.Context, r Record, now time.Time) error

	// Pending returns the pending record, usable until its ExpiresAt and not at
	// it. A missing or an expired one is store.ErrNotFound.
	Pending(ctx context.Context, subject string, now time.Time) (Record, error)

	// Current returns the enabled or disabled record. None is
	// store.ErrNotFound, and no other error means that there is none.
	Current(ctx context.Context, subject string) (Record, error)

	// CountAttempt adds one to Failures only while it is below max, on the
	// record id, which is enabled, or pending and not expired at now. An enabled
	// record that reaches max is disabled in the same step; a pending one never
	// is. It returns the new count when it counted; a record that it may not
	// count on is false and no error.
	//
	// The SQL shape is one statement, where no returned row is false:
	//   UPDATE totp SET failures = failures + 1,
	//     state = CASE WHEN state = 2 AND failures + 1 >= :max THEN 3 ELSE state END
	//   WHERE subject = :subject AND id = :id AND state IN (1, 2)
	//     AND failures < :max AND (state <> 1 OR expires_at > :now)
	//   RETURNING failures
	// Without transactions it is one script. A read followed by a write lets
	// concurrent guesses pass the cap.
	//
	//nolint:revive // max is the name the contract gives; an implementation may choose another
	CountAttempt(ctx context.Context, subject, id string, max int, now time.Time) (failures int, counted bool, err error)

	// AdvanceStep applies only when step is greater than LastStep, on the record
	// id, enabled or disabled. It stores step, sets Enabled and clears Failures.
	// Anything else is false and no error.
	//
	// It takes a disabled record: one is reached by the attempt that itself took
	// the last place, or by one counted before a later attempt took it.
	//
	// The SQL shape is one statement, where no changed row is false:
	//   UPDATE totp SET last_step = :step, failures = 0, state = 2
	//   WHERE subject = :subject AND id = :id AND state IN (2, 3) AND last_step < :step
	// Without transactions it is one script. A read followed by a write accepts
	// one code twice.
	AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error)

	// Enable promotes the pending record id, unless it has expired at now, to the
	// current one: enabled, with secret and step, no failures, ConfirmedAt now,
	// CreatedAt kept and no expiry. It removes the previous current record and
	// empties the pending slot. All of it happens or nothing, and of concurrent
	// calls one wins. Anything else is false and no error.
	//
	// The SQL shape is one transaction, where no deleted row is false:
	//   DELETE FROM totp WHERE subject = :subject AND id = :id AND state = 1
	//     AND expires_at > :now RETURNING created_at
	// and, when it returned a row, an upsert of the current slot. Without
	// transactions it is one script.
	Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error)

	// Reseal replaces the sealed bytes of the record id, in whichever slot it is
	// and whatever its state, only while they equal old. Nothing else changes.
	// Anything else is false and no error.
	//
	// The SQL shape is one statement, where no changed row is false:
	//   UPDATE totp SET secret = :sealed
	//   WHERE subject = :subject AND id = :id AND secret = :old
	// Without transactions it is one script.
	Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error)

	// Delete removes both slots. A subject with neither is no error. It may ride
	// the caller's transaction.
	//
	// A removal that overlaps an Enable leaves nothing behind. In SQL that is two
	// statements in one transaction, the pending row first:
	//   DELETE FROM totp WHERE subject = :subject AND state = 1
	//   DELETE FROM totp WHERE subject = :subject
	// The first waits for an Enable that holds the pending row, and the second
	// looks again and sees the current record that Enable wrote. One statement
	// does not: on PostgreSQL 17 at its default isolation it answers no error and
	// the new record stays.
	Delete(ctx context.Context, subject string, now time.Time) error
}

// Importer is the capability of a store that can take a secret enrolled
// elsewhere.
type Importer interface {
	// Insert writes the enabled record r only if the subject has no current one,
	// enabled or disabled, else store.ErrDuplicate. It leaves a pending one alone.
	//
	// The SQL shape is one statement, where no inserted row is ErrDuplicate:
	//   INSERT ... ON CONFLICT (subject, slot) DO NOTHING
	// Without transactions it is one script.
	Insert(ctx context.Context, r Record, now time.Time) error
}

// Enrolment is shown once.
type Enrolment struct {
	// ID is the id of the pending record.
	ID string
	// Secret is base32 without padding, for a person to type.
	Secret keyring.Secret
	// URI is the otpauth URI. The application renders any QR code.
	URI keyring.Secret
	// ExpiresAt is when Confirm stops accepting the secret.
	ExpiresAt time.Time
}

// Verified is the fact a code proves.
type Verified struct {
	Subject string
	Method  amr.Method // amr.OTP
	Proof   amr.Proof  // amr.TOTPInput and the bytes of the record id
	At      time.Time
}

// FingerprintInputs answers the TOTP kind of a credential state: every enabled
// or disabled record is held, and a pending one is not.
//
// A record with an unset or undefined state or an empty id, such as the zero
// value an adapter passes by mistake, leaves the kind unanswered, which refuses
// the whole state. A store that failed is an error of the application's
// credential reader, never a call without a record.
func FingerprintInputs(current ...Record) amr.Inputs {
	held := make([][]byte, 0, len(current))
	for i := range current {
		if current[i].ID == "" {
			return amr.Inputs{}
		}
		switch current[i].State {
		case Pending:
		case Enabled, Disabled:
			held = append(held, []byte(current[i].ID))
		default:
			return amr.Inputs{}
		}
	}
	return amr.Held(held...)
}
