package challenge

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Counter names one budget. Session is empty except for the per-session step-up
// counter.
type Counter struct {
	Subject string
	Class   Class
	Session string
}

// Charge asks to take one attempt from a counter that allows Limit per Window.
type Charge struct {
	Counter Counter
	Limit   int
	Window  time.Duration
}

// Receipt is an attempt taken from one window, the only thing that can give it
// back.
type Receipt struct {
	Counter    Counter
	WindowEnds time.Time
}

// Outcome of a spend; the zero value refuses.
type Outcome uint8

// Outcomes of Spend and Charge.
const (
	OutcomeRefused   Outcome = iota // unknown, expired or superseded token
	OutcomeSpent                    // one attempt taken from everything asked
	OutcomeExhausted                // the challenge has no attempt left
	OutcomeLocked                   // a counter is full
)

// SpendRequest takes one attempt from a challenge and from every charge, or from
// none.
type SpendRequest struct {
	ID           string
	Token        keyring.Digest
	PerChallenge int
	Charges      []Charge // applied in this order
}

// SpendResult of Spend or Charge. Receipts is set on OutcomeSpent, RetryAt on
// OutcomeLocked.
type SpendResult struct {
	Outcome  Outcome
	Record   Record
	Receipts []Receipt
	RetryAt  time.Time
}

// Advance rewrites a live challenge and rotates its token.
type Advance struct {
	ID            string
	Subject       string         // of the record
	Session       string         // of the record
	Class         Class          // the class afterwards
	Token         keyring.Digest // applies only while this is the current digest
	Next          keyring.Digest
	Stage         string
	Methods       []amr.Method // the whole set afterwards
	Proofs        []amr.Proof  // the whole set afterwards
	Facts         []byte       // the whole value afterwards
	ExpiresAt     time.Time
	ResetAttempts bool
	Refund        []Receipt
}

// Store keeps challenges and attempt counters. What Create, Spend, Charge and
// Refund write must be committed when they return, so a store bound to a
// caller's transaction refuses those four before it writes: a rollback there
// would uncount a guess or keep back a returned attempt.
//
// Every method judges time by the now it is given and refuses a zero one with a
// plain error, before it touches storage: against the zero instant no challenge
// has expired and no window has closed. A subject has 1 to 255 bytes of UTF-8
// without a NUL byte; every method that takes one, inside a counter or a receipt
// too, refuses any other the same way. Subjects, sessions, actions, stages and
// digests are compared and kept as bytes. A store holds digests of 66 bytes,
// facts of 2 KiB, actions of 128 bytes and stages of 64.
//
// Create, Advance and Discard take the store's lock for the subject, in SQL as a
// statement of its own before the others, so that each sees what the last holder
// committed. Without it two moves into one slot, or a move into a slot whose
// Create has not committed, end in a unique violation, and a Discard misses a
// record that is being written. Measured on PostgreSQL 17.12 at READ COMMITTED.
//
// The library passes instants of whole microseconds, and a store keeps that.
type Store interface {
	// Create writes r as it is given, the attempt count included. There is at
	// most one challenge per (subject, class, session): r replaces an older one,
	// expired or not, in the same step, and that one's token and id are dead.
	//
	// In SQL, after the subject's lock: one INSERT ... ON CONFLICT (subject,
	// class, session) DO UPDATE of every column, to an empty value too: a column
	// that keeps the old one lets the new token stand for another action or stage.
	// Without transactions: one script on the key (subject, class, session) that
	// writes the record and its token index and drops the index of the record it
	// replaces.
	Create(ctx context.Context, r Record, now time.Time) error

	// Find returns the record whose current digest is one of tokens and whose
	// ExpiresAt is after now, else [store.ErrNotFound]. It writes nothing.
	//
	// In SQL: SELECT ... WHERE token IN (...) AND expires_at > ?. Without
	// transactions: read the index, then the record, and compare the digest of
	// the record with the one presented.
	Find(ctx context.Context, tokens []keyring.Digest, now time.Time) (Record, error)

	// Spend takes one attempt from the challenge and one from every charge, or
	// changes nothing: never more than PerChallenge or a Limit, however many
	// callers race. The answer is OutcomeSpent with the record as it stands after
	// and one receipt per charge, in the order of the charges.
	//
	// In SQL, one transaction: first UPDATE challenges SET attempts = attempts + 1
	// WHERE id = ? AND token = ? AND expires_at > ? AND attempts < ?, then one
	// upsert per charge, in order:
	//
	//	INSERT INTO counters (subject, class, session, used, window_ends)
	//	VALUES (?, ?, ?, 1, :now_plus_window)
	//	ON CONFLICT (subject, class, session) DO UPDATE SET
	//	  used        = CASE WHEN counters.window_ends <= :now THEN 1 ELSE counters.used + 1 END,
	//	  window_ends = CASE WHEN counters.window_ends <= :now THEN excluded.window_ends ELSE counters.window_ends END
	//	WHERE counters.window_ends <= :now OR counters.used < :limit
	//	RETURNING window_ends
	//
	// A statement that affects no row rolls all back. Without transactions: one
	// script.
	//
	// The counter is a row of its own. A cap computed as a sum over the
	// challenges of a subject lets two transactions each read the old sum and
	// both pass. A window starts at the first attempt after the previous one
	// ended, and later attempts do not extend it.
	//
	// After a refused statement the store has rolled back and reads why. No live
	// challenge with this id and token: OutcomeRefused. A live one at
	// PerChallenge: OutcomeExhausted. Else the charged counters whose window is
	// open and whose count has reached the limit are full: OutcomeLocked, and
	// RetryAt is the latest of their ends. A counter that was full can be free
	// again by then: with none full, OutcomeRefused.
	Spend(ctx context.Context, r SpendRequest, now time.Time) (SpendResult, error)

	// Advance rewrites the record, keeps its CreatedAt and HardExpiresAt, and
	// returns the receipts, as one unit. It applies only while a.Token is the
	// current digest, the record is of a.Subject and a.Session and live, and
	// a.ExpiresAt does not pass HardExpiresAt; otherwise it changes nothing and
	// answers false. A record of another subject or session is so answered as one
	// that is not there. It removes any other record of (subject, a.Class,
	// session). An empty Stage, Methods, Proofs or Facts replaces the old value
	// like any other. A receipt that no longer counts, see Refund, never refuses
	// the step.
	//
	// In SQL, one unit: the subject's lock; DELETE ... WHERE subject = ? AND
	// class = ? AND session = ? AND id <> ?; then UPDATE ... SET class = ?, ...
	// WHERE id = ? AND token = ? AND expires_at > ? AND hard_expires_at >= ? AND
	// subject = ? AND session = ?, where no row rolls the unit back, the delete
	// with it: a wrong name has pointed that one at the slot of somebody else.
	// Then the refunds. On a store bound to a caller's transaction the unit is a
	// savepoint, so a false answer leaves the caller's transaction as it was.
	// Without transactions: one script that moves the record and its token index to
	// the new key.
	Advance(ctx context.Context, a Advance, now time.Time) (bool, error)

	// Consume removes the live challenge with this id and digest, returns the
	// receipts and answers true, once. Otherwise it changes nothing and answers
	// false. A receipt that no longer counts, see Refund, never refuses it.
	//
	// In SQL, one transaction: DELETE ... WHERE id = ? AND token = ? AND
	// expires_at > ?, then the refunds. Without transactions: one script.
	//
	// It takes no lock for the subject, because it does not know it. A
	// transaction of the caller that runs Consume and then Discard can therefore
	// deadlock with a Create of the same subject. The database ends one of the
	// two with an error and keeps nothing of it: repeat that unit whole.
	Consume(ctx context.Context, id string, token keyring.Digest, refund []Receipt, now time.Time) (bool, error)

	// Charge is Spend without a challenge: it takes one attempt from every
	// charge or from none, and answers OutcomeSpent, OutcomeLocked or, when a
	// counter that was full is free again, OutcomeRefused. Record is the zero
	// value.
	//
	// In SQL: one transaction of the upserts of Spend. Without transactions: one
	// script.
	Charge(ctx context.Context, charges []Charge, now time.Time) (SpendResult, error)

	// Refund gives back one attempt per receipt, only inside the window it was
	// taken from and never below zero. A receipt of another window or of an
	// unknown counter changes nothing and is no error.
	//
	// In SQL, per receipt, in one transaction: UPDATE counters SET used = used - 1
	// WHERE subject = ? AND class = ? AND session = ? AND window_ends = ? AND
	// used > 0. Without transactions: one script.
	Refund(ctx context.Context, receipts []Receipt, now time.Time) error

	// Discard removes every challenge of the subject, of every class and session.
	// Counters stay as they are.
	//
	// In SQL, after the subject's lock: DELETE ... WHERE subject = ?. Without
	// transactions: one script per key.
	Discard(ctx context.Context, subject string, now time.Time) error
}
