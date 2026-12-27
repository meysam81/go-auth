package token

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
)

// Record is what a store keeps: never a token, only its keyed digest.
type Record struct {
	// Digest is the unique key, at most 66 bytes, compared as bytes.
	Digest  keyring.Digest
	Purpose Purpose
	// Subject is the key that invalidation works on, compared as bytes.
	Subject string
	// Binding holds application bytes bound to the token, at most 1 KiB. A nil
	// and an empty one are the same value.
	Binding   []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
	// UsedAt is zero while the token is unused.
	UsedAt time.Time
}

// Store is the core. Every method is one atomic unit, and never reads a clock:
// now is an argument. A record is live while its UsedAt is zero and its
// ExpiresAt is after now. Instants are kept to the microsecond.
//
// # Refusals
//
// Every method, those of [Importer] and [Finder] included, refuses a zero now
// before it touches storage: every expired record would pass as live. Every
// method that takes a subject refuses one that is empty, longer than 255 bytes,
// not valid UTF-8 or holding a NUL byte. Both are errors that match neither
// store.ErrNotFound nor store.ErrDuplicate.
//
// # The lock
//
// Every method that writes is one transaction that first takes the lock of the
// record's subject, and holds it until that transaction ends. On a store bound
// to the caller's transaction the method is a savepoint inside it: a method
// that fails leaves nothing of its own behind, and the lock is held to the
// caller's commit. A Consume that marked more than one record answers
// store.ErrNotFound and has not failed: its marks stay.
//
// The lock is a write of one row per subject, the first statement of the method:
//
//	INSERT INTO <locks> (subject, rev) VALUES (?, 1)
//	ON CONFLICT (subject) DO UPDATE SET rev = <locks>.rev + 1
//
// Consume knows the digests and not the subject:
//
//	INSERT INTO <locks> (subject, rev)
//	SELECT DISTINCT subject, 1 FROM <tokens> WHERE digest IN (...) AND purpose = ?
//	ON CONFLICT (subject) DO UPDATE SET rev = <locks>.rev + 1
//
// Its four properties:
//
//   - Without it two live tokens survive. Under READ COMMITTED two issues that
//     run at once each miss the insert the other has not committed.
//   - It is a row write, not an advisory lock or SELECT ... FOR UPDATE. A
//     transaction at a stricter level keeps its old snapshot after waiting; a
//     lock that changes no row lets it continue and leave two live tokens, and a
//     row write fails it instead.
//   - Consume takes it before it touches the token row. A transaction that
//     spends a token and then invalidates the others would otherwise deadlock
//     against a Replace, which holds the lock and wants the row. A record that
//     an Import commits between the lock and the UPDATE is spent without the lock
//     of its subject, and a transaction that then writes for that subject can
//     still deadlock (measured on PostgreSQL 17.12, error 40P01). The database
//     ends one of the two: an infrastructure error that grants nothing, and the
//     caller may repeat it.
//   - It is per subject and not per purpose, so a transaction that invalidates
//     several purposes of one subject takes one lock. One that handles several
//     subjects can still deadlock with another; the database ends one of them,
//     and it is repeated.
//
// A database with one writer at a time serializes these methods already. The
// lock statement is still first there, so that the write lock is taken before
// anything is read.
//
// A store without transactions runs each method as one script. The keys of one
// purpose then share a hash tag, so that a look-up by digest and an update by
// subject run in one.
//
// The conformance suite is authtest/tokentest.
type Store interface {
	// Insert adds r beside any other token. It returns store.ErrDuplicate, and
	// changes nothing, when the digest is held: by a live, a used or an expired
	// record, of any subject and purpose. The SQL shape, after the lock, where no
	// affected row is ErrDuplicate:
	//   INSERT INTO <tokens> (...) VALUES (...) ON CONFLICT (digest) DO NOTHING
	// As a script: refuse if the key of the digest exists; write it and add it to
	// the set of the subject.
	Insert(ctx context.Context, r Record, now time.Time) error

	// Replace marks every unused record of (r.Purpose, r.Subject) used at now and
	// inserts r. After it returns, r is the only unused record of the two. It
	// returns store.ErrDuplicate as Insert does, and then nothing changed. The SQL
	// shape, after the lock:
	//   UPDATE <tokens> SET used_at = :now
	//   WHERE purpose = :purpose AND subject = :subject AND used_at IS NULL
	// then the INSERT of Insert; a duplicate rolls the method back. As a script:
	// refuse a held digest before anything is written.
	Replace(ctx context.Context, r Record, now time.Time) error

	// Consume marks used every live record of p among digests and returns the only
	// one. Of any number of concurrent callers exactly one gets a record. A
	// missing, a used and an expired record and one of another purpose are all
	// store.ErrNotFound, and none of them is written to. The UsedAt of the returned
	// record is zero or now. A digest that is listed twice is one digest, and its
	// record one record.
	//
	// More than one live record is one secret held twice, perhaps for two subjects,
	// and nothing says whose it is. That is store.ErrNotFound too, for every caller,
	// and the marks stay: a record left live would be granted once the others are
	// gone. The SQL shape, after the lock, where more than one row is
	// store.ErrNotFound and the method still commits:
	//   UPDATE <tokens> SET used_at = :now
	//   WHERE digest IN (...) AND purpose = :purpose
	//     AND used_at IS NULL AND expires_at > :now
	//   RETURNING ...
	// It must not be a SELECT followed by an UPDATE. As a script: for each digest
	// check purpose, unused and unexpired, then mark; more than one is not found.
	Consume(ctx context.Context, p Purpose, digests []keyring.Digest, now time.Time) (Record, error)

	// Invalidate marks every unused record of (p, subject) used, expired ones
	// included, and returns how many of them were live. The SQL shape is the
	// UPDATE of Replace with RETURNING expires_at, counting those after now. As a
	// script: over the set of the subject.
	Invalidate(ctx context.Context, p Purpose, subject string, now time.Time) (int, error)
}

// Importer is the capability [Manager.Import] needs.
type Importer interface {
	// Import adds r unless the store holds any of digests, used or not; then it
	// returns store.ErrDuplicate and changes nothing. digests includes r.Digest.
	// The SQL shape, after the lock:
	//   SELECT 1 FROM <tokens> WHERE digest IN (...)
	// then the INSERT of Insert. As a script: refuse if the key of any digest
	// exists; then write as Insert does.
	Import(ctx context.Context, r Record, digests []keyring.Digest, now time.Time) error
}

// Finder is the capability [Manager.Check] needs: reading a live record without
// spending it.
type Finder interface {
	// Find returns the only live record of p among digests, else
	// store.ErrNotFound, also when there is more than one. A digest that is listed
	// twice is one digest. It writes nothing. The SQL shape, without a LIMIT that
	// would hide a second row:
	//   SELECT ... FROM <tokens>
	//   WHERE digest IN (...) AND purpose = :purpose
	//     AND used_at IS NULL AND expires_at > :now
	// As a script: the checks of Consume, without the mark.
	Find(ctx context.Context, p Purpose, digests []keyring.Digest, now time.Time) (Record, error)
}
