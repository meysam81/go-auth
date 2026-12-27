package store

import (
	"context"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// ErrNotFound answers a missing, expired or consumed record alike. The cases
// are indistinguishable by design, and no authentication path surfaces it.
var ErrNotFound = errors.New("store: not found")

// ErrDuplicate means the unique key the method names is held, and nothing
// else.
var ErrDuplicate = verdicts.Register(errors.New("store: duplicate"))

// Flow is one piece of ceremony state, which the application persists without
// interpreting. Its zero value has an expiry in the past and is never
// returned.
type Flow struct {
	Kind      string    // which ceremony wrote it; a Take names it; it versions the payload
	Payload   []byte    // library-owned, or the application's for its own flows
	ExpiresAt time.Time // usable while now is before it
}

// FlowStore is single-use storage for ceremony state. It never reads a clock:
// both methods judge expiry by the now they are given.
//
// It holds ids of up to 255 bytes, compared as bytes (a case-insensitive
// collation merges distinct ids), kinds of up to 64 bytes, and payloads of at
// least 64 KiB, byte for byte.
//
// Both methods refuse a zero now before they touch storage: every flow, an
// expired one included, would pass a comparison against it. That refusal, and
// each refusal of Put below, is an error that matches neither [ErrNotFound]
// nor [ErrDuplicate].
type FlowStore interface {
	// Put stores f under id. While a flow stored under id has not expired at
	// now, consumed or not, it returns [ErrDuplicate] and changes nothing:
	// this is what makes an id the application derives single-use. Whether an
	// id whose flow has expired may be stored again is unspecified, and a Put
	// of a flow that does not expire after now may succeed. Of concurrent Puts
	// of one id, exactly one stores.
	//
	// It refuses an empty id, one longer than 255 bytes, one that is not valid
	// UTF-8 or holds a NUL byte, and an empty Kind.
	//
	// The SQL shape is one statement, where no affected row is ErrDuplicate:
	//   INSERT INTO flows (id, kind, payload, expires_at) VALUES (?, ?, ?, ?)
	//   ON CONFLICT (id) DO NOTHING
	//
	// A store without transactions does each method as one atomic script. Put
	// deletes a key whose flow has expired before it writes, or the consumed
	// mark of the old flow stays on the new one, and gives the key a lifetime
	// of ExpiresAt minus now plus at least a minute. Take sets the mark and
	// keeps that lifetime. The lifetime only collects garbage: now decides
	// expiry.
	Put(ctx context.Context, id string, f Flow, now time.Time) error

	// Take fetches and consumes, in one atomic step, the flow of this kind
	// stored under id. A flow is usable until its ExpiresAt, not at it.
	// Missing, expired, consumed and of another kind all return [ErrNotFound],
	// and none of them writes: the difference is an oracle, and a flow of
	// another kind stays usable. The returned Flow equals the stored one, its
	// instant kept to the microsecond.
	//
	// Of concurrent calls, at most one receives the flow. Take MUST NOT be a
	// Get followed by a Delete: on a READ COMMITTED database two callers would
	// both observe the flow unused and both succeed. It MUST NOT delete the
	// row either, or a later Put would accept the id again. The SQL shape is
	//   UPDATE flows SET used_at = :now
	//   WHERE id = :id AND kind = :kind AND used_at IS NULL AND expires_at > :now
	//   RETURNING kind, payload, expires_at
	// On a database without RETURNING, run the same UPDATE, check that it
	// affected one row, and read that row in the same transaction.
	Take(ctx context.Context, id, kind string, now time.Time) (Flow, error)
}
