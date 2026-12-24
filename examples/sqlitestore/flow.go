package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/store"
)

// maxFlowID is the longest id the flows table holds, in bytes.
const maxFlowID = 255

// FlowStore is a [store.FlowStore] on the flows table. It reads no clock.
type FlowStore struct {
	db *sql.DB
}

var _ store.FlowStore = (*FlowStore)(nil)

// NewFlowStore returns a FlowStore on cfg.DB.
func NewFlowStore(cfg Config) (*FlowStore, error) {
	if cfg.DB == nil {
		return nil, errors.New("sqlitestore: Config.DB is required")
	}
	return &FlowStore{db: cfg.DB}, nil
}

// putFlow inserts and never upserts: a row that holds the id, consumed or
// not, is kept, and the statement affects no row. The primary key decides in
// the same statement, so of two concurrent Puts one stores and neither
// overwrites the other.
const putFlow = `INSERT INTO flows (id, kind, payload, expires_at)
VALUES (:id, :kind, :payload, :expires_at)
ON CONFLICT (id) DO NOTHING`

// Put stores f under id. It returns [store.ErrDuplicate] while a row holds id,
// consumed or not, and leaves that row untouched; an expired id is free again
// once the application purges its row. A zero ExpiresAt is refused.
func (s *FlowStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	if err := refusePut(id, f.Kind, now); err != nil {
		return err
	}
	payload := f.Payload
	if payload == nil {
		payload = []byte{} // a nil []byte binds as NULL; an empty payload is an empty BLOB
	}
	res, err := s.db.ExecContext(ctx, putFlow,
		sql.Named("id", id),
		sql.Named("kind", f.Kind),
		sql.Named("payload", payload),
		sql.Named("expires_at", timeArg(f.ExpiresAt)))
	if err != nil {
		return fmt.Errorf("sqlitestore: put flow: %w", err)
	}
	stored, err := res.RowsAffected()
	switch {
	case err != nil:
		return fmt.Errorf("sqlitestore: put flow: %w", err)
	case stored == 0:
		return fmt.Errorf("sqlitestore: put flow: %w", store.ErrDuplicate)
	}
	return nil
}

// refusePut returns why Put must not store a flow with these arguments, or
// nil. The checks run before the statement: a zero now would pass every
// comparison with an expiry, and SQLite would accept an id that another
// database refuses. No refusal matches a sentinel of the store package.
func refusePut(id, kind string, now time.Time) error {
	switch {
	case now.IsZero():
		return errors.New("sqlitestore: put flow: zero now")
	case id == "":
		return errors.New("sqlitestore: put flow: empty id")
	case len(id) > maxFlowID:
		return errors.New("sqlitestore: put flow: id longer than 255 bytes")
	case !utf8.ValidString(id):
		return errors.New("sqlitestore: put flow: id is not valid UTF-8")
	case strings.ContainsRune(id, 0):
		return errors.New("sqlitestore: put flow: id holds a NUL byte")
	case kind == "":
		return errors.New("sqlitestore: put flow: empty kind")
	}
	return nil
}

// takeFlow consumes and reads the flow in one statement, and its WHERE clause
// is the whole single-use rule. SQLite runs one writer at a time; of
// concurrent Takes, the first UPDATE matches the row and the rest find
// used_at set and match nothing. A SELECT before the UPDATE would let every
// caller see the flow unused. On a database without UPDATE ... RETURNING,
// run the UPDATE alone, check that it affected one row, then SELECT the
// columns: only the caller that consumed the row reads it.
const takeFlow = `UPDATE flows SET used_at = :now
WHERE id = :id AND kind = :kind AND used_at IS NULL AND expires_at > :now
RETURNING kind, payload, expires_at`

// Take consumes the flow of kind stored under id and returns it. A missing,
// expired or consumed flow, and one of another kind, are [store.ErrNotFound]
// alike and write nothing: one statement decides all four, so neither the
// error nor the work done tells them apart.
func (s *FlowStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	if now.IsZero() {
		return store.Flow{}, errors.New("sqlitestore: take flow: zero now")
	}
	var (
		f         store.Flow
		expiresAt int64
	)
	err := s.db.QueryRowContext(ctx, takeFlow,
		sql.Named("id", id),
		sql.Named("kind", kind),
		sql.Named("now", now.UnixMicro())).
		Scan(&f.Kind, &f.Payload, &expiresAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return store.Flow{}, fmt.Errorf("sqlitestore: take flow: %w", store.ErrNotFound)
	case err != nil:
		return store.Flow{}, fmt.Errorf("sqlitestore: take flow: %w", err)
	}
	f.ExpiresAt = time.UnixMicro(expiresAt).UTC()
	return f, nil
}
