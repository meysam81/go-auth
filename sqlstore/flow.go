package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
)

// FlowStore is a [store.FlowStore]. It reads no clock. A consumed flow keeps its id
// until its row is deleted; the package documentation has the statement for that.
type FlowStore struct{ h Handle }

var _ store.FlowStore = (*FlowStore)(nil)

// NewFlowStore returns a FlowStore on h. [FlowStore.Take] needs a handle that is not
// bound to a transaction.
func NewFlowStore(h Handle) (*FlowStore, error) {
	if err := h.check(); err != nil {
		return nil, fmt.Errorf("sqlstore: NewFlowStore: %w", err)
	}
	return &FlowStore{h: h}, nil
}

func (s *FlowStore) querier() (DBTX, error) {
	if s == nil {
		return nil, errors.New("nil FlowStore")
	}
	if err := s.h.check(); err != nil {
		return nil, err
	}
	q := s.h.Querier()
	if q == nil {
		return nil, errNoQuerier
	}
	return q, nil
}

var putFlow = sqlkit.Q(`INSERT INTO goauth_flows (id, kind, payload, expires_at) VALUES (?, ?, ?, ?)
ON CONFLICT (id) DO NOTHING`)

// Put stores f under id. It answers [store.ErrDuplicate] while a row holds id, one
// whose flow is consumed or expired included, and changes nothing then. It refuses
// what [store.FlowStore] says, a kind that is not UTF-8 text without a NUL byte, and
// a zero expiry.
func (s *FlowStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	q, err := s.querier()
	if err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", err)
	}
	if _, err = sqlkit.Instant(now); err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: now: %w", err)
	}
	if err = sqlkit.CheckKey("id", id); err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", err)
	}
	if f.Kind == "" {
		return errors.New("sqlstore: FlowStore.Put: empty kind")
	}
	if err = sqlkit.CheckText("kind", f.Kind); err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", err)
	}
	expiresAt, err := sqlkit.Instant(f.ExpiresAt)
	if err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: expiry: %w", err)
	}
	payload := f.Payload
	if payload == nil {
		payload = []byte{} // nil is NULL to a driver
	}
	res, err := q.ExecContext(ctx, putFlow.Text(s.h.d == Postgres), id, f.Kind, payload, expiresAt)
	if err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", err)
	}
	stored, err := sqlkit.OneRow(res)
	if err != nil {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", err)
	}
	if !stored {
		return fmt.Errorf("sqlstore: FlowStore.Put: %w", store.ErrDuplicate)
	}
	return nil
}

var takeFlow = sqlkit.Q(`UPDATE goauth_flows SET used_at = ?
WHERE id = ? AND kind = ? AND used_at IS NULL AND expires_at > ?
RETURNING kind, payload, expires_at`)

// Take fetches and consumes the flow of this kind stored under id, in one
// statement. It is refused on a handle bound to a transaction, whose rollback would
// make the flow usable again: take it with an unbound store, or with
// [store.TakeFirst] when what follows runs in a transaction. An id that Put refuses
// is not found, on every database alike.
func (s *FlowStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	q, err := s.querier()
	if err != nil {
		return store.Flow{}, fmt.Errorf("sqlstore: FlowStore.Take: %w", err)
	}
	if boundErr := s.h.refuseBound("FlowStore.Take"); boundErr != nil {
		return store.Flow{}, boundErr
	}
	at, err := sqlkit.Instant(now)
	if err != nil {
		return store.Flow{}, fmt.Errorf("sqlstore: FlowStore.Take: now: %w", err)
	}
	if sqlkit.CheckKey("id", id) != nil || sqlkit.CheckText("kind", kind) != nil {
		return store.Flow{}, fmt.Errorf("sqlstore: FlowStore.Take: %w", store.ErrNotFound)
	}
	var f store.Flow
	var expiresAt sqlkit.Integer
	err = q.QueryRowContext(ctx, takeFlow.Text(s.h.d == Postgres), at, id, kind, at).Scan(&f.Kind, &f.Payload, &expiresAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return store.Flow{}, fmt.Errorf("sqlstore: FlowStore.Take: %w", store.ErrNotFound)
	case err != nil:
		// Scan may have filled f: the row was read, and the commit then failed.
		return store.Flow{}, fmt.Errorf("sqlstore: FlowStore.Take: %w", err)
	}
	f.ExpiresAt = sqlkit.Time(int64(expiresAt))
	return f, nil
}
