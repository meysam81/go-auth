package webauthnstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// base is what both stores run their statements on.
type base struct{ h sqlstore.Handle }

func newBase(constructor string, h sqlstore.Handle) (base, error) {
	if h.Dialect() == sqlstore.DialectUnset {
		return base{}, wrap(constructor, errors.New("the zero Handle: make one with sqlstore.New or sqlstore.NewTx"))
	}
	return base{h: h}, nil
}

// text returns q as the store's database reads it.
func (b *base) text(q sqlkit.Query) string { return q.Text(b.h.Dialect() == sqlstore.Postgres) }

// querier returns where a single statement runs. b is nil for a nil store.
func (b *base) querier() (sqlstore.DBTX, error) {
	if b == nil || b.h.Dialect() == sqlstore.DialectUnset {
		return nil, errors.New("a nil or zero store")
	}
	q := b.h.Querier()
	if q == nil {
		return nil, errors.New("a nil wrapper, or one that returned nil")
	}
	return q, nil
}

// locked runs fn as one unit that holds the subject's row from its first statement.
func (b *base) locked(ctx context.Context, subject string, fn func(ctx context.Context, q sqlstore.DBTX) error) error {
	return b.h.Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
		if _, err := sqlkit.LockSubject(ctx, q, b.h.Dialect() == sqlstore.Postgres, subject); err != nil {
			return err
		}
		return fn(ctx, q)
	})
}

func wrap(method string, err error) error { return fmt.Errorf("webauthnstore: %s: %w", method, err) }
