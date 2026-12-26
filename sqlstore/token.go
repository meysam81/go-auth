package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// TokenStore is a [token.Store], a [token.Finder] and a [token.Importer]. It reads no
// clock. A used or an expired record stays until its row is deleted; the package
// documentation has the statement for that.
type TokenStore struct{ h Handle }

var (
	_ token.Store    = (*TokenStore)(nil)
	_ token.Finder   = (*TokenStore)(nil)
	_ token.Importer = (*TokenStore)(nil)
)

// NewTokenStore returns a TokenStore on h.
func NewTokenStore(h Handle) (*TokenStore, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewTokenStore", err)
	}
	return &TokenStore{h: h}, nil
}

func (s *TokenStore) handle() Handle {
	if s == nil {
		return Handle{}
	}
	return s.h
}

const linkColumns = `digest, purpose, subject, binding, issued_at, expires_at, used_at`

var (
	putLinkRow = sqlkit.Q(`INSERT INTO goauth_tokens (` + linkColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (digest) DO NOTHING`)
	endUnused = sqlkit.Q(`UPDATE goauth_tokens SET used_at = ?
WHERE purpose = ? AND subject = ? AND used_at IS NULL`)
	endUnusedCounted = sqlkit.Q(`UPDATE goauth_tokens SET used_at = ?
WHERE purpose = ? AND subject = ? AND used_at IS NULL
RETURNING expires_at`)
)

// Statements over a list of digests.
const (
	lockOwners = `INSERT INTO goauth_subjects (subject, rev)
SELECT DISTINCT subject, 1 FROM goauth_tokens WHERE digest IN (...) AND purpose = ?
ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1`
	consumeLinks = `UPDATE goauth_tokens SET used_at = ?
WHERE digest IN (...) AND purpose = ? AND used_at IS NULL AND expires_at > ?
RETURNING ` + linkColumns
	liveLinks = `SELECT ` + linkColumns + ` FROM goauth_tokens
WHERE digest IN (...) AND purpose = ? AND used_at IS NULL AND expires_at > ?`
	heldLinks = `SELECT 1 FROM goauth_tokens WHERE digest IN (...)`
)

// Insert adds r beside any other token. It answers [store.ErrDuplicate], and changes
// nothing, while a row holds the digest, a used and an expired one included. It refuses
// an empty digest.
func (s *TokenStore) Insert(ctx context.Context, r token.Record, now time.Time) error {
	const method = "TokenStore.Insert"
	h := s.handle()
	_, row, err := h.tokenRow(&r, now)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) error {
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putLinkRow), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Replace ends every unused token of the purpose and subject and adds r, or answers as
// Insert does and changes nothing.
func (s *TokenStore) Replace(ctx context.Context, r token.Record, now time.Time) error {
	const method = "TokenStore.Replace"
	h := s.handle()
	at, row, err := h.tokenRow(&r, now)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) (err error) {
		if _, err = q.ExecContext(ctx, h.text(endUnused), at, string(r.Purpose), r.Subject); err != nil {
			return err
		}
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putLinkRow), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Import adds r unless a row holds one of digests, used or not: then it answers
// [store.ErrDuplicate] and changes nothing. It refuses an empty list, which would leave
// out the digest of r.
func (s *TokenStore) Import(ctx context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	const method = "TokenStore.Import"
	h := s.handle()
	_, row, err := h.tokenRow(&r, now)
	if err != nil {
		return failed(method, err)
	}
	if len(digests) == 0 {
		return failed(method, errors.New("no digests, and the list holds that of the record"))
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) (err error) {
		var one sqlkit.Integer
		var held bool
		held, err = sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(sqlkit.In(heldLinks, len(digests))), listed(nil, digests)...), &one)
		switch {
		case err != nil:
			return err
		case held:
			return store.ErrDuplicate
		}
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putLinkRow), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Consume marks every live token of the purpose among digests used and returns the only
// one, else [store.ErrNotFound]. More than one is one secret held twice: their marks are
// committed, and the answer is [store.ErrNotFound] too.
func (s *TokenStore) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	const method = "TokenStore.Consume"
	h := s.handle()
	_, at, err := h.tokenLookup(p, now)
	switch {
	case err != nil:
		return token.Record{}, failed(method, err)
	case len(digests) == 0:
		return token.Record{}, failed(method, store.ErrNotFound)
	}
	var found []token.Record
	if err = h.Atomic(ctx, func(ctx context.Context, q DBTX) (err error) {
		// The rows of the subjects come before those of the tokens, or a reset that spends
		// a token and then ends the others deadlocks with a Replace.
		lock, update := sqlkit.In(lockOwners, len(digests)), sqlkit.In(consumeLinks, len(digests))
		if _, err = q.ExecContext(ctx, h.text(lock), append(listed(nil, digests), string(p))...); err != nil {
			return err
		}
		found, err = readTokens(ctx, q, h.text(update), append(listed([]any{at}, digests), string(p), at)...)
		if err == nil && len(found) == 0 {
			err = store.ErrNotFound
		}
		return err
	}); err != nil {
		return token.Record{}, failed(method, err)
	}
	if len(found) != 1 {
		return token.Record{}, failed(method, store.ErrNotFound)
	}
	return found[0], nil
}

// Find returns the only live token of the purpose among digests, else
// [store.ErrNotFound], also when there is more than one. It writes nothing.
func (s *TokenStore) Find(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	const method = "TokenStore.Find"
	h := s.handle()
	q, at, err := h.tokenLookup(p, now)
	switch {
	case err != nil:
		return token.Record{}, failed(method, err)
	case len(digests) == 0:
		return token.Record{}, failed(method, store.ErrNotFound)
	}
	found, err := readTokens(ctx, q, h.text(sqlkit.In(liveLinks, len(digests))), append(listed(nil, digests), string(p), at)...)
	switch {
	case err != nil:
		return token.Record{}, failed(method, err)
	case len(found) != 1:
		return token.Record{}, failed(method, store.ErrNotFound)
	}
	return found[0], nil
}

// Invalidate ends every unused token of the purpose and subject, expired ones included,
// and returns how many of them were live.
func (s *TokenStore) Invalidate(ctx context.Context, p token.Purpose, subject string, now time.Time) (int, error) {
	const method = "TokenStore.Invalidate"
	h := s.handle()
	if _, err := h.ready(); err != nil {
		return 0, failed(method, err)
	}
	at, err := instantOf("now", now)
	if err != nil {
		return 0, failed(method, err)
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return 0, failed(method, err)
	}
	if err = sqlkit.CheckText("purpose", string(p)); err != nil {
		return 0, failed(method, err)
	}
	live := 0
	if err = h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		var rows *sql.Rows
		rows, err = q.QueryContext(ctx, h.text(endUnusedCounted), at, string(p), subject)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var expiresAt sqlkit.Integer
			if err := rows.Scan(&expiresAt); err != nil {
				return err
			}
			if int64(expiresAt) > at {
				live++
			}
			return nil
		})
	}); err != nil {
		return 0, failed(method, err)
	}
	return live, nil
}

// tokenRow checks what a method that stores r is given. It returns now, and the columns
// of r in the order of linkColumns.
func (h Handle) tokenRow(r *token.Record, now time.Time) (at int64, row []any, err error) {
	if _, err = h.ready(); err != nil {
		return 0, nil, err
	}
	if at, err = instantOf("now", now); err != nil {
		return 0, nil, err
	}
	if subjectErr := sqlkit.CheckSubject(r.Subject); subjectErr != nil {
		return 0, nil, subjectErr
	}
	if len(r.Digest) == 0 {
		return 0, nil, errors.New("empty digest")
	}
	if purposeErr := sqlkit.CheckText("purpose", string(r.Purpose)); purposeErr != nil {
		return 0, nil, purposeErr
	}
	issuedAt, err := instantOf("issued at", r.IssuedAt)
	if err != nil {
		return 0, nil, err
	}
	expiresAt, err := instantOf("expiry", r.ExpiresAt)
	if err != nil {
		return 0, nil, err
	}
	usedAt, err := optionalInstantOf("used at", r.UsedAt)
	if err != nil {
		return 0, nil, err
	}
	var binding any // NULL for a nil and an empty one, which are the same value
	if len(r.Binding) > 0 {
		binding = r.Binding
	}
	return at, []any{[]byte(r.Digest), string(r.Purpose), r.Subject, binding, issuedAt, expiresAt, usedAt}, nil
}

// tokenLookup checks what a look-up is given. It returns where a single statement runs,
// and now.
func (h Handle) tokenLookup(p token.Purpose, now time.Time) (DBTX, int64, error) {
	q, err := h.ready()
	if err != nil {
		return nil, 0, err
	}
	at, err := instantOf("now", now)
	if err != nil {
		return nil, 0, err
	}
	return q, at, sqlkit.CheckText("purpose", string(p))
}

// listed appends the digests to the arguments of a statement.
func listed(args []any, digests []keyring.Digest) []any {
	for _, d := range digests {
		args = append(args, []byte(d))
	}
	return args
}

// readTokens runs a statement that returns linkColumns and reads every row.
func readTokens(ctx context.Context, q DBTX, query string, args ...any) ([]token.Record, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var found []token.Record
	err = eachRow(rows, func() error {
		var r token.Record
		var digest []byte
		var purpose string
		var issuedAt, expiresAt sqlkit.Integer
		var usedAt sql.Null[sqlkit.Integer]
		if scanErr := rows.Scan(&digest, &purpose, &r.Subject, &r.Binding, &issuedAt, &expiresAt, &usedAt); scanErr != nil {
			return scanErr
		}
		if len(r.Binding) == 0 {
			r.Binding = nil
		}
		r.Digest, r.Purpose = digest, token.Purpose(purpose)
		r.IssuedAt, r.ExpiresAt, r.UsedAt = sqlkit.Time(int64(issuedAt)), sqlkit.Time(int64(expiresAt)), sqlkit.OptionalTime(usedAt)
		found = append(found, r)
		return nil
	})
	return found, err
}
