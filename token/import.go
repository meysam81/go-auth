package token

import (
	"context"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// ImportRequest describes a secret the application issued itself and still
// holds in plaintext.
type ImportRequest struct {
	Token     keyring.Secret // required
	Subject   string         // required, 1 to 255 bytes of UTF-8 without NUL
	Binding   []byte         // optional, at most 1 KiB
	IssuedAt  time.Time      // required, before ExpiresAt
	ExpiresAt time.Time      // required, after now and at most 30 days after it
}

// Import moves one such secret into the store, once.
//
// The string obeys the rule of a presented token, so moving in a secret that
// could never verify fails at once. When the store holds the digest of the
// secret under any key of the ring, spent or not, the error matches
// store.ErrDuplicate: the secret was moved before. Remove no key from the ring
// while the plaintext source can still be read again, or a spent secret comes
// back to life.
//
// The same happens on an instance whose ring lacks the key a secret was moved in
// under, because it has not received that key yet or was rolled back: a second
// Import there does not see the first, and a secret that was spent can be used once
// more. Nothing in the store shows it. The rule of package keyring prevents it: a key
// reaches every instance before any instance writes under it. Run Import on no
// instance for which that does not hold.
//
// The store cannot see what becomes of the secret at its source: one that was spent
// there after it was read is moved in and works again, and one that is spent here still
// works there while its row stands. So make the move one unit of work: lock the old row,
// require that it is still there, import, and delete the row. Where the source is another
// database, delete the row first and then import: after a failure in between, its owner
// asks for a new one.
//
// Import logs nothing: it moves a grant that exists and makes none.
//
// Move one secret in for exactly one subject: the store locks the subject and not
// the secret, so two moves of one secret at once, for two subjects and by
// instances with different active keys, do not see each other. Measured on
// PostgreSQL 17.12 at READ COMMITTED: both succeed, and the secret has two live
// records. Consume and Check refuse such a secret while both records are live and
// the ring holds both keys. When one expires or is invalidated, or its key leaves
// the ring, before a Consume has spent both, they grant the other one.
//
// Import ends no other token of the subject, whatever Config.Older says.
func (m *Manager) Import(ctx context.Context, st Importer, req ImportRequest, now time.Time) error {
	const op = "import"
	if err := m.ready(op, st != nil, now); err != nil {
		return err
	}
	if err := checkOwner(op, req.Subject, req.Binding); err != nil {
		return err
	}
	switch {
	case req.IssuedAt.IsZero():
		return fmt.Errorf("token: %s: IssuedAt is the zero time", op)
	case !req.IssuedAt.Before(req.ExpiresAt):
		return fmt.Errorf("token: %s: IssuedAt is not before ExpiresAt", op)
	case !req.ExpiresAt.After(now):
		return fmt.Errorf("token: %s: ExpiresAt is not after now", op)
	case req.ExpiresAt.After(now.Add(maxTTL)):
		return fmt.Errorf("token: %s: ExpiresAt is more than %v after now", op, maxTTL)
	}
	digests, ok, err := m.presented(req.Token)
	if err != nil {
		return broken(op, err)
	}
	if !ok {
		return fmt.Errorf("token: %s: the token is not %d to %d printable ASCII bytes other than the space, starting with Config.Prefix", op, minPresented, maxPresented)
	}
	r := Record{
		Digest:    digests[0], // of the active key
		Purpose:   m.purpose,
		Subject:   req.Subject,
		Binding:   req.Binding,
		IssuedAt:  req.IssuedAt,
		ExpiresAt: req.ExpiresAt,
	}
	if err := st.Import(ctx, r, digests, now); verdicts.Is(err, store.ErrDuplicate) {
		return fmt.Errorf("token: %s: %w (store: %s)", op, store.ErrDuplicate, fmt.Sprint(err))
	} else if err != nil {
		return broken(op, err)
	}
	return nil
}
