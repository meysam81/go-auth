package sqlstore

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
)

var (
	tokensToDecide = sqlkit.Q(`SELECT ` + rowColumns + ` FROM goauth_session_tokens
WHERE family = ? AND (digest = ? OR state IN (1, 2))`)
	dropPending  = sqlkit.Q(`DELETE FROM goauth_session_tokens WHERE family = ? AND state = 2`)
	setSuccessor = sqlkit.Q(`UPDATE goauth_session_tokens SET successor = ? WHERE digest = ? AND family = ?`)
)

// decision is what Rotate reads while it holds the family.
type decision struct {
	state            session.State
	generation       uint64 // of the head token
	expiresAt        time.Time
	presented        *session.TokenRow // nil: the family has no such token
	pending, current *session.TokenRow // nil when there is none
}

// outcome is the table of [session.Rotator]: the first line that applies answers.
func (d *decision) outcome(r *session.Rotation, now time.Time) session.RotateOutcome {
	if d.state != session.StateActive || !now.Before(d.expiresAt) {
		return session.RotateRefused
	}
	t := d.presented
	switch {
	case t == nil:
		return session.RotateUnknown
	case t.State == session.TokenPending:
		return session.RotateRefused
	case t.State == session.TokenCurrent:
		if d.pending != nil && now.Before(d.pending.CreatedAt.Add(r.PendingFor)) {
			return session.RotateRetry
		}
		return session.RotateRotated
	case r.Grace == 0:
		return session.RotateReuseDetected
	case now.Before(t.RotatedAt.Add(-r.PendingFor - r.Skew)):
		return session.RotateRefused
	case !now.Before(t.RotatedAt.Add(r.Grace + r.Skew)), t.Generation+1 != d.generation:
		return session.RotateReuseDetected
	case len(t.Successor) == 0:
		return session.RotateRefused
	}
	return session.RotateReplayed
}

// Rotate asks for the successor of a token, and is one decision while it holds the
// family. Only [session.RotateRotated] and [session.RotateReuseDetected], which has
// ended the family, write. It answers [store.ErrDuplicate], and changes nothing, while a
// row holds the digest of the next token.
func (s *SessionStore) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	const method = "SessionStore.Rotate"
	h := s.handle()
	_, at, err := h.durableAt(method, "now", now)
	if err != nil {
		return session.RotateResult{}, err
	}
	next, err := tokenArgs(&r.Next, r.Family)
	if err != nil {
		return session.RotateResult{}, failed(method, err)
	}
	if sqlkit.CheckKey("family", r.Family) != nil {
		return session.RotateResult{Outcome: session.RotateRefused}, nil
	}
	var result session.RotateResult
	err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		f, lockErr := h.lockedFamily(ctx, q, r.Family)
		switch {
		case lockErr != nil:
			return lockErr
		case f == nil:
			result.Outcome = session.RotateRefused
			return errUnchanged
		}
		d, readErr := h.decide(ctx, q, f, &r)
		if readErr != nil {
			return readErr
		}
		// At the precision of what is stored, so that the answer does not depend on
		// how fine the caller's clock is.
		result.Outcome = d.outcome(&r, sqlkit.Time(at))
		switch result.Outcome {
		case session.RotateRotated:
			return h.rotate(ctx, q, &r, next)
		case session.RotateReuseDetected:
			return h.revoke(ctx, q, f.subject, r.Family, at)
		case session.RotateReplayed:
			if d.current == nil {
				return errors.New("an active family without a current token")
			}
			result.Successor = d.presented.Successor
			result.SuccessorDigest, result.Generation = d.current.Digest, d.current.Generation
		case session.RotateUnknown, session.RotateRetry, session.RotateRefused:
		}
		return errUnchanged
	})
	if err != nil && !errors.Is(err, errUnchanged) {
		return session.RotateResult{}, failed(method, err)
	}
	return result, nil
}

// decide reads the tokens of the locked family that the table asks for.
func (h Handle) decide(ctx context.Context, q DBTX, f *familyLock, r *session.Rotation) (*decision, error) {
	d := &decision{state: f.state, generation: f.generation, expiresAt: sqlkit.Time(f.expiresAt)}
	rows, err := q.QueryContext(ctx, h.text(tokensToDecide), r.Family, blob(r.Presented))
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var row tokenRow
		if scanErr := rows.Scan(row.columns()...); scanErr != nil {
			return scanErr
		}
		t, readErr := row.read(r.Family)
		if readErr != nil {
			return readErr
		}
		if bytes.Equal(t.Digest, r.Presented) {
			d.presented = &t
		}
		switch t.State {
		case session.TokenPending:
			d.pending = &t
		case session.TokenCurrent:
			d.current = &t
		case session.TokenRotated, session.TokenUnset:
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return d, nil
}

// rotate stores the next token as pending in place of any other pending one. The
// presented token stays current until the next one is activated.
func (h Handle) rotate(ctx context.Context, q DBTX, r *session.Rotation, next []any) error {
	if _, err := h.changedRows(ctx, q, dropPending, r.Family); err != nil {
		return err
	}
	if err := sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putTokenRow), next...); err != nil {
		return err
	}
	return sqlkit.ChangeOne(ctx, q, errGone, h.text(setSuccessor), blobOrNull(r.Successor), blob(r.Presented), r.Family)
}
