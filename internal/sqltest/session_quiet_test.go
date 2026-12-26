package sqltest

import (
	"context"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// quietSessions answers a zero instant with a plain no in one method, as it would answer
// about the data: a caller takes that for a fact about the session.
type quietSessions struct {
	*sqlstore.SessionStore
	method string
}

func (s quietSessions) no(method string, now time.Time) bool {
	return s.method == method && now.IsZero()
}

func (s quietSessions) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if s.no("Create", now) {
		return nil
	}
	return s.SessionStore.Create(ctx, r, t, now)
}

func (s quietSessions) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	if s.no("Activate", now) {
		return false, nil
	}
	return s.SessionStore.Activate(ctx, a, now)
}

func (s quietSessions) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if s.no("Rekey", now) {
		return false, nil
	}
	return s.SessionStore.Rekey(ctx, k, now)
}

func (s quietSessions) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	if s.no("Revoke", now) {
		return false, nil
	}
	return s.SessionStore.Revoke(ctx, subject, family, now)
}

func (s quietSessions) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	if s.no("RevokeSubject", now) {
		return 0, nil
	}
	return s.SessionStore.RevokeSubject(ctx, subject, except, now)
}

func (s quietSessions) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	if s.no("Rotate", now) {
		return session.RotateResult{Outcome: session.RotateRefused}, nil
	}
	return s.SessionStore.Rotate(ctx, r, now)
}

func (s quietSessions) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	if s.no("EraseSuccessors", before) {
		return 0, nil
	}
	return s.SessionStore.EraseSuccessors(ctx, before)
}

func (s quietSessions) Touch(ctx context.Context, family string, seen time.Time) error {
	if s.no("Touch", seen) {
		return nil
	}
	return s.SessionStore.Touch(ctx, family, seen)
}

func (s quietSessions) List(ctx context.Context, subject string, now time.Time) ([]session.Record, error) {
	if s.no("List", now) {
		return nil, nil
	}
	return s.SessionStore.List(ctx, subject, now)
}

func (s quietSessions) Purge(ctx context.Context, subject string, now time.Time) error {
	if s.no("Purge", now) {
		return nil
	}
	return s.SessionStore.Purge(ctx, subject, now)
}

func (s quietSessions) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	if s.no("SetAttrs", now) {
		return false, nil
	}
	return s.SessionStore.SetAttrs(ctx, family, rev, sealed, version, now)
}

func sessionsQuiet() []variant {
	methods := []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "List", "Purge", "SetAttrs"}
	list := make([]variant, 0, len(methods))
	for _, method := range methods {
		list = append(list, variant{name: method + "AnswersNoAtZeroInstant", fails: "ZeroInstantRefused/" + method, sessionFault: sessionFault{
			sessions: func(s *sqlstore.SessionStore, _ *pool) session.Store {
				return quietSessions{SessionStore: s, method: method}
			},
		}})
	}
	return list
}
