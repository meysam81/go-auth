package sessiontest

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

// transactions are the rules of a store whose handle can be bound to a caller's
// transaction, so that a credential change and the revoke of the old sessions
// commit together.
var transactions = []subtest{
	{"BoundHandleRefusesMintWrites", transacts, boundRefusesMintWrites},
	{"BoundHandleFollowsItsTransaction", transacts, boundFollows},
	{"CreateWaitsForRevokeSubject", transacts, createWaits},
}

var errRollback = errors.New("sessiontest: roll back")

// inTx runs fn on a bound handle and requires the transaction to end with want.
func (p *probe) inTx(t *testing.T, want error, fn func(bound *probe)) {
	t.Helper()
	err := p.h.Tx(t, p.store, func(s session.Store) error {
		if s == nil {
			return errors.New("the harness bound a nil store")
		}
		bound := *p
		bound.store = s
		fn(&bound)
		return want
	})
	if !errors.Is(err, want) || (err == nil) != (want == nil) {
		t.Fatalf("Tx returned %v, want %v", err, want)
	}
}

// A family written inside a caller's transaction is invisible to a revoke that
// runs beside it, so the second reading of a mint would prove nothing; and a
// rollback would undo a detected reuse.
func boundRefusesMintWrites(t *testing.T, p *probe) {
	f, pending, next := p.live(t, exact), p.pending(t, exact), p.build(t, exact)
	calls := []struct {
		method string
		call   func(bound *probe) error
	}{
		{"Create", func(b *probe) error { return b.store.Create(b.ctx, next.rec, next.rows[0], exact) }},
		{"Activate", func(b *probe) error {
			_, err := b.store.Activate(b.ctx, session.Activation{Family: pending.rec.Family, Digest: pending.rows[0].Digest}, exact)
			return err
		}},
		{"Rekey", func(b *probe) error { _, err := b.store.Rekey(b.ctx, p.rekeyOf(t, &f, exact), exact); return err }},
	}
	if p.h.Capabilities.Rotate {
		p.rotate(t, &f, exact)
		calls = append(calls, []struct {
			method string
			call   func(bound *probe) error
		}{
			{"Rotate", func(b *probe) error {
				_, err := as[session.Rotator](t, b).Rotate(b.ctx, p.rotationOf(t, &f, f.head(t), exact), exact)
				return err
			}},
			{"EraseSuccessors", func(b *probe) error {
				_, err := as[session.Rotator](t, b).EraseSuccessors(b.ctx, exact.Add(time.Hour))
				return err
			}},
		}...)
	}
	for _, c := range calls {
		// Committed, so a write that came before the refusal is seen.
		p.inTx(t, nil, func(bound *probe) { refused(t, c.method+" on a bound handle", c.call(bound)) })
		p.unchanged(t, "after "+c.method+" on a bound handle", f)
		p.unchanged(t, "after "+c.method+" on a bound handle", pending)
		p.gone(t, "after "+c.method+" on a bound handle", next)
	}
	p.inTx(t, nil, func(bound *probe) {
		bound.revoke(t, "Revoke on a bound handle", &f, exact, true)
		bound.revokesSubject(t, "", exact, 1)
		pending.end(exact)
	})
	p.unchanged(t, "after Revoke on a bound handle", f)
	p.unchanged(t, "after RevokeSubject on a bound handle", pending)
}

func boundFollows(t *testing.T, p *probe) {
	first, second := p.live(t, exact), p.live(t, exact)
	p.inTx(t, errRollback, func(bound *probe) {
		undone := first.clone()
		bound.revoke(t, "Revoke on a bound handle", &undone, exact, true)
		bound.unchanged(t, "inside the transaction", undone)
		bound.revokesSubject(t, "", exact, 1)
	})
	p.unchanged(t, "after a rollback", first)
	p.unchanged(t, "after a rollback", second)
	p.inTx(t, nil, func(bound *probe) {
		bound.revoke(t, "Revoke on a bound handle", &first, exact, true)
	})
	p.unchanged(t, "after a commit", first)
	p.unchanged(t, "a family the transaction did not touch", second)
}

// The attack: the owner changes the password and every session is revoked in the
// same transaction; a sign-in with the old one creates its family just behind
// the revoke, reads the old state again and activates before the commit
// (CWE-362). The lock of the subject row makes it wait.
func createWaits(t *testing.T, p *probe) {
	const window = 2 * time.Second
	f := p.build(t, exact)
	created := make(chan error, 1)
	p.inTx(t, nil, func(bound *probe) {
		bound.revokesSubject(t, "", exact, 0)
		go func() { created <- p.store.Create(p.ctx, f.rec, f.rows[0], exact) }()
		select {
		case err := <-created:
			if err == nil {
				t.Error("Create succeeded while a transaction that revoked its subject was open")
			}
			created <- err // a store may refuse at once instead of waiting
		case <-time.After(window):
		}
	})
	if err := <-created; err != nil && !only(err, nil) {
		t.Fatalf("Create beside a transaction that revoked its subject: %v matches a sentinel", err)
	} else if err != nil {
		p.create(t, f, exact)
	}
	p.unchanged(t, "after the commit", f)
}
