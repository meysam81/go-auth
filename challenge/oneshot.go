package challenge

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

// OneShot is a spent step-up attempt. It and every copy of it complete once and
// give back one attempt. The zero value is refused.
type OneShot struct {
	request  OneShotRequest
	receipts []Receipt
	used     *atomic.Bool // shared by the copies
}

// SpendOneShot spends an attempt of a step-up whose proof arrives with the
// action itself, before the proof is verified: from the counter of the session,
// then from the subject's. st must commit on its own.
func (m *Manager) SpendOneShot(ctx context.Context, st Store, req OneShotRequest, now time.Time) (OneShot, error) {
	now, err := m.ready("one-shot", st, now)
	if err != nil {
		return OneShot{}, err
	}
	switch {
	case m.budgets[StepUp].unused:
		return OneShot{}, errors.New("challenge: one-shot: the StepUp budget is Unused()")
	case !storable(req.Subject) || !storable(req.Session):
		return OneShot{}, fmt.Errorf("challenge: one-shot: Subject and Session must be 1 to %d bytes of UTF-8 without NUL", maxSubjectBytes)
	case req.Action == "" || len(req.Action) > maxActionBytes:
		return OneShot{}, fmt.Errorf("challenge: one-shot: Action must be 1 to %d bytes", maxActionBytes)
	}
	charges := m.charges(StepUp, req.Subject, req.Session)
	res, err := st.Charge(ctx, charges, now)
	if err != nil {
		return OneShot{}, infra("one-shot: charge", err)
	}
	// There is no challenge that could have no attempt left.
	if res.Outcome == OutcomeExhausted {
		return OneShot{}, errors.New("challenge: one-shot: the store answered an outcome that Charge does not have")
	}
	if err := m.judge(ctx, &res, charges, StepUp, now); err != nil {
		return OneShot{}, err
	}
	return OneShot{request: req, receipts: slices.Clone(res.Receipts), used: new(atomic.Bool)}, nil
}

// CompleteOneShot applies the rule to the proofs and gives the attempt back. The
// proofs are of the application's own factors, verified for this request: a
// sign-in is none, however recent, nor is anything the acting session records,
// and a federated method is refused.
//
// After ErrProofRequired o may be completed again with more proofs; after it has
// completed, or failed to give its attempt back, it is ErrInvalidChallenge.
func (m *Manager) CompleteOneShot(ctx context.Context, st Store, state amr.CredentialState, o OneShot, proven []Proven, now time.Time) (Completion, error) {
	now, err := m.ready("one-shot", st, now)
	if err != nil {
		return Completion{}, err
	}
	if err := checkExchange(o.used != nil, state); err != nil {
		return Completion{}, fmt.Errorf("challenge: one-shot: %w", err)
	}
	if len(proven) == 0 {
		return Completion{}, errors.New("challenge: one-shot: nothing was proved")
	}
	for i := range proven {
		if err := m.checkProven(&proven[i]); err != nil {
			return Completion{}, fmt.Errorf("challenge: one-shot: %w", err)
		}
	}
	methods, proofs, once := fold(nil, nil, proven...)
	if err := m.checkClass(StepUp, methods); err != nil {
		return Completion{}, fmt.Errorf("challenge: one-shot: %w", err)
	}
	if (!once || !m.Satisfied(state, methods, proofs)) && !o.used.Load() {
		return Completion{}, m.refuse(ctx, ErrProofRequired, o.request.Subject, StepUp, audit.ReasonFactorRequired)
	}
	// Marked before the refund, so a copy that races this call gives nothing back.
	if !o.used.CompareAndSwap(false, true) {
		return Completion{}, m.refuse(ctx, ErrInvalidChallenge, o.request.Subject, StepUp, audit.ReasonUsed)
	}
	if err := st.Refund(ctx, slices.Clone(o.receipts), now); err != nil {
		return Completion{}, infra("one-shot: refund", err)
	}
	return m.completed(ctx, Completion{
		Subject: o.request.Subject, Class: StepUp, Action: o.request.Action, Session: o.request.Session,
		Methods: methods, Proofs: proofs, Since: o.request.Since,
	})
}
