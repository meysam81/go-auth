package challenge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Advance records a stage and returns the next token; the old one is dead. A
// step that proves a method gives back its attempt and resets the attempt count
// of the challenge; one without does neither, so repeating it is bounded.
//
// A recovery code, a proof of kind [amr.RecoveryInput], moves a sign-in to class
// Recovery.
func (m *Manager) Advance(ctx context.Context, st Store, a Attempt, s Step, now time.Time) (Handoff, error) {
	now, err := m.ready("advance", st, now)
	if err != nil {
		return Handoff{}, err
	}
	r := &a.record
	if r.ID == "" {
		return Handoff{}, errors.New("challenge: advance: the attempt is the zero value")
	}
	if err = checkSizes("", s.Stage, s.Facts); err != nil {
		return Handoff{}, fmt.Errorf("challenge: advance: %w", err)
	}
	next := Advance{
		ID: r.ID, Subject: r.Subject, Session: r.Session, Class: r.Class, Token: r.Token,
		Stage: r.Stage, Facts: r.Facts, ExpiresAt: earlier(now.Add(m.stageTTL), r.HardExpiresAt),
		ResetAttempts: s.Proven != nil, Refund: a.refund(s.Proven),
	}
	if s.Stage != "" {
		next.Stage = s.Stage
	}
	if s.Facts != nil {
		next.Facts = bytes.Clone(s.Facts)
	}
	if s.Proven == nil && next.Stage == r.Stage && bytes.Equal(next.Facts, r.Facts) {
		return Handoff{}, errors.New("challenge: advance: the step changes nothing")
	}
	methods, proofs, repeated, err := m.with(&a, s.Proven)
	if err != nil {
		return Handoff{}, fmt.Errorf("challenge: advance: %w", err)
	}
	if repeated {
		return Handoff{}, m.refuse(ctx, ErrProofRequired, r.Subject, r.Class, audit.ReasonFactorRequired)
	}
	next.Methods, next.Proofs = methods, proofs
	if r.Class.signIn() && s.Proven != nil && s.Proven.Proof.Kind == amr.RecoveryInput {
		next.Class = Recovery
	}
	var handed keyring.Secret
	if handed, next.Next, err = m.mint("advance"); err != nil {
		return Handoff{}, err
	}
	applied, err := st.Advance(ctx, next, now)
	if err != nil {
		return Handoff{}, infra("advance", err)
	}
	if !applied {
		return Handoff{}, m.refuse(ctx, ErrInvalidChallenge, r.Subject, r.Class, audit.ReasonUsed)
	}
	return Handoff{Token: handed, ID: r.ID, ExpiresAt: next.ExpiresAt}, nil
}

// Complete consumes the challenge if, with p added, the rule is met. A nil p
// adds nothing and is accepted only for a challenge that is at a stage. With a
// proof the attempt is given back.
//
// After ErrProofRequired nothing is written, the attempt stays spent, and a may
// be passed to Advance.
func (m *Manager) Complete(ctx context.Context, st Store, state amr.CredentialState, a Attempt, p *Proven, now time.Time) (Completion, error) {
	now, err := m.ready("complete", st, now)
	if err != nil {
		return Completion{}, err
	}
	r := &a.record
	if err = checkExchange(r.ID != "", state); err != nil {
		return Completion{}, fmt.Errorf("challenge: complete: %w", err)
	}
	if p == nil && r.Stage == "" {
		return Completion{}, errors.New("challenge: complete: a challenge without a stage needs a proof")
	}
	methods, proofs, repeated, err := m.with(&a, p)
	if err != nil {
		return Completion{}, fmt.Errorf("challenge: complete: %w", err)
	}
	if repeated || !m.Satisfied(state, methods, proofs) {
		return Completion{}, m.refuse(ctx, ErrProofRequired, r.Subject, r.Class, audit.ReasonFactorRequired)
	}
	consumed, err := st.Consume(ctx, r.ID, r.Token, a.refund(p), now)
	if err != nil {
		return Completion{}, infra("complete: consume", err)
	}
	if !consumed {
		return Completion{}, m.refuse(ctx, ErrInvalidChallenge, r.Subject, r.Class, audit.ReasonUsed)
	}
	return m.completed(ctx, Completion{
		Subject: r.Subject, Class: r.Class, Action: r.Action, Session: r.Session,
		Methods: methods, Proofs: proofs, Since: r.Since, Facts: bytes.Clone(r.Facts),
	})
}

// with returns the set of a with p added, whether p proves a method that is
// there already, and what an application cannot mean.
func (m *Manager) with(a *Attempt, p *Proven) (methods []amr.Method, proofs []amr.Proof, repeated bool, err error) {
	if p == nil {
		return slices.Clone(a.record.Methods), cloneProofs(a.record.Proofs), false, nil
	}
	if err := m.checkProven(p); err != nil {
		return nil, nil, false, err
	}
	if sheet := p.Proof.Kind == amr.RecoveryInput; a.record.Class.signIn() && sheet != a.recovery {
		if sheet {
			return nil, nil, false, errors.New("a recovery code takes an attempt of OpenRecovery, or guessing codes would spend the sign-in budget")
		}
		return nil, nil, false, errors.New("an attempt of OpenRecovery takes a recovery code first, or one factor could be guessed on two budgets")
	}
	if err := m.checkClass(a.record.Class, slices.Concat(a.record.Methods, p.Methods)); err != nil {
		return nil, nil, false, err
	}
	methods, proofs, once := fold(a.record.Methods, a.record.Proofs, *p)
	return methods, proofs, !once, nil
}

// refund returns the receipts a step gives back: those of the attempt when it
// proved something, none when it did not.
func (a *Attempt) refund(p *Proven) []Receipt {
	if p == nil {
		return nil
	}
	return slices.Clone(a.receipts)
}

// completed records a completion. One whose event is lost returns nothing.
func (m *Manager) completed(ctx context.Context, c Completion) (Completion, error) {
	event := audit.ChallengeCompleted{Subject: c.Subject, Class: c.Class.String(), Action: c.Action, Methods: slices.Clone(c.Methods)}
	if err := audit.Record(ctx, m.log, event); err != nil {
		return Completion{}, fmt.Errorf("challenge: complete: %w", err)
	}
	return c, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
