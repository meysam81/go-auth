package challenge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

// Start opens a challenge and returns the token the client presents with its
// next proof. An older one of the same subject, class and session is replaced,
// and the counters keep what was spent.
//
// st must commit on its own. When the event cannot be recorded the challenge is
// removed again and nothing is handed out.
func (m *Manager) Start(ctx context.Context, st Store, req StartRequest, now time.Time) (Handoff, error) {
	now, err := m.ready("start", st, now)
	if err != nil {
		return Handoff{}, err
	}
	if err = m.checkStart(&req); err != nil {
		return Handoff{}, fmt.Errorf("challenge: start: %w", err)
	}
	methods, proofs, once := fold(nil, nil, req.Proven...)
	if !once {
		return Handoff{}, errors.New("challenge: start: a method is proved twice")
	}
	if err = m.checkClass(req.Class, methods); err != nil {
		return Handoff{}, fmt.Errorf("challenge: start: %w", err)
	}
	handed, digest, err := m.mint("start")
	if err != nil {
		return Handoff{}, err
	}
	r := Record{
		ID: random(idBytes), Token: digest,
		Subject: req.Subject, Class: req.Class, Action: req.Action, Session: req.Session, Stage: req.Stage,
		Methods: methods, Proofs: proofs, Since: req.Since, Facts: bytes.Clone(req.Facts),
		CreatedAt: now, ExpiresAt: now.Add(m.ttl), HardExpiresAt: now.Add(m.hardTTL),
	}
	if err = st.Create(ctx, r, now); err != nil {
		return Handoff{}, infra("start: create", err)
	}
	if err = audit.Record(ctx, m.log, audit.ChallengeStarted{Subject: r.Subject, Class: r.Class.String(), Action: r.Action}); err != nil {
		// The request may be over, which must not leave the challenge open.
		if _, undo := st.Consume(context.WithoutCancel(ctx), r.ID, r.Token, nil, now); undo != nil {
			return Handoff{}, fmt.Errorf("challenge: start: %w; the challenge stays until it expires: %s", err, fmt.Sprint(undo))
		}
		return Handoff{}, fmt.Errorf("challenge: start: %w", err)
	}
	return Handoff{Token: handed, ID: r.ID, ExpiresAt: r.ExpiresAt}, nil
}

func (m *Manager) checkStart(req *StartRequest) error {
	stepUp := req.Class == StepUp
	switch {
	case !storable(req.Subject):
		return fmt.Errorf("the Subject must be 1 to %d bytes of UTF-8 without NUL", maxSubjectBytes)
	case !req.Class.signIn() && !stepUp:
		return errors.New("the Class must be SignIn, FederatedSignIn or StepUp")
	case m.budgets[req.Class].unused:
		return fmt.Errorf("the budget of %s is Unused()", req.Class)
	case !stepUp && (req.Action != "" || req.Session != ""):
		return errors.New("an Action and a Session belong to a StepUp")
	case stepUp && (req.Action == "" || !storable(req.Session)):
		return fmt.Errorf("a StepUp needs an Action, and a Session of 1 to %d bytes of UTF-8 without NUL", maxSubjectBytes)
	case !stepUp && req.Since == "":
		return errors.New("a Since is required")
	case !stepUp && len(req.Proven) == 0:
		return errors.New("a sign-in starts with what was proved first")
	}
	if err := checkSizes(req.Action, req.Stage, req.Facts); err != nil {
		return err
	}
	for i := range req.Proven {
		if err := m.checkProven(&req.Proven[i]); err != nil {
			return err
		}
		if req.Proven[i].Proof.Kind == amr.RecoveryInput {
			return errors.New("a recovery code opens nothing: it takes an attempt of OpenRecovery, or it would never meet the Recovery budget")
		}
	}
	return nil
}

func checkSizes(action, stage string, facts []byte) error {
	switch {
	case len(action) > maxActionBytes:
		return fmt.Errorf("the Action is over %d bytes", maxActionBytes)
	case len(stage) > maxStageBytes:
		return fmt.Errorf("the Stage is over %d bytes", maxStageBytes)
	case len(facts) > maxFactsBytes:
		return fmt.Errorf("the Facts are over %d bytes", maxFactsBytes)
	}
	return nil
}

// Discard drops every open challenge of a subject. Counters stay.
func (m *Manager) Discard(ctx context.Context, st Store, subject string, now time.Time) error {
	now, err := m.ready("discard", st, now)
	if err != nil {
		return err
	}
	if !storable(subject) {
		return fmt.Errorf("challenge: discard: the subject must be 1 to %d bytes of UTF-8 without NUL", maxSubjectBytes)
	}
	if err := st.Discard(ctx, subject, now); err != nil {
		return infra("discard", err)
	}
	return nil
}
