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
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// Peek reads a live challenge and spends nothing. It refuses one that has used
// the PerChallenge attempts of its class.
func (m *Manager) Peek(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Record, error) {
	now, err := m.ready("peek", st, now)
	if err != nil {
		return Record{}, err
	}
	return m.live(ctx, st, token, e, byPeek, now)
}

// Open spends an attempt before anything is compared: from the challenge, from
// the counters of its class and, for a step-up, from the counter of the session.
// st must commit on its own, whatever becomes of the request. An answer of st that
// does not show the attempt counted, within the limit, on the challenge that was
// found is a fault of the store, and no attempt comes out of it.
func (m *Manager) Open(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Attempt, error) {
	return m.open(ctx, st, token, e, byOpen, now)
}

// OpenRecovery is Open for a recovery code and the steps after it: it charges
// the Recovery budget, so a sign-in budget that is full does not close recovery.
// It takes ExpectSignIn only. Until a recovery code is spent, Advance and Complete
// refuse any other proof on its attempt.
func (m *Manager) OpenRecovery(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Attempt, error) {
	return m.open(ctx, st, token, e, byOpenRecovery, now)
}

func (m *Manager) open(ctx context.Context, st Store, token keyring.Secret, e Expect, by caller, now time.Time) (Attempt, error) {
	now, err := m.ready("open", st, now)
	if err != nil {
		return Attempt{}, err
	}
	if by == byOpenRecovery && m.budgets[Recovery].unused {
		return Attempt{}, errors.New("challenge: open for recovery: the Recovery budget is Unused()")
	}
	r, err := m.live(ctx, st, token, e, by, now)
	if err != nil {
		return Attempt{}, err
	}
	class := spends(&r, by)
	request := SpendRequest{
		ID: r.ID, Token: r.Token, PerChallenge: m.budgets[class].PerChallenge,
		Charges: m.charges(class, r.Subject, r.Session),
	}
	res, err := st.Spend(ctx, request, now)
	if err != nil {
		return Attempt{}, infra("open: spend", err)
	}
	if err := m.judge(ctx, &res, request.Charges, class, now); err != nil {
		return Attempt{}, err
	}
	if err := wellFormed(&res.Record, now); err != nil {
		return Attempt{}, err
	}
	if !sameChallenge(&res.Record, &r) {
		return Attempt{}, errors.New("challenge: open: the store spent another challenge than the one asked")
	}
	// Under one digest the count only rises. Others may have opened the challenge
	// since it was found, so it may have risen by more than one.
	if n := res.Record.Attempts; n <= r.Attempts || n > request.PerChallenge {
		return Attempt{}, fmt.Errorf("challenge: open: the store spent attempt %d of %d, after %d", n, request.PerChallenge, r.Attempts)
	}
	return Attempt{record: res.Record.clone(), receipts: slices.Clone(res.Receipts), recovery: by == byOpenRecovery}, nil
}

// spends returns the class whose budget a call takes an attempt from.
func spends(r *Record, by caller) Class {
	if by == byOpenRecovery {
		return Recovery
	}
	return r.Class
}

// charges lists the counters an attempt of class is taken from, in order.
func (m *Manager) charges(c Class, subject, session string) []Charge {
	b := m.budgets[c]
	whole := Charge{Counter: Counter{Subject: subject, Class: c}, Limit: b.PerSubject, Window: b.Window}
	if c != StepUp {
		return []Charge{whole}
	}
	// The session first: a stolen one that is over its share takes nothing of
	// the owner's.
	return []Charge{{Counter: Counter{Subject: subject, Class: c, Session: session}, Limit: b.PerSession, Window: b.Window}, whole}
}

// live finds the challenge of token and refuses one that the endpoint does not
// serve or that has no attempt left. It spends nothing.
func (m *Manager) live(ctx context.Context, st Store, token keyring.Secret, e Expect, by caller, now time.Time) (Record, error) {
	text := token.Reveal()
	if !wellShaped(text) {
		return Record{}, m.refuse(ctx, ErrInvalidChallenge, "", ClassUnset, audit.ReasonMalformed)
	}
	digests, err := m.ring.Candidates(digestPurpose, []byte(text))
	if err != nil {
		return Record{}, fmt.Errorf("challenge: token: %w", err)
	}
	r, err := m.find(ctx, st, digests, "", ClassUnset, now)
	if err != nil {
		return Record{}, err
	}
	// A class this process does not use belongs to another release beside it.
	if !e.accepts(&r, by) || m.budgets[r.Class].unused {
		return Record{}, m.refuse(ctx, ErrInvalidChallenge, r.Subject, r.Class, audit.ReasonInput)
	}
	if budget := spends(&r, by); r.Attempts >= m.budgets[budget].PerChallenge {
		return Record{}, m.refuse(ctx, ErrInvalidChallenge, r.Subject, budget, audit.ReasonUsed)
	}
	return r, nil
}

// find returns the live record under one of digests. An unknown one is refused
// in the name of subject and class; a record that breaks the contract is a fault
// of the store and refuses nobody.
func (m *Manager) find(ctx context.Context, st Store, digests []keyring.Digest, subject string, c Class, now time.Time) (Record, error) {
	r, err := st.Find(ctx, digests, now)
	if verdicts.Is(err, store.ErrNotFound) {
		return Record{}, m.refuse(ctx, ErrInvalidChallenge, subject, c, audit.ReasonUnknown)
	}
	if err != nil {
		return Record{}, infra("find", err)
	}
	if err := wellFormed(&r, now); err != nil {
		return Record{}, err
	}
	if !slices.ContainsFunc(digests, r.Token.Equal) {
		return Record{}, errors.New("challenge: find: the store answered another challenge than the one asked")
	}
	return r, nil
}

// wellFormed refuses a live record no Manager can have written. It names the
// field and never its value.
func wellFormed(r *Record, now time.Time) error {
	stepUp := r.Class == StepUp
	var field string
	switch {
	case len(r.ID) != idChars:
		field = "ID"
	case !storable(r.Subject):
		field = "Subject"
	case r.Class < SignIn || r.Class > Recovery:
		field = "Class"
	case r.CreatedAt.IsZero():
		field = "CreatedAt"
	case !r.ExpiresAt.After(now) || r.ExpiresAt.After(r.HardExpiresAt):
		field = "ExpiresAt"
	case r.Attempts < 0:
		field = "Attempts"
	case (r.Action != "") != stepUp:
		field = "Action"
	case (r.Session != "") != stepUp:
		field = "Session"
	case r.Since == "" && !stepUp:
		field = "Since"
	case len(r.Methods) == 0 && !stepUp:
		field = "Methods"
	case len(r.Proofs) == 0 && !stepUp || slices.ContainsFunc(r.Proofs, func(p amr.Proof) bool { return !named(&p) }):
		field = "Proofs"
	default:
		return nil
	}
	return fmt.Errorf("challenge: the store answered a record whose %s breaks the contract", field)
}

// sameChallenge reports whether spent is the record that was found: nothing that
// decides what an attempt is good for can change under one digest.
func sameChallenge(spent, found *Record) bool {
	return spent.ID == found.ID && spent.Token.Equal(found.Token) &&
		spent.Subject == found.Subject && spent.Class == found.Class &&
		spent.Action == found.Action && spent.Session == found.Session && spent.Stage == found.Stage &&
		spent.Since == found.Since && slices.Equal(spent.Methods, found.Methods) &&
		slices.EqualFunc(spent.Proofs, found.Proofs, sameProof) &&
		bytes.Equal(spent.Facts, found.Facts) && spent.HardExpiresAt.Equal(found.HardExpiresAt)
}

func sameProof(a, b amr.Proof) bool { return a.Kind == b.Kind && bytes.Equal(a.ID, b.ID) }

// judge turns the outcome of a spend that is not whole into the answer, in the
// name of the counters that were charged.
func (m *Manager) judge(ctx context.Context, res *SpendResult, charges []Charge, c Class, now time.Time) error {
	subject := charges[0].Counter.Subject
	switch res.Outcome {
	case OutcomeSpent:
		if len(res.Receipts) != len(charges) {
			return errors.New("challenge: spend: the store answered another number of receipts than charges")
		}
		for i, receipt := range res.Receipts {
			if receipt.Counter != charges[i].Counter || !receipt.WindowEnds.After(now) {
				return errors.New("challenge: spend: the store answered a receipt that is not of the charge")
			}
		}
		return nil
	case OutcomeRefused, OutcomeExhausted:
		return m.refuse(ctx, ErrInvalidChallenge, subject, c, audit.ReasonUsed)
	case OutcomeLocked:
		if !res.RetryAt.After(now) {
			return errors.New("challenge: spend: the store answered a full counter whose window has ended")
		}
		return m.refuse(ctx, &LockedError{Subject: subject, Class: c, RetryAt: res.RetryAt}, subject, c, audit.ReasonLocked)
	default:
		return errors.New("challenge: spend: the store answered an undefined outcome")
	}
}

// Recheck refuses, with ErrInvalidChallenge, an exchange whose challenge is no
// longer live or whose recorded proofs state no longer backs. Live means that
// the digest the attempt was spent on is still the current one and unexpired, so
// a discarded, superseded, advanced or expired challenge is refused, and so is a
// step-up that has recorded no proof yet. A step that writes a credential calls it
// first.
func (m *Manager) Recheck(ctx context.Context, st Store, state amr.CredentialState, a Attempt, now time.Time) error {
	now, err := m.ready("recheck", st, now)
	if err != nil {
		return err
	}
	if err = checkExchange(a.record.ID != "", state); err != nil {
		return fmt.Errorf("challenge: recheck: %w", err)
	}
	r, err := m.find(ctx, st, []keyring.Digest{a.record.Token}, a.record.Subject, a.record.Class, now)
	if err != nil {
		return err
	}
	if !m.policy.Backed(r.Methods, r.Proofs, state) {
		return m.refuse(ctx, ErrInvalidChallenge, r.Subject, r.Class, audit.ReasonCredentialChanged)
	}
	return nil
}

// checkExchange refuses an attempt no Manager made and a state that was not
// read.
func checkExchange(spent bool, state amr.CredentialState) error {
	if !spent {
		return errors.New("the attempt is the zero value")
	}
	if !state.Complete() {
		return errors.New("the credential state is not complete")
	}
	return nil
}
