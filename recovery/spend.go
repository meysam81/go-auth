package recovery

import (
	"context"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// Check reports whether a code would be accepted, and spends nothing. It is for
// work that must be queued before the code is burned; Spend still decides.
//
// It answers as Spend does. A code that would be accepted logs no event.
func (m *Manager) Check(ctx context.Context, st Store, subject, code string, now time.Time) error {
	const op = "check"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return err
	}
	_, err = m.ask(ctx, op, st.Find, 1, subject, code, now) // the code itself is unused
	return err
}

// Spend accepts a code once.
//
// A refused code matches [ErrInvalidCode], whatever was wrong with it. A failing
// store does not match it: it never means that the subject has no sheet. When the
// event cannot be recorded, the error matches audit.ErrNotRecorded, no fact comes
// back and the code stays spent, unless the caller's transaction rolls it back.
func (m *Manager) Spend(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error) {
	const op = "spend"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Verified{}, err
	}
	sheet, err := m.ask(ctx, op, st.Spend, 0, subject, code, now)
	if err != nil {
		return Verified{}, err
	}
	if err := audit.Record(ctx, m.audit, audit.RecoveryUsed{Subject: subject, Remaining: sheet.Remaining}); err != nil {
		return Verified{}, unlogged(op, err)
	}
	return Verified{
		Subject:   subject,
		Method:    m.method,
		Proof:     amr.Proof{Kind: amr.RecoveryInput, ID: []byte(sheet.SheetID)},
		Remaining: sheet.Remaining,
		At:        now,
	}, nil
}

// lookup is Store.Find or Store.Spend.
type lookup func(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (Status, error)

// ask gives a code to the store, under every key of the ring, and judges the
// answer, which has least codes remaining. A malformed code never reaches it.
func (m *Manager) ask(ctx context.Context, op string, find lookup, least int, subject, code string, now time.Time) (Status, error) {
	canonical, ok := Normalise(code)
	if !ok {
		return Status{}, m.refuse(ctx, subject, audit.ReasonMalformed)
	}
	digests, err := m.ring.Candidates(purpose, message(subject, canonical))
	if err != nil {
		return Status{}, broken(op, "digest the code", err)
	}
	s, err := find(ctx, subject, digests, now)
	if verdicts.Is(err, store.ErrNotFound) {
		return Status{}, m.refuse(ctx, subject, audit.ReasonUnknown)
	}
	if err != nil {
		return Status{}, broken(op, "look the code up", err)
	}
	if fault := s.fault(least); fault != "" {
		return Status{}, fmt.Errorf("recovery: %s: the store answered with a sheet %s", op, fault)
	}
	return s, nil
}

// fault says why a store must not have answered with s for a code it found, or
// "" when it may. The code itself is one of the sheet, so what remains beside it
// is at most the rest. The sheet may be older than Config.Count and larger.
func (s Status) fault(least int) string {
	switch {
	case s.SheetID == "":
		return "without an id"
	case s.CreatedAt.IsZero():
		return "without the time of its generation"
	case s.Remaining < least || s.Remaining > maxCount-1+least:
		return fmt.Sprintf("of which %d codes remain", s.Remaining)
	}
	return ""
}

// refuse answers a refused code and logs it. A refusal stays one when its event
// cannot be recorded; the error then matches audit.ErrNotRecorded too.
func (m *Manager) refuse(ctx context.Context, subject string, why audit.Reason) error {
	return fail(ErrInvalidCode, audit.Record(ctx, m.audit, audit.RecoveryRefused{Subject: subject, Reason: why}))
}
