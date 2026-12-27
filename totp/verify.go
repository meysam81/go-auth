package totp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// Verify accepts each time step at most once.
//
// A refused code matches [ErrInvalidCode], or [ErrLocked] when the secret has no
// attempt left. A failing store matches neither: it never means that the subject
// has no authenticator. Give it a store that commits on its own: a failure or a
// step that rolls back is a free guess or a replayable code.
func (m *Manager) Verify(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error) {
	const op = "verify"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Verified{}, err
	}
	a, err := m.attempt(ctx, op, st, subject, code, now, Enabled)
	if err != nil {
		return Verified{}, err
	}
	accepted, err := st.AdvanceStep(ctx, subject, a.record.ID, a.step, now)
	if err != nil {
		return Verified{}, m.failCounted(ctx, st, a, broken(op, "store the accepted step", err))
	}
	if !accepted {
		return Verified{}, m.refuseCounted(ctx, st, a, ErrInvalidCode, audit.ReasonReplayed)
	}
	if err := m.record(ctx, audit.TOTPVerified{Subject: subject}); err != nil {
		return Verified{}, unlogged(op, err)
	}
	return a.fact(now), nil
}

// attempt is a code that was counted.
type attempt struct {
	record Record // as it was read, before the count
	in     State  // the slot it was read from, Pending or Enabled
	secret []byte
	step   uint64 // the step it matched
	last   bool   // it took the last place, which disabled an enabled record
}

func (a *attempt) fact(now time.Time) Verified {
	return Verified{
		Subject: a.record.Subject,
		Method:  amr.OTP,
		Proof:   amr.Proof{Kind: amr.TOTPInput, ID: []byte(a.record.ID)},
		At:      now,
	}
}

// attempt judges a code against the record in the slot, Pending or Enabled, up
// to the write that accepts it. The order is the contract: a malformed code is
// no guess and writes nothing, and the count comes before the comparison, so
// that concurrent guesses cannot pass the cap.
func (m *Manager) attempt(ctx context.Context, op string, st Store, subject, code string, now time.Time, in State) (*attempt, error) {
	digits, ok := clean(code)
	if !ok {
		return nil, m.refuse(ctx, subject, ErrInvalidCode, audit.ReasonMalformed)
	}
	r, err := read(ctx, st, subject, now, in)
	if verdicts.Is(err, store.ErrNotFound) {
		return nil, m.refuse(ctx, subject, ErrInvalidCode, audit.ReasonUnknown)
	}
	if err != nil {
		return nil, broken(op, "read the record", err)
	}
	if r.State == Disabled || r.Failures >= m.maxFailures {
		return nil, m.refuse(ctx, subject, ErrLocked, audit.ReasonLocked)
	}
	secret, err := m.open(&r)
	if err != nil {
		return nil, broken(op, "read the record", err)
	}
	failures, counted, err := st.CountAttempt(ctx, subject, r.ID, m.maxFailures, now)
	if err != nil {
		return nil, broken(op, "count the attempt", err)
	}
	if !counted {
		return nil, m.refuse(ctx, subject, ErrInvalidCode, audit.ReasonUnknown)
	}
	if failures < 1 || failures > m.maxFailures {
		return nil, fmt.Errorf("totp: %s: the store counted attempt %d of %d", op, failures, m.maxFailures)
	}
	a := &attempt{record: r, in: in, secret: secret, last: failures == m.maxFailures}
	if a.step, ok = match(secret, digits, now); !ok {
		sentinel := ErrInvalidCode
		if a.last {
			sentinel = ErrLocked
		}
		return nil, m.refuseCounted(ctx, st, a, sentinel, audit.ReasonUnknown)
	}
	return a, nil
}

// read returns the record in the slot, Pending or Enabled, and refuses one that
// a store must not have answered with.
func read(ctx context.Context, st Store, subject string, now time.Time, in State) (Record, error) {
	var r Record
	var err error
	if in == Pending {
		r, err = st.Pending(ctx, subject, now)
	} else {
		r, err = st.Current(ctx, subject)
	}
	if err != nil {
		return Record{}, err
	}
	if fault := r.fault(subject, now, in); fault != "" {
		return Record{}, errors.New("the store answered with a record " + fault)
	}
	return r, nil
}

// fault says why a store must not have answered with r for the slot, or "" when
// it may. Whether the secret opens is judged after the lock. A ConfirmedAt before
// CreatedAt is none: two clocks may disagree.
func (r *Record) fault(subject string, now time.Time, in State) string {
	switch {
	case r.Subject != subject:
		return "of another subject"
	case r.ID == "":
		return "without an id"
	case len(r.Secret) == 0:
		return "without a secret"
	case r.Failures < 0:
		return "with a negative count of failures"
	case r.CreatedAt.IsZero():
		return "without the time of its enrolment"
	case in == Pending && r.State != Pending, in == Enabled && r.State != Enabled && r.State != Disabled:
		return fmt.Sprintf("in state %d", r.State)
	case in == Pending && !r.ExpiresAt.After(now):
		return "that has expired"
	case in == Enabled && r.ConfirmedAt.IsZero():
		return "without the time of its confirmation"
	}
	return ""
}

// disabling returns the event that a counted attempt owes when it did not
// succeed: totp_disabled when its count disabled the current record.
//
// An attempt of Confirm that another Confirm overtakes counts on a record that
// is current by then. The count does not say so, and the record is read back,
// also when the request has ended. An error says that the event may be missing.
func (m *Manager) disabling(ctx context.Context, st Store, a *attempt) ([]audit.Event, error) {
	if !a.last {
		return nil, nil
	}
	subject := a.record.Subject
	event := audit.TOTPDisabled{Subject: subject, Reason: audit.ReasonTooManyFailures}
	if a.in == Enabled {
		return []audit.Event{event}, nil
	}
	held, err := st.Current(context.WithoutCancel(ctx), subject)
	switch {
	case verdicts.Is(err, store.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("%w: read whether the secret was disabled: %s", audit.ErrNotRecorded, fmt.Sprint(err))
	case held.ID != a.record.ID || held.State != Disabled:
		return nil, nil
	}
	return []audit.Event{event}, nil
}

// refuse answers a refused code and logs it. A refusal stays one when an event
// cannot be recorded; the error then matches audit.ErrNotRecorded too.
func (m *Manager) refuse(ctx context.Context, subject string, sentinel error, why audit.Reason) error {
	return fail(sentinel, m.record(ctx, audit.TOTPRefused{Subject: subject, Reason: why}))
}

// refuseCounted is refuse for an attempt that was counted. It also logs the
// disabling when the attempt caused it.
func (m *Manager) refuseCounted(ctx context.Context, st Store, a *attempt, sentinel error, why audit.Reason) error {
	events, unknown := m.disabling(ctx, st, a)
	refused := audit.TOTPRefused{Subject: a.record.Subject, Reason: why}
	return fail(sentinel, errors.Join(m.record(ctx, append([]audit.Event{refused}, events...)...), unknown))
}

// failCounted returns the error of a store that failed after the attempt was
// counted, and logs the disabling when the attempt caused it.
func (m *Manager) failCounted(ctx context.Context, st Store, a *attempt, err error) error {
	events, unknown := m.disabling(ctx, st, a)
	return errors.Join(err, m.record(ctx, events...), unknown)
}
