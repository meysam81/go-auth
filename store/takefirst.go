package store

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// takenFlow is the FlowStore TakeFirst returns: the result of one take, handed
// out once.
type takenFlow struct {
	err      error // what the first Take of id and kind answers in place of flow
	broken   error // set for a missing store: what every call answers
	id, kind string
	flow     Flow
	answered atomic.Bool
}

// TakeFirst takes the flow of kind stored under id now, and returns a
// FlowStore that answers one Take of that id and kind with the result.
//
// It is for a ceremony whose Finish writes in the application's transaction,
// while the flow must stay consumed when that transaction rolls back. Call it
// with a store bound outside any transaction, then run the Finish inside the
// transaction against the returned store. A Finish that marks a credential
// clone-suspected returns an error and has written: commit that transaction
// and return the error after it, or the mark is forgotten. Write nothing else
// in that transaction before the Finish: that commit would keep it.
//
// An id that [ValidFlowID] refuses, and a zero now, make no store call: the
// returned store answers [ErrNotFound] to the first, so a client cannot burn
// an application's flow by naming it here, and an error that matches no
// sentinel to the second. Any other error of the take is the answer of the
// first Take. The expiry was decided by now, so the returned store ignores the
// instant it is given. Every other Take, a second one included, is
// ErrNotFound. Its Put writes nothing and returns an error, since what
// finishes a ceremony begins none. It is safe for concurrent use.
//
// It does not suit a ceremony that must check what binds the flow to the
// browser before it takes it. A nil flows is a programming error: the returned
// store answers every call with an error.
func TakeFirst(ctx context.Context, flows FlowStore, id, kind string, now time.Time) FlowStore {
	t := &takenFlow{id: id, kind: kind}
	switch {
	case flows == nil:
		t.broken = errors.New("store: TakeFirst: nil FlowStore")
	case !ValidFlowID(id):
		t.err = ErrNotFound
	case now.IsZero():
		t.err = errors.New("store: TakeFirst: zero now")
	default:
		t.flow, t.err = flows.Take(ctx, id, kind, now)
	}
	return t
}

func (t *takenFlow) Take(_ context.Context, id, kind string, _ time.Time) (Flow, error) {
	if t.broken != nil {
		return Flow{}, t.broken
	}
	if id != t.id || kind != t.kind || !t.answered.CompareAndSwap(false, true) {
		return Flow{}, ErrNotFound
	}
	if t.err != nil {
		return Flow{}, t.err
	}
	return t.flow, nil
}

func (t *takenFlow) Put(context.Context, string, Flow, time.Time) error {
	if t.broken != nil {
		return t.broken
	}
	return errors.New("store: TakeFirst: the returned store does not write")
}
