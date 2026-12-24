package hash_test

import (
	"context"
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

// Stored is the application's password row.
type Stored struct {
	Subject, Encoded string
	Version          uint64
}

// Passwords is the application's two calls on it.
type Passwords interface {
	BySubject(ctx context.Context, subject string) (Stored, error)
	Swap(ctx context.Context, subject, old, new string) (bool, error) //nolint:revive // old and new, as in a compare-and-swap
}

// keepRehash writes a rehash and returns the row the sign-in may continue on.
// It is not called past the sign-in ceiling.
func keepRehash(ctx context.Context, policy *hash.Policy, passwords Passwords,
	password []byte, row Stored, res hash.Result, admit func(context.Context, Stored) error,
) (Stored, error) {
	if !res.NeedsRehash {
		return row, nil
	}
	swapped, err := passwords.Swap(ctx, row.Subject, row.Encoded, res.NewEncoded)
	if err == nil && swapped {
		return row, nil
	}
	current, err := passwords.BySubject(ctx, row.Subject)
	if err != nil {
		return Stored{}, err
	}
	if current.Version != row.Version {
		return Stored{}, hash.ErrMismatch
	}
	if current.Encoded != row.Encoded {
		if _, err := policy.Verify(ctx, password, current.Encoded); err != nil {
			return Stored{}, err
		}
	}
	if err := admit(ctx, current); err != nil {
		return Stored{}, err
	}
	return current, nil
}

// rows is a password column of one subject, with a hook before each write, one
// between the write and the read that follows it, and errors to inject.
type rows struct {
	row              Stored
	beforeSwap       func()
	afterSwap        func()
	swapErr, readErr error
	swapClaims       bool // what Swap answers beside swapErr
	swaps, reads     int
	admitted         []Stored
	refuse           error
}

func newRows() *rows {
	return &rows{row: Stored{Subject: "ada", Encoded: hash.GoldenBcrypt4, Version: 3}}
}

func (r *rows) BySubject(_ context.Context, subject string) (Stored, error) {
	r.reads++
	if r.readErr != nil {
		return Stored{}, r.readErr
	}
	if subject != r.row.Subject {
		return Stored{}, errors.New("no such subject")
	}
	return r.row, nil
}

func (r *rows) Swap(_ context.Context, subject, old, encoded string) (bool, error) {
	r.swaps++
	if r.beforeSwap != nil {
		r.beforeSwap()
	}
	if r.afterSwap != nil {
		defer r.afterSwap()
	}
	if r.swapErr != nil {
		return r.swapClaims, r.swapErr
	}
	if subject != r.row.Subject || old != r.row.Encoded {
		return false, nil
	}
	r.row.Encoded = encoded
	return true, nil
}

func (r *rows) admit(_ context.Context, s Stored) error {
	r.admitted = append(r.admitted, s)
	return r.refuse
}

// reset is a password reset that lands from another request.
func (r *rows) reset(t *testing.T, p *hash.Policy, password string) {
	t.Helper()
	r.row.Encoded, r.row.Version = mustHash(t, p, password), r.row.Version+1
}

// signIn reads the row, verifies "password" and keeps the rehash.
func (r *rows) signIn(ctx context.Context, t *testing.T, p *hash.Policy) (Stored, error) {
	t.Helper()
	row := r.row
	res, err := p.Verify(ctx, []byte("password"), row.Encoded)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return keepRehash(ctx, p, r, []byte("password"), row, res, r.admit)
}

// requireSignInRefused fails unless the sign-in was refused with want.
func requireSignInRefused(t *testing.T, got Stored, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || got != (Stored{}) {
		t.Errorf("the sign-in went on with %+v, %v; want %v", got, err, want)
	}
}

func TestRehashLostSwapBothSignInsSucceed(t *testing.T) {
	t.Parallel()
	p, r := cheapPolicy(t), newRows()
	var second Stored
	r.beforeSwap = func() {
		r.beforeSwap = nil
		var err error
		if second, err = r.signIn(t.Context(), t, p); err != nil {
			t.Errorf("the second sign-in: %v", err)
		}
	}
	first, err := r.signIn(t.Context(), t, p)
	if err != nil {
		t.Fatalf("the sign-in that lost the swap: %v", err)
	}
	if first.Version != 3 || second.Version != 3 || r.row.Version != 3 {
		t.Errorf("versions %d, %d and %d, want 3: a rehash never moves it", first.Version, second.Version, r.row.Version)
	}
	if first.Encoded != r.row.Encoded || r.row.Encoded == hash.GoldenBcrypt4 {
		t.Error("the sign-in that lost does not go on with the stored string")
	}
	if res, err := verify(t, p, "password", r.row.Encoded); err != nil || res.NeedsRehash {
		t.Errorf("the stored string: %+v, %v", res, err)
	}
	if r.swaps != 2 {
		t.Errorf("%d swaps, want 2: there is no loop", r.swaps)
	}
}

// Attack: a sign-in with the old password outlives the reset that ended it (CWE-613).
func TestRehashAfterResetRefuses(t *testing.T) {
	t.Parallel()
	for _, password := range []string{"another password", "password"} {
		p, r := cheapPolicy(t), newRows()
		var after Stored
		r.beforeSwap = func() { r.reset(t, p, password); after = r.row }
		got, err := r.signIn(t.Context(), t, p)
		requireSignInRefused(t, got, err, hash.ErrMismatch)
		if r.row != after {
			t.Errorf("the row of the reset became %+v", r.row)
		}
	}
}

func TestRehashReverifyErrorRefuses(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)

	r, outage := newRows(), errors.New("read timeout")
	r.swapErr, r.readErr = errors.New("write timeout"), outage
	got, err := r.signIn(t.Context(), t, p)
	requireSignInRefused(t, got, err, outage)

	// Another string at the same version, which this password does not match.
	r = newRows()
	r.beforeSwap = func() { r.row.Encoded = mustHash(t, p, "another password") }
	got, err = r.signIn(t.Context(), t, p)
	requireSignInRefused(t, got, err, hash.ErrMismatch)

	// One it does match, read back after the request has ended.
	r = newRows()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.beforeSwap = func() { r.row.Encoded = mustHash(t, p, "password"); cancel() }
	got, err = r.signIn(ctx, t, p)
	requireSignInRefused(t, got, err, context.Canceled)
	if errors.Is(err, hash.ErrMismatch) {
		t.Errorf("an ended request reads as a wrong password: %v", err)
	}
	if len(r.admitted) != 0 {
		t.Error("the account checks ran for a refused sign-in")
	}
}

// Attack: a commit that failed after the statement counted its row reads as a
// kept rehash, and a sign-in with the old password outlives the reset (CWE-613).
func TestRehashWriteErrorAfterResetRefuses(t *testing.T) {
	t.Parallel()
	for _, claims := range []bool{false, true} {
		p, r := cheapPolicy(t), newRows()
		r.swapErr, r.swapClaims = errors.New("write timeout"), claims
		r.afterSwap = func() { r.reset(t, p, "password") }
		got, err := r.signIn(t.Context(), t, p)
		requireSignInRefused(t, got, err, hash.ErrMismatch)
	}
}

func TestRehashWriteErrorUnchangedRowSignsIn(t *testing.T) {
	t.Parallel()
	p, r := cheapPolicy(t), newRows()
	r.swapErr = errors.New("write timeout")
	got, err := r.signIn(t.Context(), t, p)
	if err != nil || got != r.row || got.Encoded != hash.GoldenBcrypt4 {
		t.Errorf("the sign-in: %+v, %v, want the unchanged row", got, err)
	}
	if r.swaps != 1 || r.reads != 1 || len(r.admitted) != 1 {
		t.Errorf("%d swaps, %d reads, %d account checks, want one of each", r.swaps, r.reads, len(r.admitted))
	}
}

func TestRehashSecondReadAppliesAccountChecks(t *testing.T) {
	t.Parallel()
	p, r := cheapPolicy(t), newRows()
	disabled := errors.New("the account is disabled")
	r.beforeSwap = func() { r.row.Encoded = mustHash(t, p, "password"); r.refuse = disabled }
	got, err := r.signIn(t.Context(), t, p)
	requireSignInRefused(t, got, err, disabled)
	if len(r.admitted) != 1 || r.admitted[0] != r.row {
		t.Errorf("the account checks saw %+v, want the row read again", r.admitted)
	}
}

func TestRehashNotNeededWritesNothing(t *testing.T) {
	t.Parallel()
	p, r := cheapPolicy(t), newRows()
	r.row.Encoded = hash.GoldenCurrent
	if got, err := r.signIn(t.Context(), t, p); err != nil || got != r.row {
		t.Errorf("the sign-in: %+v, %v", got, err)
	}
	if r.swaps != 0 || r.reads != 0 {
		t.Errorf("%d swaps and %d reads", r.swaps, r.reads)
	}
}
