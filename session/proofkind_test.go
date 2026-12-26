package session_test

import (
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/session"
)

// answered is a state that answers every kind package amr defines, one added
// later included.
func answered(tb testing.TB) (s amr.CredentialState) {
	tb.Helper()
	fields := reflect.ValueOf(&s).Elem()
	for i := range fields.NumField() {
		if in, ok := fields.Field(i).Addr().Interface().(*amr.Inputs); ok {
			*in = amr.NotOffered()
		}
	}
	return s
}

// A stored proof of a kind package amr defines is judged; any other number is a
// fault of the store. The test fails when amr gains a kind and this package does
// not know it.
func TestRecord_EveryDefinedProofKindIsKnown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	state := answered(t)
	for number := range math.MaxUint8 + 1 {
		kind := amr.InputKind(number)
		w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Proofs = []amr.Proof{{Kind: kind, ID: []byte("a")}} }
		_, err := w.verifyFamily(i.Session.Family, base)
		if refused := errors.Is(err, session.ErrInvalidSession); err == nil || refused != state.Of(kind).Answered() {
			t.Errorf("a proof of the kind %d: %v", number, err)
		}
	}
}
