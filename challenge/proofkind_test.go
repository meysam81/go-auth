package challenge_test

import (
	"math"
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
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

// A stored proof of a kind package amr defines is served; any other number is a
// fault of the store. The test fails when amr gains a kind and this package does
// not know it.
func TestRecord_EveryDefinedProofKindIsKnown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	w.quiet()
	state := answered(t)
	for number := range math.MaxUint8 + 1 {
		kind := amr.InputKind(number)
		w.st.find = func(r challenge.Record) challenge.Record {
			r.Proofs = append(r.Proofs, amr.Proof{Kind: kind, ID: []byte("a")})
			return r
		}
		_, err := w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		if state.Of(kind).Answered() {
			if err != nil {
				t.Errorf("a proof of the kind %d: %v", number, err)
			}
			continue
		}
		w.wantPlain(err)
	}
}

// A policy cannot make a kind that no release defines into a proof: the record
// it would open could never be read back.
func TestStart_ProofOfAnUndefinedKindIsAProgrammingError(t *testing.T) {
	t.Parallel()
	const kind = amr.OtherInput + 1
	w := newWorld(t, func(c *challenge.Config) {
		c.Policy = c.Policy.With("app", amr.Factor{Class: amr.Possession, Input: kind})
	})
	req := w.request(alice, challenge.SignIn)
	req.Proven = []challenge.Proven{{Methods: []amr.Method{"app"}, Proof: amr.Proof{Kind: kind, ID: []byte("a")}}}
	h, err := w.m.Start(w.ctx, w.st, req, w.now)
	w.wantUntouched(err)
	if !isZero(h) {
		t.Error("a hand-off beside the error")
	}
}
