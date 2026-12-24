package amr

import "math"

// Proof names the exact credential a sign-in proved. ID is one of the ids the
// application answers for Kind, and is new on every change to the credential,
// so a proof of an earlier one is refused.
type Proof struct {
	Kind InputKind
	ID   []byte
}

// Backed reports whether every part of methods still rests on a credential the
// subject holds. It says nothing of strength, which [Policy.Satisfies] answers.
// It is true only when all of these hold:
//
//   - state is complete;
//   - every proof names an id that state holds, not suspended, under the
//     proof's kind, a proof no method uses included: what a session records is
//     what its next request checks;
//   - every method other than MFA is in the policy, and proofs has one of the
//     kind its [Factor] names as Input;
//   - at least one method is not MFA;
//   - MFA, when present, stands beside HWK or SWK.
//
// One proof backs every method of its kind.
func (p Policy) Backed(methods []Method, proofs []Proof, state CredentialState) bool {
	if !state.Complete() {
		return false
	}
	// One entry for every value of InputKind, so a kind nobody defined is
	// looked up like any other and found unproved.
	var proved [math.MaxUint8 + 1]bool
	for _, proof := range proofs {
		if !state.Of(proof.Kind).Contains(proof.ID) {
			return false
		}
		proved[proof.Kind] = true
	}
	var method, key, mfa bool
	for _, m := range methods {
		if m == MFA {
			mfa = true
			continue
		}
		// A method the policy does not know has the zero Factor, whose Input is
		// NoInput: no proof names that kind.
		if !proved[p.Factors[m].Input] {
			return false
		}
		method = true
		if m == HWK || m == SWK {
			key = true
		}
	}
	return method && (!mfa || key)
}
