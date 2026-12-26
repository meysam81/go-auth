package challenge

import (
	"errors"
	"fmt"
	"slices"

	"github.com/meysam81/go-auth/v2/amr"
)

// Satisfied is the rule alone. It is true only when methods is not empty, state
// is complete, every method and every proof still rests on a credential that
// state holds and does not suspend, and the methods meet the floor of state.
//
// Nothing backs an empty set, and an incomplete state backs nothing, so Backed
// refuses both.
func (m *Manager) Satisfied(state amr.CredentialState, methods []amr.Method, proofs []amr.Proof) bool {
	return m != nil && m.policy.Backed(methods, proofs, state) && m.policy.Satisfies(methods, state.Floor())
}

// named reports whether p names a credential: an id, of a kind this release
// knows. A stored proof of another kind is a fault, for no rule here judges it.
func named(p *amr.Proof) bool {
	return p.Kind > amr.NoInput && p.Kind <= amr.OtherInput && len(p.ID) != 0
}

// checkProven refuses what an application cannot mean. A method the policy
// classes Unknown but gives the kind of the proof is accepted: it is recorded
// and counts for nothing.
func (m *Manager) checkProven(p *Proven) error {
	if len(p.Methods) == 0 {
		return errors.New("a Proven names no method")
	}
	if !named(&p.Proof) {
		return errors.New("a Proven names no credential")
	}
	var mfa, key bool
	for _, method := range p.Methods {
		if method == amr.MFA {
			mfa = true
			continue
		}
		// A method the policy does not know has the zero Factor, whose Input is
		// NoInput, which no proof here names.
		if m.policy.Factors[method].Input != p.Proof.Kind {
			return fmt.Errorf("the policy does not classify method %q with the kind of its proof", method)
		}
		key = key || method == amr.HWK || method == amr.SWK
	}
	if mfa && !key {
		return errors.New("mfa stands beside hwk or swk only")
	}
	return nil
}

// checkClass refuses a set that belongs to another class. A sign-in through an
// identity provider that spent the budget of the password path would let whoever
// controls one shut the owner out of the other, and a step-up takes the
// application's own factors, never what a provider asserted.
func (m *Manager) checkClass(c Class, methods []amr.Method) error {
	if c == Recovery { // it keeps the methods of the sign-in it began as
		return nil
	}
	federated := slices.ContainsFunc(methods, func(method amr.Method) bool {
		return m.policy.Factors[method].Class == amr.Federated
	})
	if federated != (c == FederatedSignIn) {
		return errors.New("a federated method makes a FederatedSignIn, and only that")
	}
	return nil
}

// fold adds what was proved to a set. once is false when a method is there
// already: a second code of one sheet is not a second proof. mfa is a modifier
// and is recorded once.
func fold(methods []amr.Method, proofs []amr.Proof, add ...Proven) (_ []amr.Method, _ []amr.Proof, once bool) {
	methods, proofs, once = slices.Clone(methods), cloneProofs(proofs), true
	for _, p := range add {
		for _, method := range p.Methods {
			if !slices.Contains(methods, method) {
				methods = append(methods, method)
			} else if method != amr.MFA {
				once = false
			}
		}
		proofs = append(proofs, cloneProofs([]amr.Proof{p.Proof})...)
	}
	return methods, proofs, once
}
