package amr

import (
	"maps"
	"time"
)

// Method is an authentication method: one of the values below or one the
// application defines. Only a method this application verified itself enters a
// set.
type Method string

// The methods the library issues or interprets. All but FED are RFC 8176
// values; FED is this library's name. The strings are persisted and never
// change.
const (
	PWD Method = "pwd" // password
	OTP Method = "otp" // time-based one-time password (RFC 6238)
	HWK Method = "hwk" // WebAuthn assertion, credential not backup-eligible (BE=0)
	SWK Method = "swk" // WebAuthn assertion, backup-eligible credential (BE=1)
	MFA Method = "mfa" // the WebAuthn assertion itself verified the user (UV=1)
	FED Method = "fed" // a sign-in proved by an upstream identity provider
)

// Class is a factor class: the kind of proof a method offers.
type Class uint8

// Factor classes. The numbers are persisted and never change.
const (
	Unknown    Class = iota // counts for nothing
	Knowledge               // pwd
	Possession              // otp, hwk, swk, application codes
	Federated               // an upstream identity provider
)

// InputKind names the kind of credential that backs a method.
type InputKind uint8

// Credential kinds. The numbers are persisted and never change; a new kind is
// appended.
const (
	NoInput        InputKind = iota // backs nothing
	PasswordInput                   // 1
	PasskeyInput                    // 2
	TOTPInput                       // 3
	RecoveryInput                   // 4
	FederatedInput                  // 5
	OtherInput                      // 6, a credential of a kind the application defines
)

// Factor classifies a method. PhishingResistant is true only for a method
// whose proof is bound to the origin (WebAuthn). Input is the credential kind
// that must still be held for the method to count in [Policy.Backed]; while it
// is NoInput the method backs nothing. [Policy.Satisfies] does not read it.
type Factor struct {
	Class             Class
	PhishingResistant bool
	Input             InputKind
}

// Policy classifies every method the application issues. A method absent
// from Factors counts for nothing: unknown is never a pass.
//
// MFA is a modifier, not a factor: it is never classified, and it counts only
// beside HWK or SWK.
type Policy struct{ Factors map[Method]Factor }

// Standard classifies PWD, OTP, HWK, SWK and FED, each with the credential kind
// behind it. MFA is a modifier and is not classified. An application extends a
// copy with its own methods, such as a recovery code. One that already names
// its federated method something else gives that name the Factor of FED and
// keeps it. Each call returns an independent policy.
func Standard() Policy {
	return Policy{Factors: map[Method]Factor{
		PWD: {Class: Knowledge, Input: PasswordInput},
		OTP: {Class: Possession, Input: TOTPInput},
		HWK: {Class: Possession, PhishingResistant: true, Input: PasskeyInput},
		SWK: {Class: Possession, PhishingResistant: true, Input: PasskeyInput},
		FED: {Class: Federated, Input: FederatedInput},
	}}
}

// With returns a copy of the policy that classifies m as f, replacing what the
// receiver says of m. The receiver is not modified. MFA is a modifier and can
// never be a factor, so classifying it is ignored.
func (p Policy) With(m Method, f Factor) Policy {
	factors := maps.Clone(p.Factors)
	if factors == nil {
		factors = make(map[Method]Factor, 1)
	}
	if m != MFA {
		factors[m] = f
	}
	return Policy{Factors: factors}
}

// Requirement is a strength a method set must reach. Requirements are ordered
// from weakest to strongest: where two apply, the higher one is demanded.
type Requirement uint8

// Requirements. The numbers are persisted and never change. The zero value is
// never met, so an unset requirement never passes.
const (
	NoRequirement     Requirement = iota // never met
	AnyFactor                            // one classified method
	MultiFactor                          // a first factor plus a possession factor, or one WebAuthn assertion with mfa
	PhishingResistant                    // MultiFactor with a phishing-resistant method among them
)

// Unmeetable is above every requirement and is never met. It is the
// [CredentialState.Floor] of an incomplete state, so the higher of that floor
// and any other requirement still refuses. A caller that lowers a floor leaves
// Unmeetable as it is.
const Unmeetable Requirement = 255

// Satisfies reports whether methods meet r. A method the policy does not
// classify, or classes Unknown, counts for nothing. NoRequirement, Unmeetable
// and every undefined value are never met.
//
// AnyFactor needs one Knowledge, Federated or Possession method. MultiFactor
// needs a Knowledge or Federated method and a Possession method, never two of
// the first two; or MFA beside HWK or SWK, where that method is classed
// Possession. MFA alone is nothing. PhishingResistant needs MultiFactor and at
// least one method that is PhishingResistant: one method of the set was bound
// to the origin and the set is multi-factor, not that this method alone
// verified the user.
//
// A flat set cannot say which assertion MFA came from, so it must hold only
// methods this application verified itself. Never copy an upstream identity
// provider's amr claim into it; record a federated sign-in as FED alone.
func (p Policy) Satisfies(methods []Method, r Requirement) bool {
	var first, possession, webauthn, uv, phishingResistant bool
	for _, m := range methods {
		if m == MFA {
			uv = true
			continue
		}
		f, ok := p.Factors[m]
		if !ok {
			continue
		}
		switch f.Class {
		case Knowledge, Federated:
			first = true
		case Possession:
			possession = true
		default:
			continue
		}
		if (m == HWK || m == SWK) && f.Class == Possession {
			webauthn = true
		}
		if f.PhishingResistant {
			phishingResistant = true
		}
	}
	anyF := first || possession
	multi := (first && possession) || (webauthn && uv)
	switch r {
	case AnyFactor:
		return anyF
	case MultiFactor:
		return multi
	case PhishingResistant:
		return multi && phishingResistant
	default:
		return false
	}
}

// Fresh reports whether authTime is recent enough: at most within before now.
// A zero authTime or one after now is never fresh. Freshness answers "recent
// enough for a settings change" and says nothing about strength.
func Fresh(authTime time.Time, within time.Duration, now time.Time) bool {
	if authTime.IsZero() || authTime.After(now) {
		return false
	}
	return now.Sub(authTime) <= within
}
