package amr_test

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

// backing is the standard policy with an application's recovery code and a
// credential kind of its own, each naming the credential behind it.
var backing = amr.Standard().
	With("rc", amr.Factor{Class: amr.Possession, Input: amr.RecoveryInput}).
	With("card", amr.Factor{Class: amr.Possession, Input: amr.OtherInput})

// methodOf is a method backed by kind k.
var methodOf = map[amr.InputKind]amr.Method{
	amr.PasswordInput:  amr.PWD,
	amr.PasskeyInput:   amr.HWK,
	amr.TOTPInput:      amr.OTP,
	amr.RecoveryInput:  "rc",
	amr.FederatedInput: amr.FED,
	amr.OtherInput:     "card",
}

// prove returns the proofs of the credentials allHeld holds of these kinds.
func prove(ks ...amr.InputKind) []amr.Proof {
	proofs := make([]amr.Proof, len(ks))
	for i, k := range ks {
		proofs[i] = amr.Proof{Kind: k, ID: idOf(k)}
	}
	return proofs
}

func set(ms ...amr.Method) []amr.Method { return ms }

func wantBacked(t *testing.T, name string, ms []amr.Method, ps []amr.Proof, s amr.CredentialState) {
	t.Helper()
	if !backing.Backed(ms, ps, s) {
		t.Errorf("%s: %v with %v is refused", name, ms, ps)
	}
}

func wantNotBacked(t *testing.T, name string, ms []amr.Method, ps []amr.Proof, s amr.CredentialState) {
	t.Helper()
	if backing.Backed(ms, ps, s) {
		t.Errorf("%s: %v with %v is accepted", name, ms, ps)
	}
}

func TestBacked_AcceptsProvedSets(t *testing.T) {
	t.Parallel()
	pw, pk, otp := amr.PasswordInput, amr.PasskeyInput, amr.TOTPInput
	for _, k := range kinds {
		wantBacked(t, fmt.Sprintf("kind %d", k), set(methodOf[k]), prove(k), allHeld())
	}
	for _, tt := range []struct {
		name    string
		methods []amr.Method
		proofs  []amr.Proof
	}{
		{"synced passkey", set("swk"), prove(pk)},
		{"password and totp", set("pwd", "otp"), prove(pw, otp)},
		{"proofs in another order", set("pwd", "otp"), prove(otp, pw)},
		{"password and key", set("pwd", "hwk"), prove(pw, pk)},
		{"user-verified device-bound key", set("hwk", "mfa"), prove(pk)},
		{"user-verified synced passkey", set("swk", "mfa"), prove(pk)},
		{"mfa first", set("mfa", "swk"), prove(pk)},
		{"mfa beside a key and a password", set("pwd", "hwk", "mfa"), prove(pw, pk)},
		{"duplicated method", set("pwd", "pwd"), prove(pw)},
		{"duplicated proof", set("pwd"), prove(pw, pw)},
		{"extra valid proofs", set("pwd"), prove(kinds...)},
	} {
		wantBacked(t, tt.name, tt.methods, tt.proofs, allHeld())
	}
}

// A state with an unanswered kind backs nothing, the kinds it did answer
// included (CWE-636).
func TestBacked_IncompleteStateRefused(t *testing.T) {
	t.Parallel()
	for _, proved := range kinds {
		for _, missing := range kinds {
			s := with(allHeld(), missing, amr.Inputs{})
			wantNotBacked(t, fmt.Sprintf("kind %d unanswered", missing), set(methodOf[proved]), prove(proved), s)
		}
	}
}

// What a session records is what its next request checks, so a proof that no
// method uses must hold too (CWE-613).
func TestBacked_StaleExtraProofRefused(t *testing.T) {
	t.Parallel()
	for _, k := range kinds {
		if k == amr.PasswordInput {
			continue
		}
		proofs := prove(amr.PasswordInput, k)
		wantBacked(t, "before the removal", set("pwd"), proofs, allHeld())
		s := with(allHeld(), k, amr.NoneHeld())
		wantNotBacked(t, fmt.Sprintf("kind %d removed", k), set("pwd"), proofs, s)
		wantNotBacked(t, fmt.Sprintf("kind %d removed, proof first", k), set("pwd"), prove(k, amr.PasswordInput), s)
	}
}

// An id proves only the kind it is held under (CWE-287).
func TestBacked_ProofOfAnotherKindRefused(t *testing.T) {
	t.Parallel()
	others := append([]amr.InputKind{amr.NoInput, 7, 255}, kinds...)
	for _, k := range kinds {
		for _, as := range others {
			if as == k {
				continue
			}
			mislabelled := amr.Proof{Kind: as, ID: idOf(k)}
			name := fmt.Sprintf("id of kind %d as kind %d", k, as)
			wantNotBacked(t, name, set(methodOf[k]), []amr.Proof{mislabelled}, allHeld())
			wantNotBacked(t, name+", beside the right one", set(methodOf[k]), append(prove(k), mislabelled), allHeld())
			if m, ok := methodOf[as]; ok {
				wantNotBacked(t, name+", for that kind's method", set(m), []amr.Proof{mislabelled}, allHeld())
			}
		}
	}
}

// A proof without an id names no credential (CWE-287).
func TestBacked_EmptyProofIDRefused(t *testing.T) {
	t.Parallel()
	for _, k := range kinds {
		for _, id := range [][]byte{nil, {}} {
			ps := []amr.Proof{{Kind: k, ID: id}}
			wantNotBacked(t, "held", set(methodOf[k]), ps, allHeld())
			wantNotBacked(t, "none held", set(methodOf[k]), ps, with(allHeld(), k, amr.NoneHeld()))
			wantNotBacked(t, "beside the right one", set(methodOf[k]), append(prove(k), ps...), allHeld())
		}
	}
}

// A credential in doubt proves nothing (CWE-287).
func TestBacked_SuspendedProofRefused(t *testing.T) {
	t.Parallel()
	for _, k := range kinds {
		s := with(allHeld(), k, amr.Held(idOf(k)).Suspend(idOf(k)))
		wantNotBacked(t, fmt.Sprintf("kind %d", k), set(methodOf[k]), prove(k), s)
	}
}

// A method the policy does not know is never carried along by one it does
// (CWE-287).
func TestBacked_MethodNotInPolicyRefused(t *testing.T) {
	t.Parallel()
	wantNotBacked(t, "alone", set("email"), prove(kinds...), allHeld())
	wantNotBacked(t, "after a proved method", set("pwd", "email"), prove(kinds...), allHeld())
	wantNotBacked(t, "before a proved method", set("email", "pwd"), prove(kinds...), allHeld())
}

// A policy written without Input still classifies its methods, and backs none
// of them until each names its credential kind (CWE-636).
func TestBacked_InputUnsetRefused(t *testing.T) {
	t.Parallel()
	for _, input := range []amr.InputKind{amr.NoInput, 7, 255} {
		p := amr.Standard().With("x", amr.Factor{Class: amr.Possession, Input: input})
		if !p.Satisfies(set("pwd", "x"), amr.MultiFactor) {
			t.Fatalf("Input %d: the method is not classified", input)
		}
		for _, ms := range [][]amr.Method{set("x"), set("pwd", "x")} {
			if p.Backed(ms, prove(kinds...), allHeld()) {
				t.Errorf("Input %d: %v is accepted", input, ms)
			}
		}
	}
}

// A second factor claimed with only the first one proved (CWE-308).
func TestBacked_MethodWithoutItsProofRefused(t *testing.T) {
	t.Parallel()
	wantNotBacked(t, "totp claimed", set("pwd", "otp"), prove(amr.PasswordInput), allHeld())
	wantNotBacked(t, "password claimed", set("pwd", "otp"), prove(amr.TOTPInput), allHeld())
	for _, k := range kinds {
		wantNotBacked(t, "no proof", set(methodOf[k]), nil, allHeld())
		var rest []amr.InputKind
		for _, other := range kinds {
			if other != k {
				rest = append(rest, other)
			}
		}
		wantNotBacked(t, "every proof but its own", set(methodOf[k]), prove(rest...), allHeld())
	}
}

// Nothing proved is not a sign-in (CWE-287).
func TestBacked_EmptySetRefused(t *testing.T) {
	t.Parallel()
	for _, ms := range [][]amr.Method{nil, {}} {
		wantNotBacked(t, "no proof", ms, nil, allHeld())
		wantNotBacked(t, "a valid proof", ms, prove(amr.PasswordInput), allHeld())
	}
}

// mfa modifies an assertion; without one it says nothing (CWE-308).
func TestBacked_MFAAloneRefused(t *testing.T) {
	t.Parallel()
	classified := amr.Policy{Factors: map[amr.Method]amr.Factor{
		amr.MFA: {Class: amr.Possession, PhishingResistant: true, Input: amr.PasskeyInput},
	}}
	for name, p := range map[string]amr.Policy{"standard": backing, "hand-built": classified} {
		for _, ms := range [][]amr.Method{set("mfa"), set("mfa", "mfa")} {
			if p.Backed(ms, prove(amr.PasskeyInput), allHeld()) || p.Backed(ms, nil, allHeld()) {
				t.Errorf("%s policy: %v is accepted", name, ms)
			}
		}
	}
}

// mfa beside anything but a proved key would turn one factor into two
// (CWE-308).
func TestBacked_MFANeedsProvedKey(t *testing.T) {
	t.Parallel()
	pw, pk, otp := amr.PasswordInput, amr.PasskeyInput, amr.TOTPInput
	for _, tt := range []struct {
		name    string
		methods []amr.Method
		proofs  []amr.Proof
	}{
		{"password", set("pwd", "mfa"), prove(pw)},
		{"password, an unused passkey proof", set("pwd", "mfa"), prove(pw, pk)},
		{"password and totp", set("pwd", "otp", "mfa"), prove(pw, otp)},
		{"password and totp, an unused passkey proof", set("pwd", "otp", "mfa"), prove(pw, otp, pk)},
		{"federated", set("fed", "mfa"), prove(amr.FederatedInput)},
		{"hwk without its proof", set("hwk", "mfa"), nil},
		{"swk without its proof", set("swk", "mfa"), nil},
		{"hwk without its proof, beside a password", set("pwd", "hwk", "mfa"), prove(pw)},
	} {
		wantNotBacked(t, tt.name, tt.methods, tt.proofs, allHeld())
	}
}

// A clone-marked passkey ends the sessions it proved (CWE-613).
func TestBacked_MFABesideSuspendedPasskeyRefused(t *testing.T) {
	t.Parallel()
	pk := idOf(amr.PasskeyInput)
	for name, in := range map[string]amr.Inputs{
		"suspended":                    amr.NoneHeld().Suspend(pk),
		"suspended beside a sound one": amr.Held([]byte("other")).Suspend(pk),
	} {
		s := with(allHeld(), amr.PasskeyInput, in)
		wantNotBacked(t, name, set("hwk", "mfa"), prove(amr.PasskeyInput), s)
		wantNotBacked(t, name, set("swk", "mfa"), prove(amr.PasskeyInput), s)
	}
}

// A session that rests on a recovery sheet ends when the sheet is replaced or
// removed (CWE-613).
func TestBacked_ReplacedRecoverySheetRefused(t *testing.T) {
	t.Parallel()
	old := []amr.Proof{{Kind: amr.RecoveryInput, ID: []byte("sheet-1")}}
	wantBacked(t, "current sheet", set("rc"), old, with(allHeld(), amr.RecoveryInput, held("sheet-1")))
	wantNotBacked(t, "replaced", set("rc"), old, with(allHeld(), amr.RecoveryInput, held("sheet-2")))
	wantNotBacked(t, "removed", set("rc"), old, with(allHeld(), amr.RecoveryInput, amr.NoneHeld()))
}

// A password removed and set again is another credential (CWE-613).
func TestBacked_ReAddedCredentialNeedsItsNewID(t *testing.T) {
	t.Parallel()
	first := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}
	second := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(2)}}
	s := with(allHeld(), amr.PasswordInput, amr.Held(amr.PasswordVersion(2)))
	wantNotBacked(t, "version 1", set("pwd"), first, s)
	wantBacked(t, "version 2", set("pwd"), second, s)
}

// Each zero value, alone in a call that is otherwise accepted, refuses
// (CWE-636).
func TestBacked_ZeroValuesRefuse(t *testing.T) {
	t.Parallel()
	ms, ps, s := set("pwd"), prove(amr.PasswordInput), allHeld()
	wantBacked(t, "the call itself", ms, ps, s)
	if (amr.Policy{}).Backed(ms, ps, s) {
		t.Error("the zero Policy backs a method")
	}
	if backing.With("pwd", amr.Factor{}).Backed(ms, ps, s) {
		t.Error("the zero Factor backs a method")
	}
	wantNotBacked(t, "the zero Method", set(""), ps, s)
	wantNotBacked(t, "the zero Proof", ms, []amr.Proof{{}}, s)
	wantNotBacked(t, "the zero Proof beside a valid one", ms, append(ps, amr.Proof{}), s)
	wantNotBacked(t, "the zero CredentialState", ms, ps, amr.CredentialState{})
}

// Backed says a set rests on held credentials, never that it is strong.
func TestBacked_SaysNothingOfStrength(t *testing.T) {
	t.Parallel()
	wantBacked(t, "one factor", set("pwd"), prove(amr.PasswordInput), allHeld())
	if backing.Satisfies(set("pwd"), amr.MultiFactor) {
		t.Error("a password alone is multi-factor")
	}
	p := backing.With("card", amr.Factor{Class: amr.Unknown, Input: amr.OtherInput})
	if !p.Backed(set("card"), prove(amr.OtherInput), allHeld()) {
		t.Error("a proved method of class Unknown is refused")
	}
	for v := range 256 {
		if p.Satisfies(set("card"), amr.Requirement(v)) {
			t.Errorf("a method of class Unknown meets %d", v)
		}
	}
	wantBacked(t, "hwk and swk on one proof", set("hwk", "swk"), prove(amr.PasskeyInput), allHeld())
}

// Every set of methods against every set of proofs, compared with the five
// conditions written out.
func TestBacked_ExhaustiveAgainstRule(t *testing.T) {
	t.Parallel()
	s := with(allHeld(), amr.PasskeyInput, amr.Held(idOf(amr.PasskeyInput)).Suspend([]byte("cloned")))
	type proof struct {
		amr.Proof
		sound bool
	}
	valid := prove(amr.PasswordInput, amr.TOTPInput, amr.PasskeyInput, amr.FederatedInput, amr.RecoveryInput)
	proofs := make([]proof, 0, len(valid)+2)
	for _, p := range valid {
		proofs = append(proofs, proof{p, true})
	}
	proofs = append(proofs,
		proof{amr.Proof{Kind: amr.PasswordInput, ID: []byte("earlier")}, false},
		proof{amr.Proof{Kind: amr.PasskeyInput, ID: []byte("cloned")}, false})
	needs := map[amr.Method]amr.InputKind{
		"pwd": amr.PasswordInput, "otp": amr.TOTPInput, "hwk": amr.PasskeyInput,
		"swk": amr.PasskeyInput, "fed": amr.FederatedInput, "rc": amr.RecoveryInput,
	}
	all := set("pwd", "otp", "hwk", "swk", "fed", "mfa", "rc", "xyz")
	accepted := 0
	for mask := range 1 << len(proofs) {
		var given []amr.Proof
		sound, proved := true, map[amr.InputKind]bool{}
		for i, p := range proofs {
			if mask&(1<<i) != 0 {
				given = append(given, p.Proof)
				sound = sound && p.sound
				proved[p.Kind] = true
			}
		}
		subsets(all, func(ms []amr.Method, in map[amr.Method]bool) {
			want := sound && len(ms) > 0 && (len(ms) > 1 || !in["mfa"])
			for _, m := range ms {
				kind, known := needs[m]
				want = want && (m == "mfa" || known && proved[kind])
			}
			want = want && (!in["mfa"] || in["hwk"] || in["swk"])
			if want {
				accepted++
			}
			if got := backing.Backed(ms, given, s); got != want {
				t.Errorf("Backed(%v, %v) = %v, want %v", ms, given, got, want)
			}
		})
	}
	if accepted == 0 {
		t.Error("no combination was accepted: the comparison tested only refusals")
	}
}
