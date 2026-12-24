package amr_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
)

var app = amr.Standard().
	With("sso", amr.Factor{Class: amr.Federated}).
	With("rc", amr.Factor{Class: amr.Possession}).
	With("email", amr.Factor{Class: amr.Possession})

func TestSatisfies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		set          []amr.Method
		any, mf, phr bool
	}{
		{"password only", []amr.Method{"pwd"}, true, false, false},
		{"password and totp", []amr.Method{"pwd", "otp"}, true, true, false},
		{"user-verified synced passkey", []amr.Method{"swk", "mfa"}, true, true, true},
		{"device-bound key without UV", []amr.Method{"hwk"}, true, false, false},
		{"password and security key", []amr.Method{"pwd", "hwk"}, true, true, true},
		{"mfa alone", []amr.Method{"mfa"}, false, false, false},
		{"mfa beside otp is not webauthn", []amr.Method{"otp", "mfa"}, true, false, false},
		{"empty", nil, false, false, false},
		{"unknown value", []amr.Method{"xyz"}, false, false, false},
		{"sso alone", []amr.Method{"sso"}, true, false, false},
		{"sso and totp", []amr.Method{"sso", "otp"}, true, true, false},
		{"password and sso are two first factors", []amr.Method{"pwd", "sso"}, true, false, false},
		{"recovery path", []amr.Method{"pwd", "rc", "email", "otp"}, true, true, false},
		{"sso and passkey", []amr.Method{"sso", "swk"}, true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := app.Satisfies(tt.set, amr.AnyFactor); got != tt.any {
				t.Errorf("AnyFactor = %v, want %v", got, tt.any)
			}
			if got := app.Satisfies(tt.set, amr.MultiFactor); got != tt.mf {
				t.Errorf("MultiFactor = %v, want %v", got, tt.mf)
			}
			if got := app.Satisfies(tt.set, amr.PhishingResistant); got != tt.phr {
				t.Errorf("PhishingResistant = %v, want %v", got, tt.phr)
			}
		})
	}
}

// An unset or undefined requirement must not read as a pass (CWE-636).
func TestSatisfies_UndefinedRequirementFailsClosed(t *testing.T) {
	t.Parallel()
	strongest := []amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa", "sso", "rc", "email"}
	sets := [][]amr.Method{strongest, {"pwd", "hwk"}, {"swk", "mfa"}, {"pwd"}, nil}
	for _, r := range []amr.Requirement{amr.NoRequirement, 4, 99, 254, amr.Unmeetable} {
		for _, set := range sets {
			if app.Satisfies(set, r) {
				t.Errorf("Satisfies(%v, %d) = true, want false", set, r)
			}
		}
	}
}

// mfa names no factor of its own, so it cannot stand in for a second one
// (CWE-308).
func TestMFAIsNeverAFactor(t *testing.T) {
	t.Parallel()
	if _, ok := amr.Standard().Factors[amr.MFA]; ok {
		t.Fatal("Standard classifies mfa")
	}
	p := amr.Standard().With(amr.MFA, amr.Factor{Class: amr.Possession, PhishingResistant: true})
	if _, ok := p.Factors[amr.MFA]; ok {
		t.Error("With classified mfa")
	}
	// A hand-built policy that classifies mfa still does not count it.
	raw := amr.Policy{Factors: map[amr.Method]amr.Factor{
		amr.MFA: {Class: amr.Possession, PhishingResistant: true},
		amr.PWD: {Class: amr.Knowledge},
	}}
	for _, pol := range []amr.Policy{p, raw} {
		for _, r := range []amr.Requirement{amr.AnyFactor, amr.MultiFactor, amr.PhishingResistant} {
			if pol.Satisfies([]amr.Method{"mfa"}, r) {
				t.Errorf("mfa alone satisfied %d", r)
			}
		}
		if pol.Satisfies([]amr.Method{"pwd", "mfa"}, amr.MultiFactor) {
			t.Error("pwd and mfa counted as multi-factor")
		}
	}
}

func TestWith_ZeroPolicy(t *testing.T) {
	t.Parallel()
	p := amr.Policy{}.With("pwd", amr.Factor{Class: amr.Knowledge})
	if !p.Satisfies([]amr.Method{"pwd"}, amr.AnyFactor) {
		t.Error("With on a zero Policy lost the method")
	}
}

// subsets calls f with every subset of all.
func subsets(all []amr.Method, f func(set []amr.Method, in map[amr.Method]bool)) {
	for mask := range 1 << len(all) {
		var set []amr.Method
		in := make(map[amr.Method]bool, len(all))
		for i, m := range all {
			if mask&(1<<i) != 0 {
				set = append(set, m)
				in[m] = true
			}
		}
		f(set, in)
	}
}

// Every subset against every requirement value: a set reaches multi-factor or
// phishing-resistant only with a second factor (CWE-308), and an unclassified
// or Unknown method adds nothing (CWE-636).
func TestSatisfies_ExhaustiveImplications(t *testing.T) {
	t.Parallel()
	p := app.With("unk", amr.Factor{Class: amr.Unknown, PhishingResistant: true})
	all := []amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa", "sso", "rc", "email", "xyz", "unk"}
	subsets(all, func(set []amr.Method, in map[amr.Method]bool) {
		// Oracle in set terms, independent of the implementation.
		firstFactor := in["pwd"] || in["sso"] || in["fed"]
		possession := in["otp"] || in["hwk"] || in["swk"] || in["rc"] || in["email"]
		key := in["hwk"] || in["swk"]
		wantAny := firstFactor || possession
		wantMulti := (firstFactor && possession) || (in["mfa"] && key)
		want := map[amr.Requirement]bool{
			amr.AnyFactor:         wantAny,
			amr.MultiFactor:       wantMulti,
			amr.PhishingResistant: wantMulti && key,
		}
		rev := slices.Clone(set)
		slices.Reverse(rev)
		dup := slices.Concat(set, set)
		for v := range 256 {
			r := amr.Requirement(v)
			if got := p.Satisfies(set, r); got != want[r] {
				t.Errorf("Satisfies(%v, %d) = %v, want %v", set, r, got, want[r])
			}
			if p.Satisfies(rev, r) != want[r] || p.Satisfies(dup, r) != want[r] {
				t.Errorf("Satisfies(%v, %d) depends on order or duplicates", set, r)
			}
		}
	})
}

// The numbers and strings below are persisted by other packages and by
// applications: a change here breaks stored sessions.
func TestGoldenValues(t *testing.T) {
	t.Parallel()
	for m, want := range map[amr.Method]string{
		amr.PWD: "pwd", amr.OTP: "otp", amr.HWK: "hwk", amr.SWK: "swk", amr.MFA: "mfa", amr.FED: "fed",
	} {
		if string(m) != want {
			t.Errorf("Method %q, want %q", m, want)
		}
	}
	for i, c := range []amr.Class{amr.Unknown, amr.Knowledge, amr.Possession, amr.Federated} {
		if int(c) != i {
			t.Errorf("Class = %d, want %d", c, i)
		}
	}
	for i, k := range []amr.InputKind{
		amr.NoInput, amr.PasswordInput, amr.PasskeyInput, amr.TOTPInput,
		amr.RecoveryInput, amr.FederatedInput, amr.OtherInput,
	} {
		if int(k) != i {
			t.Errorf("InputKind = %d, want %d", k, i)
		}
	}
	for i, r := range []amr.Requirement{amr.NoRequirement, amr.AnyFactor, amr.MultiFactor, amr.PhishingResistant} {
		if int(r) != i {
			t.Errorf("Requirement = %d, want %d", r, i)
		}
	}
	if amr.Unmeetable != 255 {
		t.Errorf("Unmeetable = %d, want 255", amr.Unmeetable)
	}
}

func TestStandard_ClassifiesEachMethodWithItsInput(t *testing.T) {
	t.Parallel()
	want := map[amr.Method]amr.Factor{
		"pwd": {Class: amr.Knowledge, Input: amr.PasswordInput},
		"otp": {Class: amr.Possession, Input: amr.TOTPInput},
		"hwk": {Class: amr.Possession, PhishingResistant: true, Input: amr.PasskeyInput},
		"swk": {Class: amr.Possession, PhishingResistant: true, Input: amr.PasskeyInput},
		"fed": {Class: amr.Federated, Input: amr.FederatedInput},
	}
	if got := amr.Standard().Factors; !maps.Equal(got, want) {
		t.Errorf("Standard() = %v, want %v", got, want)
	}
}

func TestWith_CarriesInputAndLeavesReceiver(t *testing.T) {
	t.Parallel()
	base := amr.Standard()
	before := maps.Clone(base.Factors)
	f := amr.Factor{Class: amr.Possession, PhishingResistant: true, Input: amr.OtherInput}
	for _, m := range []amr.Method{"card", amr.PWD} {
		if got := base.With(m, f).Factors[m]; got != f {
			t.Errorf("With(%q) holds %v, want %v", m, got, f)
		}
	}
	if !maps.Equal(base.Factors, before) {
		t.Errorf("With changed its receiver: %v, want %v", base.Factors, before)
	}
}

func TestRequirement_OrderedWeakestToStrongest(t *testing.T) {
	t.Parallel()
	order := []amr.Requirement{
		amr.NoRequirement, amr.AnyFactor, amr.MultiFactor, amr.PhishingResistant, amr.Unmeetable,
	}
	for i := 1; i < len(order); i++ {
		if order[i-1] >= order[i] {
			t.Errorf("requirement %d is not below %d", order[i-1], order[i])
		}
	}
	all := []amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa", "sso", "rc", "xyz"}
	subsets(all, func(set []amr.Method, _ map[amr.Method]bool) {
		for r := amr.PhishingResistant; r > amr.AnyFactor; r-- {
			if app.Satisfies(set, r) && !app.Satisfies(set, r-1) {
				t.Errorf("%v meets %d but not %d", set, r, r-1)
			}
		}
	})
}

// An application that already names its federated method keeps its name.
func TestSatisfies_OwnFederatedNameEqualsFed(t *testing.T) {
	t.Parallel()
	p := amr.Standard().With("sso", amr.Standard().Factors[amr.FED])
	subsets([]amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa"}, func(set []amr.Method, _ map[amr.Method]bool) {
		own := slices.Clone(set)
		for i, m := range own {
			if m == amr.FED {
				own[i] = "sso"
			}
		}
		for v := range 256 {
			r := amr.Requirement(v)
			if p.Satisfies(own, r) != p.Satisfies(set, r) {
				t.Errorf("requirement %d: %v and %v differ", r, own, set)
			}
		}
	})
}

// Strength and backing are separate questions: Input says nothing of strength.
func TestSatisfies_InputDoesNotChangeStrength(t *testing.T) {
	t.Parallel()
	bare := amr.Policy{Factors: maps.Clone(app.Factors)}
	for m, f := range bare.Factors {
		f.Input = amr.NoInput
		bare.Factors[m] = f
	}
	all := []amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa", "sso", "rc"}
	subsets(all, func(set []amr.Method, _ map[amr.Method]bool) {
		for v := range 256 {
			r := amr.Requirement(v)
			if bare.Satisfies(set, r) != app.Satisfies(set, r) {
				t.Errorf("Satisfies(%v, %d) depends on Input", set, r)
			}
		}
	})
}

func TestSatisfies_PolicyOverrides(t *testing.T) {
	t.Parallel()
	noHWK := amr.Standard()
	delete(noHWK.Factors, amr.HWK)
	tests := []struct {
		name         string
		p            amr.Policy
		set          []amr.Method
		any, mf, phr bool
	}{
		{"swk reclassified Unknown", amr.Standard().With(amr.SWK, amr.Factor{}), []amr.Method{"swk", "mfa"}, false, false, false},
		{"hwk removed from policy", noHWK, []amr.Method{"hwk", "mfa"}, false, false, false},
		{"hwk reclassified Knowledge", amr.Standard().With(amr.HWK, amr.Factor{Class: amr.Knowledge, PhishingResistant: true}), []amr.Method{"hwk", "mfa"}, true, false, false},
		{"hwk reclassified Federated", amr.Standard().With(amr.HWK, amr.Factor{Class: amr.Federated, PhishingResistant: true}), []amr.Method{"hwk", "mfa"}, true, false, false},
		{"Unknown never phishing resistant", amr.Standard().With("x", amr.Factor{Class: amr.Unknown, PhishingResistant: true}), []amr.Method{"pwd", "otp", "x"}, true, true, false},
		{"undefined class counts for nothing", amr.Standard().With("x", amr.Factor{Class: amr.Class(9), PhishingResistant: true}), []amr.Method{"x"}, false, false, false},
		{"undefined class beside pwd", amr.Standard().With("x", amr.Factor{Class: amr.Class(9)}), []amr.Method{"pwd", "x"}, true, false, false},
		{"zero policy", amr.Policy{}, []amr.Method{"pwd", "otp", "hwk", "swk", "mfa"}, false, false, false},
		{"two possession methods", app, []amr.Method{"otp", "hwk"}, true, false, false},
		{"two app possession methods", app, []amr.Method{"rc", "email"}, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := [3]bool{
				tt.p.Satisfies(tt.set, amr.AnyFactor),
				tt.p.Satisfies(tt.set, amr.MultiFactor),
				tt.p.Satisfies(tt.set, amr.PhishingResistant),
			}
			if want := [3]bool{tt.any, tt.mf, tt.phr}; got != want {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestStandard_ReturnsIndependentCopies(t *testing.T) {
	t.Parallel()
	a := amr.Standard()
	a.Factors["pwd"] = amr.Factor{Class: amr.Unknown}
	delete(a.Factors, "otp")
	b := amr.Standard()
	if b.Factors["pwd"].Class != amr.Knowledge || b.Factors["otp"].Class != amr.Possession {
		t.Error("mutating one Standard() leaked into the next")
	}

	base := amr.Standard()
	n := len(base.Factors)
	derived := base.With("sso", amr.Factor{Class: amr.Federated})
	if len(base.Factors) != n {
		t.Error("With mutated its receiver")
	}
	if _, ok := base.Factors["sso"]; ok {
		t.Error("With leaked into its receiver")
	}
	if derived.Factors["sso"].Class != amr.Federated {
		t.Error("With did not add the method")
	}
}

// A clock that is unset or runs backwards makes nothing fresh (CWE-613).
func TestFresh(t *testing.T) {
	t.Parallel()
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	within := 5 * time.Minute
	tests := []struct {
		name   string
		auth   time.Time
		within time.Duration
		now    time.Time
		want   bool
	}{
		{"zero authTime", time.Time{}, within, noon, false},
		{"authTime after now", noon.Add(time.Nanosecond), within, noon, false},
		{"authTime equals now", noon, within, noon, true},
		{"exactly within", noon.Add(-within), within, noon, true},
		{"within plus 1ns", noon.Add(-within - time.Nanosecond), within, noon, false},
		{"zero now", noon, within, time.Time{}, false},
		{"zero authTime and zero now", time.Time{}, within, time.Time{}, false},
		{"now went back a second", noon, within, noon.Add(-time.Second), false},
		{"within zero, authTime equals now", noon, 0, noon, true},
		{"within zero, 1ns earlier", noon.Add(-time.Nanosecond), 0, noon, false},
		{"negative within", noon, -time.Nanosecond, noon, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := amr.Fresh(tt.auth, tt.within, tt.now); got != tt.want {
				t.Errorf("Fresh = %v, want %v", got, tt.want)
			}
		})
	}
}
