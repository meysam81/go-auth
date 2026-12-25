package recovery_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/recovery"
)

// stateWith is a complete credential state of a subject with a password and this
// answer for the recovery kind.
func stateWith(in amr.Inputs) amr.CredentialState {
	return amr.CredentialState{
		Epoch:     1,
		Password:  amr.Held(amr.PasswordVersion(1)),
		Passkeys:  amr.NoneHeld(),
		TOTP:      amr.NoneHeld(),
		Recovery:  in,
		Federated: amr.NotOffered(),
		Other:     amr.NotOffered(),
	}
}

// The attack: an adapter that swallows an error passes a zero status, and the
// account looks like one without a sheet (CWE-636).
func TestZeroStatusIsUnanswered(t *testing.T) {
	t.Parallel()
	good := recovery.Status{SheetID: "good", Remaining: 3, CreatedAt: now}
	for name, bad := range map[string]recovery.Status{
		"the zero status":           {},
		"every field but the sheet": {Remaining: 3, CreatedAt: now},
	} {
		for order, statuses := range map[string][]recovery.Status{"alone": {bad}, "first": {bad, good}, "last": {good, bad}} {
			in := recovery.FingerprintInputs(statuses...)
			if in.Answered() || in.Any() {
				t.Errorf("%s, %s: answered %v, held %v, want unanswered", name, order, in.Answered(), in.Any())
			}
			if stateWith(in).Complete() {
				t.Errorf("%s, %s: the state is complete", name, order)
			}
		}
	}
}

func TestFingerprintInputs_NoSheetIsNoneHeld(t *testing.T) {
	t.Parallel()
	in := recovery.FingerprintInputs()
	if !in.Answered() || in.Any() {
		t.Errorf("no sheet: answered %v, held %v, want answered and none held", in.Answered(), in.Any())
	}
	if !stateWith(in).Complete() {
		t.Error("the state of a subject without a sheet is not complete")
	}
}

// A sheet with no code left is held. Were it not, spending the last code would
// end the session it is about to open, and every other one.
func TestFingerprintInputs_SpentSheetStaysHeld(t *testing.T) {
	t.Parallel()
	for _, remaining := range []int{8, 1, 0} {
		in := recovery.FingerprintInputs(recovery.Status{SheetID: "the-id", Remaining: remaining, CreatedAt: now})
		if ids := in.IDs(); len(ids) != 1 || string(ids[0]) != "the-id" || !in.Contains([]byte("the-id")) {
			t.Errorf("%d codes left: ids %q, want the bytes of the sheet id", remaining, ids)
		}
	}
}

// A code is a way back in. It never raises what a sign-in requires.
func TestSheetRaisesNoFloor(t *testing.T) {
	t.Parallel()
	none, sheet := recovery.FingerprintInputs(), recovery.FingerprintInputs(recovery.Status{SheetID: "the-id", CreatedAt: now})
	for name, in := range map[string]amr.Inputs{"no sheet": none, "a sheet": sheet} {
		state := stateWith(in)
		if floor := state.Floor(); floor != amr.AnyFactor {
			t.Errorf("%s beside a password: floor = %d, want AnyFactor", name, floor)
		}
		state.TOTP = amr.Held([]byte("enrolment-1"))
		if floor := state.Floor(); floor != amr.MultiFactor {
			t.Errorf("%s beside a second factor: floor = %d, want MultiFactor", name, floor)
		}
	}
}
