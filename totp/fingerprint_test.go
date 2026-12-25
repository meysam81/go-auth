package totp_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/totp"
)

// stateWith is a complete credential state of a subject with a password and
// this answer for the TOTP kind.
func stateWith(in amr.Inputs) amr.CredentialState {
	return amr.CredentialState{
		Epoch:     1,
		Password:  amr.Held(amr.PasswordVersion(1)),
		Passkeys:  amr.NoneHeld(),
		TOTP:      in,
		Recovery:  amr.NoneHeld(),
		Federated: amr.NotOffered(),
		Other:     amr.NotOffered(),
	}
}

// The numbers are stored, and two of them are inside the associated data of
// every sealed secret.
func TestStateNumbersAreFixed(t *testing.T) {
	t.Parallel()
	for state, want := range map[totp.State]uint8{totp.StateUnset: 0, totp.Pending: 1, totp.Enabled: 2, totp.Disabled: 3} {
		if uint8(state) != want {
			t.Errorf("state %d, want %d", state, want)
		}
	}
}

// The attack: start an enrolment on a stolen session and count as having a
// second factor (CWE-287).
func TestFingerprintInputs_PendingNotHeld(t *testing.T) {
	t.Parallel()
	pending := totp.Record{ID: "new", State: totp.Pending}
	in := totp.FingerprintInputs(pending)
	if !in.Answered() || in.Any() {
		t.Errorf("a pending record: answered %v, held %v, want answered and none held", in.Answered(), in.Any())
	}
	if floor := stateWith(in).Floor(); floor != amr.AnyFactor {
		t.Errorf("floor = %d, want AnyFactor", floor)
	}
	in = totp.FingerprintInputs(pending, totp.Record{ID: "old", State: totp.Enabled})
	if in.Contains([]byte("new")) || !in.Contains([]byte("old")) || len(in.IDs()) != 1 {
		t.Errorf("beside an enabled record: ids %q, want only the enabled one", in.IDs())
	}
}

// The attack: an adapter that swallows an error passes a zero record, and the
// account looks like one without a second factor (CWE-636).
func TestZeroRecordIsUnanswered(t *testing.T) {
	t.Parallel()
	good := totp.Record{ID: "good", State: totp.Enabled}
	for name, bad := range map[string]totp.Record{
		"the zero record":        {},
		"an unset state":         {ID: "id"},
		"pending without an id":  {State: totp.Pending},
		"enabled without an id":  {State: totp.Enabled},
		"disabled without an id": {State: totp.Disabled},
		"state 4":                {ID: "id", State: 4},
		"state 255":              {ID: "id", State: 255},
	} {
		for order, records := range map[string][]totp.Record{"alone": {bad}, "first": {bad, good}, "last": {good, bad}} {
			in := totp.FingerprintInputs(records...)
			if in.Answered() || in.Any() {
				t.Errorf("%s, %s: answered %v, held %v, want unanswered", name, order, in.Answered(), in.Any())
			}
			if stateWith(in).Complete() {
				t.Errorf("%s, %s: the state is complete", name, order)
			}
		}
	}
}

func TestFingerprintInputs_NoRecordIsNoneHeld(t *testing.T) {
	t.Parallel()
	if in := totp.FingerprintInputs(); !in.Answered() || in.Any() {
		t.Errorf("no record: answered %v, held %v, want answered and none held", in.Answered(), in.Any())
	}
}

func TestFingerprintInputs_IDIsTheRecordID(t *testing.T) {
	t.Parallel()
	for _, state := range []totp.State{totp.Enabled, totp.Disabled} {
		in := totp.FingerprintInputs(totp.Record{ID: "the-id", State: state})
		if ids := in.IDs(); len(ids) != 1 || string(ids[0]) != "the-id" || !in.Contains([]byte("the-id")) {
			t.Errorf("state %d: ids %q, want the bytes of the record id", state, ids)
		}
	}
}
