package webauthn_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// Session records hold these bytes: another layout ends every session that a
// passkey proved.
func TestProofOf_KnownAnswer(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 123_456_000, time.UTC)
	c := webauthn.Credential{ID: []byte{1, 2, 3}, CreatedAt: at}
	want := []byte{1, 2, 3, 0x00, 0x06, 0x47, 0x5e, 0xf6, 0x4e, 0xd5, 0x80}
	got := webauthn.ProofOf(c)
	if got.Kind != amr.PasskeyInput || !bytes.Equal(got.ID, want) {
		t.Fatalf("ProofOf = kind %d, % x; want kind %d, % x", got.Kind, got.ID, amr.PasskeyInput, want)
	}
	c.CreatedAt = at.In(time.FixedZone("+5:45", 5*3600+45*60))
	if zoned := webauthn.ProofOf(c); !bytes.Equal(zoned.ID, want) {
		t.Errorf("in another zone: % x, want the same id", zoned.ID)
	}
	c.CreatedAt = at.Add(time.Microsecond)
	if later := webauthn.ProofOf(c); bytes.Equal(later.ID, want) {
		t.Error("a microsecond later: the same id")
	}

	c.ID = append(make([]byte, 0, 64), 1, 2, 3) // room to be written into
	c.CreatedAt = at
	proof := webauthn.ProofOf(c)
	proof.ID[0] = 9
	if c.ID[0] != 1 || !bytes.Equal(c.ID[:4:4], []byte{1, 2, 3, 0}) {
		t.Errorf("the proof shares memory with the credential: % x", c.ID[:11])
	}
}

// FuzzProofOf_Injective: two credentials have one proof only when both the id and
// the microsecond are the same.
func FuzzProofOf_Injective(f *testing.F) {
	f.Add([]byte{1, 2, 3}, int64(1), []byte{1, 2, 3}, int64(2))
	f.Add([]byte{1}, int64(0), []byte{1, 0}, int64(0))
	f.Add([]byte{}, int64(-1), bytes.Repeat([]byte{0xff}, 8), int64(-1))
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 7}, int64(7), []byte{1}, int64(7))
	f.Fuzz(func(t *testing.T, idA []byte, atA int64, idB []byte, atB int64) {
		a := webauthn.ProofOf(webauthn.Credential{ID: idA, CreatedAt: time.UnixMicro(atA)})
		b := webauthn.ProofOf(webauthn.Credential{ID: idB, CreatedAt: time.UnixMicro(atB)})
		if same := bytes.Equal(idA, idB) && atA == atB; bytes.Equal(a.ID, b.ID) != same {
			t.Fatalf("ids % x and % x for (% x, %d) and (% x, %d)", a.ID, b.ID, idA, atA, idB, atB)
		}
	})
}

// A store that rounds would otherwise hand back another id than the one the caller
// holds.
func TestRegister_CreatedAtMicroseconds(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindRegistration, nil)
	now := r.h.clock.Now().Add(123_456*time.Microsecond + 999)
	r.h.clock.Set(now)
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	for what, at := range map[string]time.Time{"returned": r.credential.CreatedAt, "stored": r.h.only(t, alice).CreatedAt} {
		if !at.Equal(now.Add(-999)) {
			t.Errorf("%s CreatedAt = %v, want the microsecond of %v", what, at, now)
		}
	}
}

func credentialNamed(id byte, edit func(*webauthn.Credential)) webauthn.Credential {
	c := webauthn.Credential{ID: []byte{id}, CreatedAt: time.UnixMicro(1_700_000_000_000_000), Confirmation: webauthn.Confirmed}
	if edit != nil {
		edit(&c)
	}
	return c
}

// stateWith is a complete state of a subject with a password and these passkeys.
func stateWith(passkeys amr.Inputs) amr.CredentialState {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: passkeys,
		TOTP: amr.NoneHeld(), Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}
}

func requireSuspended(t *testing.T, in amr.Inputs, c webauthn.Credential) {
	t.Helper()
	id := webauthn.ProofOf(c).ID
	if !slices.ContainsFunc(in.IDs(), func(held []byte) bool { return bytes.Equal(held, id) }) {
		t.Errorf("credential %x is not held", c.ID)
	}
	if in.Contains(id) {
		t.Errorf("credential %x can prove", c.ID)
	}
}

// The attack: the thief's clone gets the owner's only passkey marked. Were it no
// longer held, the password the thief also knows would sign in alone.
func TestFingerprintInputs_MarkedCredentialStaysHeld(t *testing.T) {
	t.Parallel()
	marked := credentialNamed(1, func(c *webauthn.Credential) { c.CloneSuspectedAt = time.UnixMicro(1) })
	in := webauthn.FingerprintInputs([]webauthn.Credential{marked})
	requireSuspended(t, in, marked)
	if floor := stateWith(in).Floor(); floor != amr.MultiFactor {
		t.Errorf("Floor = %d, want MultiFactor, %d", floor, amr.MultiFactor)
	}
}

func TestFingerprintInputs_UnconfirmedHeldAndSuspended(t *testing.T) {
	t.Parallel()
	good := credentialNamed(1, nil)
	doubtful := []webauthn.Credential{
		credentialNamed(2, func(c *webauthn.Credential) { c.Confirmation = webauthn.Unconfirmed }),
		credentialNamed(3, func(c *webauthn.Credential) { c.Confirmation = webauthn.ConfirmationUnset }),
		credentialNamed(4, func(c *webauthn.Credential) { c.Confirmation = 7 }),
		credentialNamed(5, func(c *webauthn.Credential) {
			c.Confirmation, c.CloneSuspectedAt = webauthn.Unconfirmed, time.UnixMicro(1)
		}),
	}
	in := webauthn.FingerprintInputs(append([]webauthn.Credential{good}, doubtful...))
	if !in.Answered() || len(in.IDs()) != 5 || !in.Contains(webauthn.ProofOf(good).ID) {
		t.Fatalf("answered %v, %d ids, the confirmed one contained %v; want true, 5, true",
			in.Answered(), len(in.IDs()), in.Contains(webauthn.ProofOf(good).ID))
	}
	for _, c := range doubtful {
		requireSuspended(t, in, c)
	}
	if floor := stateWith(webauthn.FingerprintInputs(doubtful[:1])).Floor(); floor != amr.MultiFactor {
		t.Errorf("Floor with an unconfirmed credential alone = %d, want MultiFactor", floor)
	}
}

// The attack: a key planted through a stolen session by a conditional create is
// used as the second factor beside whatever the session or the thief already has.
func TestFingerprintInputs_UnconfirmedBacksNothing(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindRegistration, nil)
	r.registration = conditionalPasskey
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	r.kind = webauthn.KindPasskey
	for _, state := range []webauthn.Confirmation{webauthn.Unconfirmed, webauthn.Confirmed} {
		r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.Confirmation = state })
		if err := r.run(t); err != nil {
			t.Fatal(err)
		}
		creds := stateWith(webauthn.FingerprintInputs(r.h.list(t, alice)))
		creds.TOTP = amr.Held([]byte("secret-1"))
		if !creds.Complete() {
			t.Fatal("the state is incomplete: nothing it refuses would show anything")
		}
		password := amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}
		code := amr.Proof{Kind: amr.TOTPInput, ID: []byte("secret-1")}
		for _, tc := range []struct {
			methods []amr.Method
			proofs  []amr.Proof
		}{
			{[]amr.Method{amr.HWK}, nil},
			{[]amr.Method{amr.SWK}, nil},
			{[]amr.Method{amr.HWK, amr.MFA}, nil},
			{[]amr.Method{amr.PWD, amr.HWK}, []amr.Proof{password}},
			{[]amr.Method{amr.OTP, amr.HWK}, []amr.Proof{code}},
			{[]amr.Method{amr.PWD, amr.OTP, amr.HWK}, []amr.Proof{password, code}},
		} {
			got := amr.Standard().Backed(tc.methods, append(tc.proofs, r.verified.Proof), creds)
			if want := state == webauthn.Confirmed; got != want {
				t.Errorf("confirmation %d: %v backed = %v, want %v", state, tc.methods, got, want)
			}
		}
	}
}

func TestFingerprintInputs_NoCredentials(t *testing.T) {
	t.Parallel()
	for _, creds := range [][]webauthn.Credential{nil, {}} {
		in := webauthn.FingerprintInputs(creds)
		if !in.Answered() || in.Any() || len(in.IDs()) != 0 {
			t.Errorf("answered %v, any %v, %d ids; want true, false, 0", in.Answered(), in.Any(), len(in.IDs()))
		}
		if floor := stateWith(in).Floor(); floor != amr.AnyFactor {
			t.Errorf("Floor = %d, want AnyFactor, %d", floor, amr.AnyFactor)
		}
	}
}

// roundingStore keeps times to the microsecond, as a database column does.
type roundingStore struct{ webauthn.CredentialStore }

func (s roundingStore) Insert(ctx context.Context, c webauthn.Credential) error {
	c.CreatedAt = c.CreatedAt.Round(time.Microsecond)
	return s.CredentialStore.Insert(ctx, c)
}

// The attack: a client that invents credential ids removes one and registers it
// again, and a session from before the removal matches the account once more.
func TestFingerprintInputs_ReRegisteredIDIsNew(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, nil)
			r.creds = roundingStore{r.creds}
			r.h.clock.Set(r.h.clock.Now().Add(999)) // which a store rounds up
			proofs := make([]amr.Proof, 2)
			for i := range proofs {
				r.kind = webauthn.KindRegistration
				if err := r.run(t); err != nil {
					t.Fatal(err)
				}
				registered := webauthn.ProofOf(r.credential)
				r.kind = kind
				if err := r.run(t); err != nil {
					t.Fatal(err)
				}
				proofs[i] = r.verified.Proof
				stored := r.h.only(t, alice)
				if want := webauthn.ProofOf(stored); proofs[i].Kind != want.Kind || !bytes.Equal(proofs[i].ID, want.ID) || !bytes.Equal(registered.ID, want.ID) {
					t.Fatalf("Verified.Proof % x, of the registration % x, of the stored credential % x; want one id", proofs[i].ID, registered.ID, want.ID)
				}
				in := webauthn.FingerprintInputs([]webauthn.Credential{stored})
				if !in.Contains(proofs[i].ID) {
					t.Fatal("the inputs do not contain the proof of the assertion")
				}
				if i == 1 && in.Contains(proofs[0].ID) {
					t.Error("the proof of the removed credential is held again")
				}
				r.h.creds.Delete(alice.ID, stored.ID)
				r.h.clock.Advance(time.Microsecond)
			}
		})
	}
}
