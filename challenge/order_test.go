package challenge_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// app is a small application with one user, alice, that recovers an account in
// three steps: a recovery code, a mailed code, and a new authenticator or
// passkey. It keeps the orders the contract asks of an application, so the tests
// show what they are good for.
type app struct {
	*world
	unlocked bool       // the fault of a test: units take no lock
	row      sync.Mutex // the lock of alice's row
	held     table
	hooks    map[string]func() // each runs once, between two steps
	// committed names the units in the order they took effect.
	committed []string
	told      int // messages to the owner
}

// table is the credentials of alice, as the database holds them.
type table struct {
	epoch    uint64
	version  uint64
	sheet    []byte // the id of the recovery sheet
	codes    []string
	pending  []byte // a secret that is not confirmed
	seed     []byte
	passkeys [][]byte
}

var errWrong = errors.New("app: wrong code")

func newApp(t *testing.T, edits ...func(*challenge.Config)) *app {
	t.Helper()
	return &app{world: newWorld(t, edits...), hooks: map[string]func(){}, held: table{
		epoch: 1, version: 3, sheet: random(t, 16), codes: []string{"first", "second"}, seed: random(t, 16),
	}}
}

func (a *app) hook(name string) {
	if f := a.hooks[name]; f != nil {
		delete(a.hooks, name)
		f()
	}
}

// unit runs f on a copy of the table and keeps it when f returns nil. Every
// change of a credential is such a unit, and takes the row's lock first.
func (a *app) unit(name string, f func(tx *table) error) error {
	if name == "password" {
		a.hook("at the lock")
	}
	if !a.unlocked {
		a.row.Lock()
		defer a.row.Unlock()
	}
	tx := a.held
	tx.codes, tx.passkeys = slices.Clone(tx.codes), slices.Clone(tx.passkeys)
	if err := f(&tx); err != nil {
		return err
	}
	tx.epoch++
	a.held = tx
	a.committed = append(a.committed, name)
	return nil
}

func (tx *table) state() amr.CredentialState {
	s := amr.CredentialState{
		Epoch: tx.epoch, Password: amr.Held(amr.PasswordVersion(tx.version)), Recovery: amr.Held(tx.sheet),
		TOTP: amr.NoneHeld(), Passkeys: amr.Held(tx.passkeys...), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}
	if tx.seed != nil {
		s.TOTP = amr.Held(tx.seed)
	}
	return s
}

func (tx *table) equal(o *table) bool {
	return tx.version == o.version && bytes.Equal(tx.sheet, o.sheet) && slices.Equal(tx.codes, o.codes) &&
		bytes.Equal(tx.pending, o.pending) && bytes.Equal(tx.seed, o.seed) && len(tx.passkeys) == len(o.passkeys)
}

func (a *app) changePassword() {
	if err := a.unit("password", func(tx *table) error { tx.version++; return nil }); err != nil {
		a.Error(err)
	}
}

func (a *app) replaceSheet() {
	if err := a.unit("sheet", func(tx *table) error { tx.sheet, tx.codes = random(a, 16), []string{"third"}; return nil }); err != nil {
		a.Error(err)
	}
}

// signIn is the end of the password endpoint.
func (a *app) signIn() keyring.Secret {
	a.Helper()
	return a.startWith(challenge.StartRequest{
		Subject: alice, Class: challenge.SignIn, Since: "since-1",
		Proven: []challenge.Proven{proven(amr.PasswordInput, amr.PasswordVersion(a.held.version), amr.PWD)},
	}).Token
}

// spendCode is step 1: the code is spent and recorded in one unit.
func (a *app) spendCode(handle keyring.Secret, code string) (keyring.Secret, error) {
	attempt, err := a.m.OpenRecovery(a.ctx, a.st, handle, challenge.ExpectSignIn(), a.now)
	if err != nil {
		return keyring.Secret{}, err
	}
	var next challenge.Handoff
	err = a.unit("code", func(tx *table) error {
		i := slices.Index(tx.codes, code)
		if i < 0 {
			return errWrong
		}
		tx.codes = slices.Delete(tx.codes, i, i+1)
		a.hook("after the code is spent")
		proof := proven(amr.RecoveryInput, tx.sheet, codeSheet)
		next, err = a.m.Advance(a.ctx, a.st, attempt, challenge.Step{Proven: &proof, Stage: "mailed", Facts: []byte("123456")}, a.now)
		return err
	})
	return next.Token, err
}

// mailedCode is step 2: it proves the mailbox, which is no factor, and writes
// the pending secret of the new authenticator.
func (a *app) mailedCode(handle keyring.Secret, typed string) (keyring.Secret, error) {
	attempt, err := a.m.OpenRecovery(a.ctx, a.st, handle, challenge.ExpectSignIn().At("mailed"), a.now)
	if err != nil {
		return keyring.Secret{}, err
	}
	if !bytes.Equal(attempt.Record().Facts, []byte(typed)) {
		return keyring.Secret{}, errWrong
	}
	a.hook("after the attempt")
	err = a.unit("pending secret", func(tx *table) error {
		if stale := a.m.Recheck(a.ctx, a.st, tx.state(), attempt, a.now); stale != nil {
			return stale
		}
		a.hook("between the check and the write")
		tx.pending = random(a, 16)
		return nil
	})
	if err != nil {
		return keyring.Secret{}, err
	}
	next, err := a.m.Advance(a.ctx, a.st, attempt, challenge.Step{Stage: "register"}, a.now)
	return next.Token, err
}

// confirm and register are step 3, with a new authenticator or a new passkey.
func (a *app) confirm(handle keyring.Secret) error {
	return a.last(handle, func(tx *table) challenge.Proven {
		tx.seed, tx.pending = tx.pending, nil
		return proven(amr.TOTPInput, tx.seed, amr.OTP)
	})
}

func (a *app) register(handle keyring.Secret) error {
	return a.last(handle, func(tx *table) challenge.Proven {
		key := random(a, 24)
		tx.passkeys = append(tx.passkeys, key)
		return proven(amr.PasskeyInput, key, amr.HWK, amr.MFA)
	})
}

func (a *app) last(handle keyring.Secret, write func(tx *table) challenge.Proven) error {
	attempt, err := a.m.OpenRecovery(a.ctx, a.st, handle, challenge.ExpectSignIn().At("register"), a.now)
	if err != nil {
		return err
	}
	a.hook("after the attempt")
	return a.unit("credential", func(tx *table) error {
		if err := a.m.Recheck(a.ctx, a.st, tx.state(), attempt, a.now); err != nil {
			return err
		}
		a.hook("between the check and the write")
		proof := write(tx)
		_, err := a.m.Complete(a.ctx, a.st, tx.state(), attempt, &proof, a.now)
		return err
	})
}

// atStep returns a token at the start of a step, and the endpoint of it.
func (a *app) atStep(name string) (keyring.Secret, func(keyring.Secret) error) {
	a.Helper()
	handle, err := a.spendCode(a.signIn(), "first")
	if err != nil {
		a.Fatal(err)
	}
	if name == "the pending secret" {
		return handle, func(t keyring.Secret) error { _, refused := a.mailedCode(t, "123456"); return refused }
	}
	if handle, err = a.mailedCode(handle, "123456"); err != nil {
		a.Fatal(err)
	}
	if name == "the confirmation" {
		return handle, a.confirm
	}
	return handle, a.register
}

var writingSteps = []string{"the pending secret", "the confirmation", "the passkey"}

func TestApp_RecoversAnAccount(t *testing.T) {
	t.Parallel()
	for _, step := range writingSteps {
		a := newApp(t)
		handle, endpoint := a.atStep(step)
		if err := endpoint(handle); err != nil {
			t.Errorf("%s: %v: the tests below would pass for another reason", step, err)
		}
	}
}

func (a *app) writesNothingAfter(step string, change func()) {
	a.Helper()
	handle, endpoint := a.atStep(step)
	var changed table
	a.hooks["after the attempt"] = func() { change(); changed = a.held }
	a.quiet()
	err := endpoint(handle)
	a.wantInvalid(err, audit.ReasonCredentialChanged)
	if !a.held.equal(&changed) {
		a.Errorf("%s: the refused step wrote: %+v, want %+v", step, a.held, changed)
	}
}

// A person who changed the password has thrown the attacker out: no step of an
// exchange that began before writes a credential.
func TestRecoveryStepWritesNothingAfterPasswordChange(t *testing.T) {
	t.Parallel()
	for _, step := range writingSteps {
		a := newApp(t)
		a.writesNothingAfter(step, a.changePassword)
	}
}

func TestRecoveryStepWritesNothingAfterSheetReplaced(t *testing.T) {
	t.Parallel()
	for _, step := range writingSteps {
		a := newApp(t)
		a.writesNothingAfter(step, a.replaceSheet)
	}
}

// The recorded methods can meet the rule before the last step. Only the stage
// keeps the endpoints apart.
func TestMailedStageCannotComplete(t *testing.T) {
	t.Parallel()
	a := newApp(t, possession)
	handle, err := a.spendCode(a.signIn(), "first")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := a.stored(handle)
	if !a.m.Satisfied(a.held.state(), r.Methods, r.Proofs) {
		t.Fatal("a password and a recovery code do not meet the rule here: the test proves nothing")
	}
	code := proven(amr.TOTPInput, a.held.seed, amr.OTP)
	a.quiet()
	for name, endpoint := range map[string]func() error{
		"the second factor": func() error {
			at, err := a.m.Open(a.ctx, a.st, handle, challenge.ExpectSignIn(), a.now)
			if err != nil {
				return err
			}
			_, err = a.m.Complete(a.ctx, a.st, a.held.state(), at, &code, a.now)
			return err
		},
		"the second factor, through the recovery budget": func() error {
			_, err := a.m.OpenRecovery(a.ctx, a.st, handle, challenge.ExpectSignIn(), a.now)
			return err
		},
		"the confirmation": func() error { return a.confirm(handle) },
		"the passkey":      func() error { return a.register(handle) },
		"another stage": func() error {
			_, err := a.m.OpenRecovery(a.ctx, a.st, handle, challenge.ExpectSignIn().At("MAILED"), a.now)
			return err
		},
	} {
		if err := endpoint(); err == nil {
			t.Fatalf("%s answers at the mailed stage", name)
		} else {
			a.wantInvalid(err, audit.ReasonInput)
		}
	}
	if _, err := a.mailedCode(handle, "123456"); err != nil {
		t.Errorf("its own endpoint: %v", err)
	}
}

// Whoever knows the password can sign in at any moment. That must not burn the
// owner's code.
func TestSignInDuringRecoverySpendKeepsTheCode(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	first := a.signIn()
	var second keyring.Secret
	a.hooks["after the code is spent"] = func() { second = a.signIn() }
	a.quiet()
	_, err := a.spendCode(first, "first")
	wantOnly(t, err, challenge.ErrInvalidChallenge)
	if !slices.Contains(a.held.codes, "first") {
		t.Fatal("the code is burned and no exchange holds it")
	}
	if _, err := a.spendCode(second, "first"); err != nil {
		t.Errorf("the code does not work again: %v", err)
	}
}

func TestPasswordChangeCannotLandBetweenRecheckAndWrite(t *testing.T) {
	t.Parallel()
	// order returns what was committed, in order, when a password change comes
	// between the two.
	order := func(unlocked bool) []string {
		a := newApp(t)
		handle, err := a.spendCode(a.signIn(), "first")
		if err != nil {
			t.Fatal(err)
		}
		a.unlocked, a.committed = unlocked, nil
		landed := make(chan struct{})
		a.hooks["between the check and the write"] = func() {
			arrived := make(chan struct{})
			a.hooks["at the lock"] = func() { close(arrived) }
			go func() {
				defer close(landed)
				a.changePassword()
			}()
			a.await(arrived, "the password change never came")
			if unlocked {
				a.await(landed, "nothing holds the password change back and it did not land")
			}
		}
		if _, err := a.mailedCode(handle, "123456"); err != nil || len(a.hooks) != 0 {
			t.Fatalf("the step never came to its write: %v", err)
		}
		a.await(landed, "the password change never landed")
		return a.committed
	}
	if got := order(false); !slices.Equal(got, []string{"pending secret", "password"}) {
		t.Errorf("committed %v: the password change landed between the check and the write", got)
	}
	if got := order(true); !slices.Equal(got, []string{"password", "pending secret"}) {
		t.Errorf("committed %v without the lock: the test proves nothing", got)
	}
}

// await waits for another goroutine. The limit is for a test that is broken.
func (a *app) await(done <-chan struct{}, otherwise string) {
	a.Helper()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		a.Fatal(otherwise)
	}
}

// With the credentials in another database than the challenge there is no
// common unit: the change lands, the completion refuses, and the application
// clears up. A passkey would sign in alone, so it goes; a secret stays, since
// without it the floor would be lower for whoever holds the password.
func TestRefusedCompletionDeletesNewPasskey(t *testing.T) {
	t.Parallel()
	for _, step := range writingSteps[1:] {
		a := newApp(t)
		handle, _ := a.atStep(step)
		attempt := a.openRecovery(handle, challenge.ExpectSignIn().At("register"))
		if err := a.m.Recheck(a.ctx, a.st, a.held.state(), attempt, a.now); err != nil {
			t.Fatal(err)
		}
		a.changePassword()
		var proof challenge.Proven
		var key []byte
		if err := a.unit("credential", func(tx *table) error {
			if step == "the passkey" {
				key = random(a, 24)
				tx.passkeys = append(tx.passkeys, key)
				proof = proven(amr.PasskeyInput, key, amr.HWK, amr.MFA)
			} else {
				tx.seed, tx.pending = tx.pending, nil
				proof = proven(amr.TOTPInput, tx.seed, amr.OTP)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		a.quiet()
		_, err := a.m.Complete(a.ctx, a.st, a.held.state(), attempt, &proof, a.now)
		a.wantProofRequired(err)
		a.told++
		if key != nil {
			if err := a.unit("clean-up", func(tx *table) error {
				tx.passkeys = slices.DeleteFunc(tx.passkeys, func(id []byte) bool { return bytes.Equal(id, key) })
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		state := a.held.state()
		if a.m.Satisfied(state, proof.Methods, []amr.Proof{proof.Proof}) {
			t.Errorf("%s still signs in alone", step)
		}
		if state.Floor() != amr.MultiFactor || strings.Contains(step, "confirmation") && !state.TOTP.Contains(proof.Proof.ID) {
			t.Errorf("%s: the floor fell to %v", step, state.Floor())
		}
	}
}
