package challenge_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
)

// theRule is a second statement of the rule, written against the words of the
// contract and sharing no code with it.
func theRule(p *person, recoveryClass amr.Class, methods []amr.Method, proofs []amr.Proof) bool {
	if len(methods) == 0 || p.epoch == 0 {
		return false
	}
	usable := func(id []byte) bool { return len(id) > 0 && !bytes.Equal(id, p.suspended) }
	held := map[amr.InputKind][]byte{
		amr.PasswordInput: p.phrase, amr.TOTPInput: p.totp, amr.PasskeyInput: p.key,
		amr.RecoveryInput: p.sheet, amr.FederatedInput: p.federated,
	}
	proved := map[amr.InputKind]bool{}
	for _, proof := range proofs {
		if !usable(proof.ID) || !bytes.Equal(held[proof.Kind], proof.ID) {
			return false
		}
		proved[proof.Kind] = true
	}
	var first, second, key, verified, backed bool
	for _, m := range methods {
		switch m {
		case amr.PWD:
			first = true
			backed = proved[amr.PasswordInput]
		case amr.FED:
			first = true
			backed = proved[amr.FederatedInput]
		case amr.OTP:
			second = true
			backed = proved[amr.TOTPInput]
		case amr.HWK, amr.SWK:
			second, key = true, true
			backed = proved[amr.PasskeyInput]
		case codeSheet:
			second = second || recoveryClass == amr.Possession
			backed = proved[amr.RecoveryInput]
		case amr.MFA:
			verified = true
			continue
		}
		if !backed {
			return false
		}
	}
	if !backed || verified && !key {
		return false
	}
	if len(p.totp) > 0 || len(p.key) > 0 { // held, suspended or not
		return first && second || key && verified
	}
	return first || second
}

func TestSatisfied_AgreesWithTheRule(t *testing.T) {
	t.Parallel()
	all := []amr.Method{amr.PWD, amr.OTP, amr.HWK, amr.SWK, amr.MFA, amr.FED, codeSheet}
	full := newPerson(t)
	without := func(edit func(p *person)) *person {
		p := *full
		edit(&p)
		return &p
	}
	people := map[string]*person{
		"no second factor":         without(func(p *person) { p.totp, p.key = nil, nil }),
		"an authenticator":         without(func(p *person) { p.key = nil }),
		"a passkey":                without(func(p *person) { p.totp = nil }),
		"both":                     full,
		"no password":              without(func(p *person) { p.phrase = nil }),
		"nothing":                  {epoch: 1},
		"suspended password":       without(func(p *person) { p.suspended = p.phrase }),
		"suspended authenticator":  without(func(p *person) { p.suspended = p.totp }),
		"suspended passkey":        without(func(p *person) { p.suspended = p.key }),
		"suspended key, no code":   without(func(p *person) { p.totp, p.suspended = nil, p.key }),
		"suspended code, no key":   without(func(p *person) { p.key, p.suspended = nil, p.totp }),
		"suspended sheet":          without(func(p *person) { p.suspended = p.sheet }),
		"suspended federated link": without(func(p *person) { p.suspended = p.federated }),
		"unread state":             without(func(p *person) { p.epoch = 0 }),
	}
	proofOf := map[amr.Method]amr.Proof{
		amr.PWD: full.known().Proof, amr.OTP: full.code().Proof, amr.HWK: full.presence().Proof,
		amr.SWK: full.presence().Proof, amr.FED: full.fed().Proof, codeSheet: full.sheetCode().Proof,
	}
	for _, class := range []amr.Class{amr.Unknown, amr.Possession} {
		w := newWorld(t, func(c *challenge.Config) { c.Policy = policy(class) })
		yes := 0
		for name, p := range people {
			for set := range 1 << len(all) {
				var methods []amr.Method
				var proofs []amr.Proof
				for i, m := range all {
					if set&(1<<i) == 0 {
						continue
					}
					methods = append(methods, m)
					if m != amr.MFA {
						proofs = append(proofs, proofOf[m])
					}
				}
				check := func(proofs []amr.Proof) {
					want := theRule(p, class, methods, proofs)
					if want {
						yes++
					}
					if got := w.m.Satisfied(p.state(), methods, proofs); got != want {
						t.Fatalf("%s holds %v with %d proofs: %v, want %v", name, methods, len(proofs), got, want)
					}
				}
				check(proofs)
				if len(proofs) > 0 {
					check(proofs[1:]) // a method whose proof is missing
				}
			}
		}
		if yes == 0 {
			t.Error("no set was accepted: the table proves nothing")
		}
	}
}

// throughEach asks for set the three ways a set is judged: alone, as the end of
// a challenge that recorded its first part, and as a one-shot.
func (w *world) throughEach(p *person, set []challenge.Proven) map[string]bool {
	w.Helper()
	var methods []amr.Method
	proofs := make([]amr.Proof, 0, len(set))
	for _, s := range set {
		methods, proofs = append(methods, s.Methods...), append(proofs, s.Proof)
	}
	w.at(w.now.Add(24 * time.Hour)) // every budget is fresh
	got := map[string]bool{"Satisfied": w.m.Satisfied(p.state(), methods, proofs)}
	req := w.request(alice, challenge.StepUp)
	req.Stage = "last"
	var last *challenge.Proven
	if len(set) > 0 {
		req.Proven, last = set[:len(set)-1], &set[len(set)-1]
	}
	h := w.startWith(req)
	a := w.open(h.Token, challenge.ExpectStepUp(action, session).At("last"))
	w.quiet()
	_, err := w.m.Complete(w.ctx, w.st, p.state(), a, last, w.now)
	if got["Complete"] = err == nil; err != nil {
		w.wantProofRequired(err)
	}
	if _, open := w.stored(h.Token); open == got["Complete"] {
		w.Error("the challenge is consumed exactly when it is completed")
	}
	if len(set) > 0 {
		o, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
		if err != nil {
			w.Fatal(err)
		}
		w.quiet()
		_, err = w.m.CompleteOneShot(w.ctx, w.st, p.state(), o, set, w.now)
		if got["CompleteOneShot"] = err == nil; err != nil {
			w.wantProofRequired(err)
		}
	}
	return got
}

func (w *world) wantEach(p *person, want bool, set ...challenge.Proven) {
	w.Helper()
	for by, got := range w.throughEach(p, set) {
		if got != want {
			w.Errorf("%s of %v = %v, want %v", by, set, got, want)
		}
	}
}

func TestEmptyMethodsNeverSatisfy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	weak := &person{epoch: 1, phrase: w.person(alice).phrase}
	for _, p := range []*person{w.person(alice), weak, {epoch: 1}} {
		w.wantEach(p, false)
		if w.m.Satisfied(p.state(), nil, []amr.Proof{w.person(alice).known().Proof}) || w.m.Satisfied(p.state(), []amr.Method{}, nil) || w.m.Satisfied(p.state(), []amr.Method{amr.MFA}, nil) {
			t.Error("a proof without a method, or nothing, is enough")
		}
	}
}

func TestPasswordAloneNeverStepsUpFactorHolder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	w.wantEach(p, false, p.known())
	w.wantEach(p, true, p.known(), p.code())
	suspended := *p
	suspended.totp, suspended.suspended = nil, p.key // the only factor is in doubt: it still counts as held
	w.wantEach(&suspended, false, p.known())
	w.wantEach(&person{epoch: 1, phrase: p.phrase}, true, p.known())
}

// A key that tested presence proves that somebody touched it.
func TestPresenceOnlyKeyDoesNotStepUpFactorHolder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	for _, m := range []amr.Method{amr.HWK, amr.SWK} {
		w.wantEach(p, false, proven(amr.PasskeyInput, p.key, m))
		w.wantEach(p, true, p.known(), proven(amr.PasskeyInput, p.key, m))
		w.wantEach(p, true, proven(amr.PasskeyInput, p.key, m, amr.MFA))
	}
	w.wantEach(p, false, p.code())
	w.wantEach(p, false, p.presence(), p.code())
}

// removedKey is what a passkey proved that the person has removed since, beside
// the one they hold: the two have the kind of proof in common and no method but
// the modifier mfa.
func removedKey(t *testing.T) challenge.Proven {
	t.Helper()
	return proven(amr.PasskeyInput, random(t, 24), amr.SWK, amr.MFA)
}

// Attack: an exchange that recorded a credential which is gone since completes
// on the others (CWE-613). Every recorded proof must still be held, also one the
// rule could do without.
func TestStaleExtraProofRefusesCompletion(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	w.wantEach(p, true, p.known(), p.code(), p.sheetCode())
	now := *p
	now.sheet = random(t, 16) // replaced since
	w.wantEach(&now, false, p.known(), p.code(), p.sheetCode())
	w.wantEach(&now, true, p.known(), p.code())

	// A current proof of the same kind backs the method: only the stale proof
	// itself can refuse.
	gone := removedKey(t)
	w.wantEach(p, true, p.known(), p.passkey())
	w.wantEach(p, false, p.known(), p.passkey(), gone)
	w.wantEach(p, false, p.known(), gone, p.passkey())
}

// The same attack on an exchange that recorded both passkeys while both were
// held, before a step that writes and at its end (CWE-613).
func TestStaleExtraProofOfTheSameKindRefuses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p, second := w.person(alice), removedKey(t)
	req := w.request(alice, challenge.StepUp)
	req.Stage, req.Proven = "last", []challenge.Proven{p.known(), p.passkey(), second}
	a := w.open(w.startWith(req).Token, challenge.ExpectStepUp(action, session).At("last"))
	w.quiet()

	both := p.state()
	both.Passkeys = amr.Held(p.key, second.Proof.ID)
	suspended := both
	suspended.Passkeys = both.Passkeys.Suspend(second.Proof.ID)
	for name, state := range map[string]amr.CredentialState{"removed": p.state(), "suspended": suspended} {
		if err := w.m.Recheck(w.ctx, w.st, state, a, w.now); !errors.Is(err, challenge.ErrInvalidChallenge) {
			t.Errorf("%s: Recheck = %v, want ErrInvalidChallenge", name, err)
		}
		_, err := w.m.Complete(w.ctx, w.st, state, a, nil, w.now)
		if !errors.Is(err, challenge.ErrProofRequired) {
			t.Errorf("%s: Complete = %v, want ErrProofRequired", name, err)
		}
	}
	if err := w.m.Recheck(w.ctx, w.st, both, a, w.now); err != nil {
		t.Errorf("Recheck with both held: %v", err)
	}
	if _, err := w.m.Complete(w.ctx, w.st, both, a, nil, w.now); err != nil {
		t.Errorf("Complete with both held: %v", err)
	}
}

func TestIncompleteStateRefused(t *testing.T) {
	t.Parallel()
	holes := map[string]func(*amr.CredentialState){
		"zero":      func(s *amr.CredentialState) { *s = amr.CredentialState{} },
		"epoch":     func(s *amr.CredentialState) { s.Epoch = 0 },
		"password":  func(s *amr.CredentialState) { unread(&s.Password) },
		"passkeys":  func(s *amr.CredentialState) { unread(&s.Passkeys) },
		"totp":      func(s *amr.CredentialState) { unread(&s.TOTP) },
		"recovery":  func(s *amr.CredentialState) { unread(&s.Recovery) },
		"federated": func(s *amr.CredentialState) { unread(&s.Federated) },
		"other":     func(s *amr.CredentialState) { unread(&s.Other) },
	}
	for name, hole := range holes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.ready()
			p := w.person(alice)
			state, code := p.state(), p.code()
			hole(&state)
			w.wantUntouched(w.m.Recheck(w.ctx, w.st, state, w.liveAttempt, w.now))
			done, err := w.m.Complete(w.ctx, w.st, state, w.liveAttempt, &code, w.now)
			w.wantUntouched(err)
			shot, err := w.m.CompleteOneShot(w.ctx, w.st, state, w.liveOneShot, []challenge.Proven{p.known(), code}, w.now)
			w.wantUntouched(err)
			if !isZero(done) || !isZero(shot) {
				t.Error("a completion beside an error")
			}
			if w.m.Satisfied(state, []amr.Method{amr.PWD, amr.OTP}, []amr.Proof{p.known().Proof, code.Proof}) {
				t.Error("Satisfied is true")
			}
			// The state could not be read: nothing was used up.
			if _, err := w.m.CompleteOneShot(w.ctx, w.st, p.state(), w.liveOneShot, []challenge.Proven{p.known(), code}, w.now); err != nil {
				t.Error(err)
			}
			if _, err := w.complete(w.liveAttempt, &code); err != nil {
				t.Error(err)
			}
		})
	}
}

// A sign-in is never a proof, however recent, so the requests have no place to
// put one: no instant, no duration and no flag.
func TestRequests_CarryNoSignInTime(t *testing.T) {
	t.Parallel()
	timely := func(typ reflect.Type) bool {
		return typ == reflect.TypeFor[time.Time]() || typ == reflect.TypeFor[time.Duration]() || typ.Kind() == reflect.Bool
	}
	var walk func(path string, typ reflect.Type)
	seen := 0
	walk = func(path string, typ reflect.Type) {
		if timely(typ) {
			t.Errorf("%s is a %v: a recent sign-in could be passed as a proof", path, typ)
			return
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice:
			walk(path, typ.Elem())
		case reflect.Struct:
			for i := range typ.NumField() {
				seen++
				walk(fmt.Sprintf("%s.%s", path, typ.Field(i).Name), typ.Field(i).Type)
			}
		default:
		}
	}
	for _, typ := range []reflect.Type{
		reflect.TypeFor[challenge.StartRequest](), reflect.TypeFor[challenge.OneShotRequest](),
		reflect.TypeFor[challenge.Proven](), reflect.TypeFor[challenge.Step](),
	} {
		walk(typ.Name(), typ)
	}
	expect := reflect.TypeOf(challenge.ExpectStepUp)
	for i := range expect.NumIn() {
		seen++
		walk("ExpectStepUp", expect.In(i))
	}
	if seen < 20 {
		t.Errorf("only %d fields were looked at", seen)
	}
	if !timely(reflect.TypeFor[time.Time]()) || !slices.ContainsFunc([]reflect.Type{reflect.TypeFor[bool]()}, timely) {
		t.Error("the check finds nothing")
	}
}

// unread leaves an input as a state holds it whose store was not asked.
func unread(in *amr.Inputs) { *in = amr.Inputs{} }
