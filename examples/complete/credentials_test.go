package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

func TestCredentialReader_UnknownIsEmptyWithAnEpoch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, name := range []string{"an empty table", "beside an account"} {
		s, err := w.app.CredentialState(t.Context(), unknownSubject)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !s.Complete() || s.Epoch != 1 || s.Floor() != amr.AnyFactor {
			t.Errorf("%s: the state of nobody is %+v, want complete, epoch 1 and one factor", name, s)
		}
		for k := amr.PasswordInput; k <= amr.OtherInput; k++ {
			if s.Of(k).Any() {
				t.Errorf("%s: nobody holds a credential of kind %d", name, k)
			}
		}
		w.account(withCode, withSheet)
	}
}

// An outage must never read as "holds nothing": the floor would fall to one factor.
func TestCredentialReader_StoreErrorIsNotNone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet, withPasskey)
	reads := w.statements(func() { a.holdings() })
	if len(reads) < 5 {
		t.Fatalf("the reader ran %d statements: %q", len(reads), reads)
	}
	for _, text := range reads {
		if strings.HasPrefix(text, "ROLLBACK") {
			continue // the transaction read; what its end answers changes nothing
		}
		undo := w.fail(text, errInjected)
		s, err := w.app.CredentialState(t.Context(), a.id)
		if err == nil || s.Complete() {
			t.Errorf("%q failed: the state is complete=%t, the error %v", text, s.Complete(), err)
		}
		b := w.browser()
		if got := a.password(b); got.status != http.StatusInternalServerError || got.session() != "" {
			t.Errorf("%q failed: a sign-in answered %d with session %t", text, got.status, got.session() != "")
		}
		undo()
	}
}

func TestCredentialReader_OneSnapshot(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	was := a.holdings()
	rival := w.another()
	// After the first read of the reader, another instance removes the authenticator.
	seen := false
	w.w.on(func(s *step) error {
		if seen || s.phase != ended || !strings.HasPrefix(s.text, "SELECT id, address") {
			return nil
		}
		seen = true
		if err := rival.app.unbound.totp.Delete(t.Context(), a.id, w.now()); err != nil {
			t.Errorf("the rival: %v", err)
		}
		a.bump(rival)
		return nil
	})
	h := a.holdings()
	if !seen {
		t.Fatal("nothing changed between two reads")
	}
	if h.code == nil || h.state.Epoch != was.state.Epoch {
		t.Fatalf("the reader mixed two instants: authenticator %t, epoch %d", h.code != nil, h.state.Epoch)
	}
	if h = a.holdings(); h.code != nil || h.state.Epoch != was.state.Epoch+1 {
		t.Fatal("the change is not seen afterwards")
	}
}

func TestFingerprintInputs_PendingNotHeld(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	before := a.holdings().state
	if _, err := w.app.totps.Enrol(t.Context(), w.app.unbound.totp, a.id, a.address, w.now()); err != nil {
		t.Fatal(err)
	}
	after := a.holdings().state
	if after.TOTP.Any() || after.Floor() != amr.AnyFactor || after.Epoch != before.Epoch {
		t.Fatal("an authenticator nobody has confirmed is held: the floor rose with nothing to meet it")
	}
}

func TestFingerprintInputs_SpentSheetStaysHeld(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSheet)
	before := a.holdings().state.Recovery.IDs()
	for len(a.codes) > 0 {
		if _, err := w.app.codes.Spend(t.Context(), w.app.unbound.recovery, a.id, a.recoveryCode(), w.now()); err != nil {
			t.Fatal(err)
		}
	}
	h := a.holdings()
	if h.sheet == nil || h.sheet.Remaining != 0 {
		t.Fatalf("the sheet is %+v, want none left", h.sheet)
	}
	if !slices.EqualFunc(before, h.state.Recovery.IDs(), slices.Equal) || !h.state.Recovery.Any() {
		t.Fatal("a sheet without a code left is no longer held: its last code would sign nobody in")
	}
}

// The account check of the passkey sign-in and of the second step is Admit and nothing else
// (OWASP ASVS 5.0, 6.3 and 7.4: a closed account gets no session). It fails when Admit
// admits every account that exists, which no other test of the module does. Each way in has
// a world of its own: a second challenge of one subject would end the first.
func TestAdmit_ClosedAccountFinishesNoPasskeyAndNoSecondStep(t *testing.T) {
	t.Parallel()
	// Each opens its way in and returns its last step.
	ways := map[string]func(t *testing.T, a *account, b *browser) func() answer{
		"code": func(t *testing.T, a *account, b *browser) func() answer {
			c := a.challenged(b)
			return func() answer { return b.post("/signin/totp", codeBody{Challenge: c, Code: a.code()}) }
		},
		"recovery code": func(t *testing.T, a *account, b *browser) func() answer {
			c := a.challenged(b)
			return func() answer { return b.post("/signin/recovery", codeBody{Challenge: c, Code: a.recoveryCode()}) }
		},
		"passkey": func(t *testing.T, a *account, b *browser) func() answer {
			g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
			assertion := a.keys[0].assert(t, g.Options)
			return func() answer {
				return b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: assertion})
			}
		},
	}
	for name, shut := range map[string]func(a *account){"disabled": disabled, "unverified": unverified} {
		for way, open := range ways {
			t.Run(name+", "+way, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				a := w.account(withPasskey, withCode, withSheet)
				last := open(t, a, w.browser())
				shut(a) // after the first step, before the last
				if got := last(); got.status != http.StatusUnauthorized && got.status != http.StatusForbidden {
					t.Errorf("answers %d %s", got.status, got.body)
				}
				if a.sessionsLeft() != 0 {
					t.Error("a closed account has a live session")
				}
			})
		}
	}
}
