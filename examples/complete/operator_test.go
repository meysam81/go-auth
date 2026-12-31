package main

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/store"
)

func TestOperatorSet_KillsLinksAndSessions(t *testing.T) {
	t.Parallel()
	for command, title := range map[string]string{
		"set-password": noticeChanged.Title, "invalidate-password": noticeInvalidated.Title, "remove-password": noticeRemoved.Title,
	} {
		for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
			t.Run(command+", "+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, opts...)
				a := w.account(withPasskey, withSheet)
				b, c := a.signedIn(), w.browser()
				link := a.resetLink()
				first := a.challenged(c)
				before := a.user()
				if err := w.app.operate(t.Context(), []string{command, strings.ToUpper(a.address)}, stdin(nextInput)); err != nil {
					t.Fatal(err)
				}
				after := a.user()
				if after.Version != before.Version+1 || after.Epoch != before.Epoch+1 {
					t.Errorf("the version is %d and the epoch %d", after.Version, after.Epoch)
				}
				if b.signedIn() || a.sessionsLeft() != 0 {
					t.Error("a session is left")
				}
				if n := w.count("goauth_challenges"); n != 0 {
					t.Errorf("%d open challenges are left", n)
				}
				c.post("/reset", resetBody{Link: link, Next: "a passphrase from an old link"}).refused(http.StatusUnauthorized, "link")
				c.post("/signin/recovery", codeBody{Challenge: first, Code: a.recoveryCode()}).refused(http.StatusUnauthorized, "second_step")
				if sent := titles(w.mails()); !slices.Equal(sent, []string{title}) {
					t.Errorf("the owner was sent %q", sent)
				}
				switch command {
				case "set-password":
					a.typed = nextInput
					a.signedIn()
				case "invalidate-password":
					if !after.Invalidated {
						t.Error("the password still works")
					}
					a.password(w.browser()).refused(http.StatusUnauthorized, "wrong")
				default:
					if after.Encoded != "" {
						t.Error("the password is there")
					}
				}
			})
		}
	}
	w := newWorld(t)
	a := w.account()
	// The password is read from standard input and is never an argument: those are in the
	// history of the shell and in the list of processes.
	if err := w.app.operate(t.Context(), []string{"set-password", a.address, nextInput}, stdin("")); err == nil || !strings.HasPrefix(err.Error(), "usage:") {
		t.Errorf("a password as an argument answers %v", err)
	}
	if err := w.app.operate(t.Context(), []string{"set-password", a.address}, stdin("short")); err == nil {
		t.Error("a password the policy refuses was set")
	}
	if err := w.app.operate(t.Context(), []string{"set-password", "nobody@example.test"}, stdin(nextInput)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown account answers %v", err)
	}
	if a.user().Version != 1 {
		t.Error("the password changed")
	}
}

// What is no address names no account. Somebody who writes from a look-alike address would
// otherwise have the operator change the account of another person (CWE-178).
func TestOperator_LookalikeAddressFindsNobody(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(carriedFactor)
	theirs, lookalike := "kevin@example.test", "\u212Aevin@example.test"
	if err := one(changed(t.Context(), w.app.db, `UPDATE users SET address = $1 WHERE id = $2`, theirs, a.id)); err != nil {
		t.Fatal(err)
	}
	before := a.user()
	if err := w.app.operate(t.Context(), []string{"recover", lookalike}, stdin("")); err == nil {
		t.Error("a look-alike address found the account")
	}
	if a.user() != before {
		t.Error("the account changed")
	}
	if err := w.app.operate(t.Context(), []string{"recover", strings.ToUpper(theirs)}, stdin("")); err != nil {
		t.Errorf("the address itself: %v", err)
	}
}
