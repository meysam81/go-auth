package session_test

import (
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// CWE-287: two requests of one session. The first removes the passkey that verified the
// user. The second was verified before that and builds its request from the session it
// saw, less the passkey that is gone. The record it meets has lost that passkey and the
// mark already, so nothing in it says that a passkey is missing. A key that only shows
// presence must not end up as two factors.
func TestReauth_AStaleRequestDoesNotRestoreTheMark_CWE287(t *testing.T) {
	t.Parallel()
	for name, recorded := range map[string]bool{
		"the other key is one the session recorded":  true,
		"the other key is one the second one proves": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			verified, presence := randomBytes(t, 24), randomBytes(t, 24)
			known := amr.Proof{Kind: amr.PasswordInput, ID: w.pwd}
			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(verified, presence); holdTOTP(s) })
			i := w.mint(func(r *session.MintRequest) {
				r.Methods = []amr.Method{amr.PWD, amr.HWK, amr.MFA}
				r.Proofs = []amr.Proof{known, passkey(verified)}
				if recorded {
					r.Proofs = append(r.Proofs, passkey(presence))
				}
			})
			// What the second request saw, less what is gone when it is made.
			stale := func() session.ReauthRequest {
				req := w.onKeys(i.Session.Family, base, presence)
				req.Methods = []amr.Method{amr.PWD, amr.HWK, amr.MFA}
				req.Proofs = append(req.Proofs, known)
				return req
			}

			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(presence) })
			first := stale()
			if !recorded {
				// The first request has no other passkey: it was stepped up with a code.
				first.Methods = []amr.Method{amr.PWD, amr.OTP}
				first.Proofs = []amr.Proof{known, {Kind: amr.TOTPInput, ID: totpID}}
			}
			got, err := w.reauth(first, base)
			if err != nil {
				t.Fatalf("the removal: %v", err)
			}
			w.requireMark("the removal", got.Session, false)

			if got, err = w.reauth(stale(), base); err != nil {
				t.Fatalf("the second request: %v", err)
			}
			w.requireMark("the second request", got.Session, false)

			// The password goes too: the key that shows presence is one factor.
			w.creds.change(w.subject, func(s *amr.CredentialState) {
				noPassword(s)
				s.TOTP = amr.NoneHeld()
			})
			last := w.stepUp(got.Session, base)
			last.Proofs = []amr.Proof{passkey(presence)}
			last.Methods = slicesWithout(last.Methods, amr.PWD)
			w.forget()
			alone, err := w.reauth(last, base)
			if err == nil {
				t.Fatalf("the key that shows presence met the floor alone: %v", alone.Session.Methods)
			}
			w.requireRefusal("the password removed", err, session.ErrRefused, audit.ReasonFactorRequired, i.Session.Family)
		})
	}
}

func slicesWithout(methods []amr.Method, gone amr.Method) []amr.Method {
	var out []amr.Method
	for _, m := range methods {
		if m != gone {
			out = append(out, m)
		}
	}
	return out
}

// CWE-287: the same two requests, overlapping. The first re-key wins, the second is told to
// call again, and its first attempt would have dropped the mark. The call made again with
// the same request must not give it back.
func TestReauth_ACallMadeAgainDoesNotRestoreTheMark_CWE287(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	verified, presence := randomBytes(t, 24), randomBytes(t, 24)
	known := amr.Proof{Kind: amr.PasswordInput, ID: w.pwd}
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(verified, presence) })
	i := w.mint(func(r *session.MintRequest) {
		r.Methods = []amr.Method{amr.PWD, amr.HWK, amr.MFA}
		r.Proofs = []amr.Proof{known, passkey(verified), passkey(presence)}
	})
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(presence) })
	req := w.onKeys(i.Session.Family, base, presence)
	req.Methods, req.Proofs = []amr.Method{amr.PWD, amr.HWK, amr.MFA}, append(req.Proofs, known)
	// The other request re-keys between the reading and the re-key of this one.
	w.tape.on("Rekey", 1, func() {
		if _, err := w.reauth(req, base); err != nil {
			t.Errorf("the other request: %v", err)
		}
	})
	if _, err := w.reauth(req, base); !errors.Is(err, session.ErrRetry) {
		t.Fatalf("the request that lost: %v, want ErrRetry", err)
	}
	got, err := w.reauth(req, base)
	if err != nil {
		t.Fatal(err)
	}
	w.requireMark("the call made again", got.Session, false)
}

// noPassword takes the password away: the application offers one and the subject
// holds none.
func noPassword(s *amr.CredentialState) {
	held := &s.Password
	*held = amr.NoneHeld()
}
