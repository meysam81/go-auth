package session_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/session"
)

// rekeyHook runs before, once, ahead of the first Rekey.
type rekeyHook struct {
	*spy
	before func()
}

func (h *rekeyHook) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if before := h.before; before != nil {
		h.before = nil
		before()
	}
	return h.spy.Rekey(ctx, k, now)
}

// A confirming request of an adopted session behaves as a native one, whatever
// competes with it between its first reading and its write.
func TestConfirm_Races(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"nothing", "revoke", "all", "purge", "logout", "refresh", "another confirm", "credential change"} {
		for _, adopted := range []bool{false, true} {
			w := newWorld(t, func(c *session.Config) { c.Policy = amr.Standard() })
			var i session.Issued
			var carried session.AdoptRequest
			if adopted {
				carried = w.carried()
				i = session.Issued{Token: carried.Token, Session: w.adopted(carried)}
			} else {
				i = w.mint()
			}
			ticket := w.firstPasskey(i)
			req := w.confirm(i, ticket)
			var otherOK bool
			st := &rekeyHook{spy: w.st}
			st.before = func() {
				switch what {
				case "revoke":
					otherOK = w.m.Revoke(w.ctx, w.st.mem, w.subject, i.Session.Family, base) == nil
				case "all":
					_, err := w.m.RevokeSubject(w.ctx, w.st.mem, w.subject, "", base)
					otherOK = err == nil
				case "purge":
					otherOK = w.m.Purge(w.ctx, w.st.mem, w.subject, base) == nil
				case "logout":
					otherOK = w.m.End(w.ctx, w.st.mem, i.Token, base) == nil
				case "refresh":
					_, err := w.m.Refresh(w.ctx, w.st.mem, w.creds, session.AdmitAll(), i.Token, base)
					otherOK = err != nil // the stamp is stale, so a refresh is refused
				case "another confirm":
					_, err := w.m.Reauthenticate(w.ctx, w.st.mem, w.creds, session.AdmitAll(), w.confirm(i, ticket), base)
					otherOK = err == nil
				case "credential change":
					w.creds.change(w.subject, func(s *amr.CredentialState) { s.Epoch++ })
					otherOK = true
				}
			}
			got, err := w.m.Reauthenticate(w.ctx, st, w.creds, w.admit, req, base)
			name := what + map[bool]string{true: " (adopted)"}[adopted]
			if what != "nothing" && !otherOK {
				t.Errorf("%s: the competitor did not do what was expected", name)
			}
			if (what == "nothing" || what == "refresh") != (err == nil) {
				t.Errorf("%s: confirm = %v", name, err)
			}
			if err == nil {
				if !slices.Contains(got.Session.Methods, amr.MFA) || got.Session.Family != i.Session.Family || !got.Session.AuthTime.Equal(i.Session.AuthTime) {
					t.Errorf("%s: %+v", name, got.Session)
				}
				// A replay of the ticket with the new value and with the old one.
				if _, err := w.reauth(w.confirm(got, ticket), base); err == nil {
					t.Errorf("%s: the ticket is taken a second time", name)
				}
			}
			if _, err := w.reauth(w.confirm(i, ticket), base); err == nil {
				t.Errorf("%s: the replayed request is accepted", name)
			}
			if adopted {
				w.requireLeft(name, carried, base)
			}
		}
	}
}

// A ticket of one session beside the cookie of another, adopted or native.
func TestConfirm_TicketOfAnotherSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.mint()
	carried := w.carried()
	b := session.Issued{Token: carried.Token, Session: w.adopted(carried)}
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
	seal := func(i session.Issued) []byte {
		ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
			Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
		}, base)
		if err != nil {
			t.Fatal(err)
		}
		return ticket
	}
	ta, tb := seal(a), seal(b)
	for name, req := range map[string]session.ReauthRequest{
		"the cookie of b for the family of a": w.confirm(session.Issued{Token: b.Token, Session: a.Session}, ta),
		"the ticket of b for a":               w.confirm(a, tb),
		"the ticket of a for b":               w.confirm(b, ta),
	} {
		if _, err := w.reauth(req, base); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A fact that stopped being true between the reading of Since and the move is not
// carried by the adopted session.
func TestAdopt_AfterACredentialChange(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]func(s *amr.CredentialState){
		"password replaced":                 func(s *amr.CredentialState) { s.Password = amr.Held(amr.PasswordVersion(9)); s.Epoch++ },
		"password removed":                  func(s *amr.CredentialState) { s.Password = amr.NoneHeld(); s.Epoch++ },
		"password removed, epoch forgotten": func(s *amr.CredentialState) { s.Password = amr.NoneHeld() },
		"suspended":                         func(s *amr.CredentialState) { s.Password = s.Password.Suspend(amr.PasswordVersion(3)) },
		"epoch only":                        func(s *amr.CredentialState) { s.Epoch++ },
		"a factor added":                    func(s *amr.CredentialState) { s.TOTP = amr.Held([]byte("new")); s.Epoch++ },
	} {
		w := newWorld(t)
		req := w.carried()
		held := w.creds.of(w.subject)
		w.creds.change(w.subject, change)
		moved, err := w.adopt(req, base)
		if err != nil || !moved {
			t.Errorf("%s: %t %v", what, moved, err)
		}
		if _, err := w.verify(req.Token, base); err == nil {
			t.Errorf("%s: verifies", what)
		}
		if _, err := w.tryRefresh(req.Token, base); err == nil {
			t.Errorf("%s: refreshes", what)
		}
		family := adoptedID(req)
		if _, err := w.restamp(session.RestampRequest{Family: family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.TOTPInput, ID: []byte("new")}}}, base); err == nil {
			t.Errorf("%s: restamps", what)
		}
	}
}

// Hostile values are an error or false, and never leave a half state that keeps a sane
// request from moving the same cookie.
func TestAdopt_HostileValuesLeaveNoHalfState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	sane := w.carried()
	for what, edit := range map[string]func(r *session.AdoptRequest){
		"nul":             func(r *session.AdoptRequest) { r.Subject = "a\x00b" },
		"utf8":            func(r *session.AdoptRequest) { r.Subject = "\xff\xfe" },
		"long subject":    func(r *session.AdoptRequest) { r.Subject = strings.Repeat("s", 256) },
		"too short":       holding(strings.Repeat("a", 21)),
		"too long":        holding(strings.Repeat("a", 129)),
		"a stray letter":  holding(strings.Repeat("a", 30) + "."),
		"expired":         func(r *session.AdoptRequest) { r.ExpiresAt = base },
		"long expired":    func(r *session.AdoptRequest) { r.ExpiresAt = base.Add(-1e6 * time.Hour) },
		"auth ahead":      func(r *session.AdoptRequest) { r.AuthTime = base.Add(time.Second) },
		"auth zero":       func(r *session.AdoptRequest) { r.AuthTime = time.Time{}.Add(time.Nanosecond) },
		"created ahead":   func(r *session.AdoptRequest) { r.CreatedAt = base.Add(time.Second) },
		"created zero":    func(r *session.AdoptRequest) { r.CreatedAt = time.Time{}.Add(time.Nanosecond) },
		"since of no one": func(r *session.AdoptRequest) { r.Since = "!!" },
		"since truncated": func(r *session.AdoptRequest) { r.Since = r.Since[:4] },
		"no proof id":     func(r *session.AdoptRequest) { r.Proofs = []amr.Proof{{Kind: amr.PasswordInput}} },
	} {
		req := sane
		edit(&req)
		moved, err := w.adopt(req, base)
		if moved {
			t.Errorf("%s: moved", what)
		}
		t.Logf("%s: %v", what, err)
	}
	w.adopted(sane)
}

func adoptedID(req session.AdoptRequest) string { return ordersFamily(req.Token.Reveal()) }
