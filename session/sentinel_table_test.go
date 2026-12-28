package session_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	_ "github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	_ "github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/keyring"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
)

// storeAnswers are what some method of a store may say about a record.
var storeAnswers = []error{store.ErrNotFound, store.ErrDuplicate, session.ErrPurged}

// faultsWith are the errors in which a store can carry sentinel: alone, or together
// with an answer that one of its methods may give.
func faultsWith(sentinel error) []error {
	out := []error{sentinel, fmt.Errorf("a store: %w", sentinel)}
	for _, answer := range storeAnswers {
		if answer != sentinel { //nolint:errorlint // the identity of the sentinel
			out = append(out, errors.Join(answer, sentinel), errors.Join(sentinel, answer), fmt.Errorf("a store: %w", errors.Join(answer, sentinel)))
		}
	}
	return out
}

// requireOutage requires what a caller gets for a store that answered with fault: an
// error that says what the store said and that nobody reads as an answer.
func requireOutage(t testing.TB, what string, err, fault error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fault.Error()) {
		t.Fatalf("%s: error = %v, want one that says %q", what, err, fault)
	}
	for _, s := range append(verdicts.All(), store.ErrNotFound) {
		if errors.Is(err, s) {
			t.Fatalf("%s: error %q matches %q", what, err, s)
		}
	}
}

// storeUses are the methods of a Manager, each on a session it succeeds for.
func storeUses() map[string]func(w *world) func() (session.Issued, error) {
	type call = func() (session.Issued, error)
	alone := func(run func() error) call {
		return func() (session.Issued, error) { return session.Issued{}, run() }
	}
	verified := func(run func() (session.Session, error)) call {
		return func() (session.Issued, error) { s, err := run(); return session.Issued{Session: s}, err }
	}
	return map[string]func(w *world) call{
		"Mint": func(w *world) call {
			old := w.mint()
			req := w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family })
			return func() (session.Issued, error) { return w.tryMint(req, base) }
		},
		"Verify": func(w *world) call {
			i := w.mint()
			return verified(func() (session.Session, error) { return w.verify(i.Token, exact.Add(visit)) })
		},
		"VerifyFamily": func(w *world) call {
			i := w.mint()
			return verified(func() (session.Session, error) { return w.verifyFamily(i.Session.Family, exact.Add(visit)) })
		},
		"Refresh": func(w *world) call {
			i := w.mint()
			return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
		},
		"Refresh of a rotated token": func(w *world) call {
			i := w.mint()
			w.refresh(i.Token, base)
			return func() (session.Issued, error) { return w.tryRefresh(i.Token, base) }
		},
		"Reauthenticate": func(w *world) call {
			req := w.stepUp(w.mint().Session, base)
			return func() (session.Issued, error) { return w.reauth(req, base) }
		},
		"Reauthenticate with a ticket": func(w *world) call {
			i := w.mint()
			req := w.confirm(i, w.firstPasskey(i))
			return func() (session.Issued, error) { return w.reauth(req, base) }
		},
		"Restamp": func(w *world) call {
			req := w.addSheet(w.mint().Session.Family)
			return func() (session.Issued, error) { return w.restamp(req, base) }
		},
		"ConfirmTicket": func(w *world) call {
			i := w.mint()
			held := w.creds.of(w.subject)
			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
			return alone(func() error {
				ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
					Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
				}, base)
				if err != nil && ticket != nil {
					w.Error("a ticket beside the error")
				}
				return err
			})
		},
		"Fingerprint": func(w *world) call {
			return alone(func() error { _, err := w.m.Fingerprint(w.ctx, w.creds, w.subject); return err })
		},
		"SetAttrs": func(w *world) call {
			i := w.mint()
			return alone(func() error {
				return w.m.SetAttrs(w.ctx, w.st, i.Session, session.Attrs{Data: []byte("x"), Rev: i.Session.Attrs.Rev}, base)
			})
		},
		"List": func(w *world) call {
			w.mint()
			return alone(func() error { _, err := w.m.List(w.ctx, w.st, w.subject, base); return err })
		},
		"Revoke": func(w *world) call {
			i := w.mint()
			return alone(func() error { return w.m.Revoke(w.ctx, w.st, w.subject, i.Session.Family, base) })
		},
		"End": func(w *world) call {
			i := w.mint()
			return alone(func() error { return w.end(i.Token, base) })
		},
		"RevokeSubject": func(w *world) call {
			w.mint()
			return alone(func() error { _, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base); return err })
		},
		"Sweep": func(w *world) call { return alone(func() error { _, err := w.m.Sweep(w.ctx, w.st, base); return err }) },
		"Purge": func(w *world) call { return alone(func() error { return w.m.Purge(w.ctx, w.st, w.subject, base) }) },
	}
}

// The attack: a store, the reader or the account check fails with an error that carries
// a sentinel of any package, and the outage reads as an answer (CWE-755). The table is
// made from the list of all sentinels: a new one is in it without an edit.
func TestStoreError_CarryingAnyOtherSentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	reached := map[string]bool{}
	t.Run("each", func(t *testing.T) {
		t.Parallel()
		for name, prepare := range storeUses() {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				run := prepare(w)
				w.forget()
				if _, err := run(); err != nil {
					t.Fatalf("without a fault: %v", err)
				}
				calls := w.tape.methods()
				for k, method := range calls {
					if method == log {
						continue // what a lost event reads as is the subject of other tests
					}
					mu.Lock()
					reached[method] = true
					mu.Unlock()
					for _, sentinel := range verdicts.All() {
						if method == "Create" && sentinel == session.ErrPurged { //nolint:errorlint // the identity of the sentinel
							continue // there it is an answer of the store
						}
						for _, fault := range faultsWith(sentinel) {
							w := newWorld(t)
							run := prepare(w)
							w.forget()
							w.tape.err = fault
							w.tape.fail("", k+1, before)
							got, err := run()
							what := fmt.Sprintf("call %d (%s) answers %q", k+1, method, fault)
							requireOutage(t, what, err, fault)
							requireZero(t, what, got)
							events := w.log.take()
							if recorded := slices.Contains(calls[:k], log); count[audit.SessionRefused](events) != 0 || len(events) != 0 && !recorded {
								t.Errorf("%s: events %+v", what, events)
							}
						}
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		for _, method := range []string{
			"Create", "Activate", "Get", "Lookup", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "SetAttrs", "List", "Purge", read, admit,
		} {
			if !reached[method] {
				t.Errorf("no call of %s was made to fail", method)
			}
		}
	})
}
