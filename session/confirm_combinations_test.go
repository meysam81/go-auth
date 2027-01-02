package session_test

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// Cookie found, missing or of another session, beside a ticket whose key is held or
// not: only a ticket under a key the ring lacks, beside a cookie that is not found, or
// beside the right one, is a fault without an event. Nothing else is accepted.
func TestConfirm_CookieAndTicketKeyCombinations(t *testing.T) {
	t.Parallel()
	p := newPhases(t)
	for _, cookie := range []string{"found", "missing", "of another session"} {
		for _, ticketKey := range []string{"held", "lacked"} {
			w := newWorld(t, func(c *session.Config) { c.Ring = p.first })
			w.ring = p.first
			i, other := w.mint(), w.mint()
			if ticketKey == "lacked" {
				w.use(p.second) // seals under the new key
			}
			ticket := w.firstPasskey(i)
			w.use(p.old)
			req := w.confirm(i, ticket)
			switch cookie {
			case "missing":
				req.Token = keyring.NewSecret(rand.Text())
			case "of another session":
				req.Token = other.Token
			}
			w.forget()
			_, err := w.reauth(req, base)
			events := len(w.log.take())
			refused := errors.Is(err, session.ErrRefused)
			name := cookie + ", ticket key " + ticketKey
			switch {
			case cookie == "found" && ticketKey == "held":
				if err != nil {
					t.Errorf("%s: %v", name, err)
				}
			case cookie != "of another session" && ticketKey == "lacked":
				if err == nil || refused || events != 0 {
					t.Errorf("%s: %v, %d events; want a fault", name, err, events)
				}
			default:
				if !refused || events != 1 {
					t.Errorf("%s: %v, %d events; want one recorded refusal", name, err, events)
				}
			}
		}
	}
}
