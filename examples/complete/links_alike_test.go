package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

// A link that was never made, a spent one, an expired one and a purged one answer with one
// status, one body and the same headers, on every route that takes a link.
func TestLinks_NeverSpentExpiredAndPurgedAnswerAlike(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	st := w.app.unbound.tokens
	for path, of := range map[string]struct {
		m    *token.Manager
		body func(link string) any
	}{
		"/reset":          {w.app.resets, func(l string) any { return resetBody{Link: l, Next: nextInput} }},
		"/verify-address": {w.app.verifies, func(l string) any { return verifyBody{Link: l, Typed: nextInput} }},
		"/signin/step-up": {w.app.stepUps, func(l string) any { return linkBody{Link: l} }},
	} {
		issue := func(at time.Time) (string, string) {
			a := w.account()
			got, err := of.m.Issue(t.Context(), st, token.IssueRequest{Subject: a.id}, at)
			if err != nil {
				t.Fatal(err)
			}
			return got.Token.Reveal(), a.id
		}
		spent, _ := issue(w.now())
		if _, err := of.m.Consume(t.Context(), st, keyring.NewSecret(spent), w.now()); err != nil {
			t.Fatal(err)
		}
		expired, _ := issue(w.now().Add(-72 * time.Hour))
		purged, subject := issue(w.now())
		if _, err := w.app.db.ExecContext(t.Context(), `DELETE FROM goauth_tokens WHERE subject = $1`, subject); err != nil {
			t.Fatal(err)
		}
		links := map[string]string{"spent": spent, "expired": expired, "purged": purged, "never": spent[:len(spent)-4] + "AAAA", "no link": "x"}
		var first answer
		for i, name := range []string{"never", "spent", "expired", "purged", "no link"} {
			b := w.browser()
			b.client = someClient(t).String() + ":1"
			got := b.post(path, of.body(links[name]))
			if i == 0 {
				first = got
				first.want(http.StatusUnauthorized)
				continue
			}
			alike(t, path+" "+name, first, got)
		}
	}
}
