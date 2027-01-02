package main

import (
	"crypto/rand"
	"net/http"
	"testing"
)

// Without a valid session, a cookie that names no session and one of a session that has
// ended answer alike, cookies and headers included, on every route that reads the cookie.
func TestCookie_EndedAndNeverMadeAnswerAlike(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	ended := a.signedIn()
	stale := ended.copied()
	ended.post("/signout", struct{}{}).want(http.StatusOK)
	never := w.browser()
	never.jar[sessionCookie] = rand.Text() + rand.Text()
	for name, ask := range map[string]func(b *browser) answer{
		"/me":      func(b *browser) answer { return b.copied().get("/me") },
		"/signout": func(b *browser) answer { return b.copied().post("/signout", struct{}{}) },
		"/account/passkeys/confirm": func(b *browser) answer {
			return b.copied().post("/account/passkeys/confirm", assertionBody{Response: []byte(`{}`)})
		},
		"/signout/everywhere": func(b *browser) answer { return b.copied().post("/signout/everywhere", struct{}{}) },
		"/account/password": func(b *browser) answer {
			return b.copied().post("/account/password", struct{}{})
		},
	} {
		alike(t, name, ask(never), ask(stale))
	}
	never.copied().get("/me").want(http.StatusUnauthorized)
}
