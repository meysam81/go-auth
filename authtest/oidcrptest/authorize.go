package oidcrptest

import (
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// field reads one input of a form_post answer back.
var field = regexp.MustCompile(`<input name="([^"]*)" value="([^"]*)">`)

// sendForm answers in the form_post response mode.
func sendForm(w http.ResponseWriter, action string, fields url.Values) {
	page := `<form method="post">`
	for name, values := range fields {
		for _, value := range values {
			page += `<input name="` + html.EscapeString(name) + `" value="` + html.EscapeString(value) + `">`
		}
	}
	w.Header().Set("X-Form-Action", action)
	send(w, http.StatusOK, []byte(page+"</form>"))
}

// Authorize is the browser: it visits redirectURL, at i or at a peer, and returns
// the request the provider sends back, with the cookies of the browser on it. An
// authorization endpoint that refuses is an error.
func (i *IdP) Authorize(redirectURL string, cookies ...*http.Cookie) (*http.Request, error) {
	ctx := i.t.Context()
	visit, err := http.NewRequestWithContext(ctx, http.MethodGet, redirectURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	browser := *i.on.server.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	page, err := browser.Do(visit)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(page.Body)
	err = errors.Join(err, page.Body.Close())
	if err != nil {
		return nil, err
	}

	var back *http.Request
	switch {
	case page.StatusCode == http.StatusFound:
		back, err = http.NewRequestWithContext(ctx, http.MethodGet, page.Header.Get("Location"), http.NoBody)
	case page.Header.Get("X-Form-Action") != "":
		form := url.Values{}
		for _, input := range field.FindAllStringSubmatch(string(body), -1) {
			form.Add(html.UnescapeString(input[1]), html.UnescapeString(input[2]))
		}
		back, err = http.NewRequestWithContext(ctx, http.MethodPost, page.Header.Get("X-Form-Action"), strings.NewReader(form.Encode()))
		if err == nil {
			back.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	default:
		return nil, fmt.Errorf("oidcrptest: the authorization endpoint answered %d: %s", page.StatusCode, strings.TrimSpace(string(body)))
	}
	if err != nil {
		return nil, err
	}
	for _, cookie := range cookies {
		back.AddCookie(cookie)
	}
	return back, nil
}
