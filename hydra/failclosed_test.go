package hydra_test

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/hydra"
)

// counted is a client that answers every request with status, header and body,
// and counts the requests.
func counted(t *testing.T, status int, header http.Header, body string) (*hydra.Client, *int) {
	t.Helper()
	sent := 0
	return over(t, func(r *http.Request) (*http.Response, error) {
		sent++
		return reply(r, status, header, body), nil
	}), &sent
}

// Path confusion (CWE-22, CWE-706): an empty id names the whole collection and a
// dot segment another path, so each is refused before anything is sent.
func TestDeleteClient_PathConfusionRefused(t *testing.T) {
	t.Parallel()
	for name, id := range map[string]string{"empty": "", "one dot": ".", "two dots": ".."} {
		c, sent := counted(t, http.StatusNoContent, nil, ``)
		plainFailure(t, name, c.DeleteClient(t.Context(), id))
		if *sent != 0 {
			t.Errorf("%s: %d requests sent, want none", name, *sent)
		}
	}
}

// CWE-706: an id that ends in a slash does not survive as a path segment, so
// it is refused before anything is sent.
func TestDeleteClient_TrailingSlashRefused(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"c1/", "c1//", "https://app.example.test/"} {
		c, sent := counted(t, http.StatusNotFound, nil, unknownClient)
		plainFailure(t, id, c.DeleteClient(t.Context(), id))
		if *sent != 0 {
			t.Errorf("%s: %d requests sent, want none", id, *sent)
		}
	}
}

// A selection that names two things is refused before anything is sent:
// the caller must say which one it means.
func TestRevocation_MixedSelectionRefused(t *testing.T) {
	t.Parallel()
	for name, r := range map[string]hydra.RevokeConsent{
		"id and all":             {ConsentRequestID: "cr1", All: true},
		"id and client":          {ConsentRequestID: "cr1", Client: "c1"},
		"id and subject":         {ConsentRequestID: "cr1", Subject: "u1"},
		"id, subject and all":    {ConsentRequestID: "cr1", Subject: "u1", All: true},
		"id, subject and client": {ConsentRequestID: "cr1", Subject: "u1", Client: "c1"},
	} {
		c, sent := counted(t, http.StatusNoContent, nil, ``)
		plainFailure(t, name, c.RevokeConsentSessions(t.Context(), r))
		if *sent != 0 {
			t.Errorf("%s: %d requests sent, want none", name, *sent)
		}
	}
}

// Following a redirect would send the request to another resource, so a 307 is
// a failure after one request.
func TestClient_RedirectNotFollowed(t *testing.T) {
	t.Parallel()
	c, sent := counted(t, http.StatusTemporaryRedirect, http.Header{"Location": {"/admin/clients/other"}}, ``)
	plainFailure(t, "DeleteClient", c.DeleteClient(t.Context(), "c1"))
	if *sent != 1 {
		t.Errorf("%d requests, want 1", *sent)
	}
}

// CWE-754: a 2xx that is not what was asked for (a proxy's page, a cut answer)
// is a failure, never an empty list or an empty request.
func TestRead_UndecodableAnswerIsFailure(t *testing.T) {
	t.Parallel()
	calls := map[string]func(*hydra.Client) error{
		"login": func(c *hydra.Client) error {
			_, err := c.LoginRequest(t.Context(), "lc1")
			return err
		},
		"consent": func(c *hydra.Client) error {
			_, err := c.ConsentRequest(t.Context(), "cc1")
			return err
		},
		"clients": func(c *hydra.Client) error {
			_, err := c.ListClients(t.Context(), "")
			return err
		},
		"consent sessions": func(c *hydra.Client) error {
			_, err := c.ListConsentSessions(t.Context(), "u1")
			return err
		},
	}
	for name, do := range calls {
		for _, body := range []string{``, `<!DOCTYPE html><html></html>`, `"ok"`, `{`, `[{}`} {
			c, _ := counted(t, http.StatusOK, nil, body)
			plainFailure(t, name+": "+body, do(c))
		}
	}
}

// CWE-754: a sweep revokes from this list, so a failure on a later page returns
// nothing of the earlier ones.
func TestListConsentSessions_FailedPageReturnsNothing(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]func(*http.Request) (*http.Response, error){
		"status 500": func(r *http.Request) (*http.Response, error) {
			return reply(r, http.StatusInternalServerError, nil, ``), nil
		},
		"no answer": func(*http.Request) (*http.Response, error) { return nil, errors.New("connection reset") },
		"not a list": func(r *http.Request) (*http.Response, error) {
			return reply(r, http.StatusOK, nil, `<!DOCTYPE html>`), nil
		},
		"link without a token": func(r *http.Request) (*http.Response, error) {
			h := http.Header{"Link": {`</admin/clients?page_size=1>; rel="next"`}}
			return reply(r, http.StatusOK, h, `[{}]`), nil
		},
	} {
		c := over(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("page_token") != "" {
				return second(r)
			}
			return reply(r, http.StatusOK, http.Header{"Link": {nextLink("t1")}}, `[{}]`), nil
		})
		got, err := c.ListConsentSessions(t.Context(), "u1")
		plainFailure(t, name, err)
		if got != nil {
			t.Errorf("%s: %d sessions beside the error", name, len(got))
		}
	}
}

// A request that cannot be read whole returns none of it beside the error.
func TestRead_NoPartialRequestBesideError(t *testing.T) {
	t.Parallel()
	c, _ := counted(t, http.StatusOK, nil, `{"subject":"u1","skip":true,"client":{"created_at":"x"}}`)
	login, err := c.LoginRequest(t.Context(), "lc1")
	if err == nil || !reflect.ValueOf(login).IsZero() {
		t.Errorf("login: %+v, %v; want an error and a zero value", login, err)
	}
	consent, err := c.ConsentRequest(t.Context(), "cc1")
	if err == nil || !reflect.ValueOf(consent).IsZero() {
		t.Errorf("consent: %+v, %v; want an error and a zero value", consent, err)
	}
}
