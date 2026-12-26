package hydra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// RevokeConsent selects consent sessions to revoke: ConsentRequestID alone
// (one grant), or Subject with exactly one of Client and All. Revoking a
// consent session invalidates its access and refresh tokens. Subject with All
// or Client also ends the grants [Client.ListConsentSessions] does not name.
type RevokeConsent struct {
	ConsentRequestID string
	Subject          string
	Client           string
	All              bool
}

// RevokeConsentSessions revokes the consent sessions r selects. Hydra does not
// say whether r matched one: nil means that it holds no matching grant now. A
// grant begins when the browser follows the accept's redirect; the package
// comment says how to cover an accept made just before.
func (c *Client) RevokeConsentSessions(ctx context.Context, r RevokeConsent) error {
	q := url.Values{}
	switch {
	case r.ConsentRequestID != "" && r.Subject == "" && r.Client == "" && !r.All:
		q.Set("consent_request_id", r.ConsentRequestID)
	case r.ConsentRequestID == "" && r.Subject != "" && (r.Client != "") != r.All:
		q.Set("subject", r.Subject)
		if r.All {
			q.Set("all", "true")
		} else {
			q.Set("client", r.Client)
		}
	default:
		return errors.New("hydra: RevokeConsent needs ConsentRequestID alone, or Subject with exactly one of Client and All")
	}
	return c.remove(ctx, "/admin/oauth2/auth/sessions/consent", q)
}

// RevokeLogin selects login sessions to end: every one of Subject, or the
// one SessionID names; exactly one of them.
type RevokeLogin struct {
	Subject   string
	SessionID string
}

// RevokeLoginSessions ends the login sessions r selects. Hydra does not say
// whether r matched one: nil means that it holds no matching session now. A
// session begins when the browser follows the accept's redirect; the package
// comment says how to cover an accept made just before.
func (c *Client) RevokeLoginSessions(ctx context.Context, r RevokeLogin) error {
	q := url.Values{}
	switch {
	case r.Subject != "" && r.SessionID == "":
		q.Set("subject", r.Subject)
	case r.Subject == "" && r.SessionID != "":
		q.Set("sid", r.SessionID)
	default:
		return errors.New("hydra: RevokeLogin needs exactly one of Subject and SessionID")
	}
	return c.remove(ctx, "/admin/oauth2/auth/sessions/login", q)
}

// ClientPage is one page of registered clients; NextPageToken is empty on
// the last page.
type ClientPage struct {
	Clients       []OAuthClient
	NextPageToken string
}

// errRepeatedPage never quotes the token.
var errRepeatedPage = errors.New("hydra: the next-page link names a page already read")

// ListClients returns the page pageToken names, of at most 50 clients; pass ""
// for the first. A client whose record alone is too large to read is an
// [*OversizedRecordError], whose NextPageToken goes on past it. A page that
// names itself as the next one is an error; a longer cycle is not seen here, so
// a caller that follows NextPageToken bounds its own loop.
func (c *Client) ListClients(ctx context.Context, pageToken string) (ClientPage, error) {
	var page ClientPage
	next, err := c.page(ctx, "/admin/clients", url.Values{}, pageToken, "client_id", &page.Clients)
	if err != nil {
		return ClientPage{}, err
	}
	page.NextPageToken = next
	return page, nil
}

// nextLinkToken reads page_token from the Link header's rel="next" target.
// A list with no such link has no next page (""); a link it cannot follow, a
// target that does not parse or carries no page_token, is an error, so a list
// is never silently cut short.
func nextLinkToken(h http.Header) (string, error) {
	for _, link := range h.Values("Link") {
		for part := range strings.SplitSeq(link, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
			if !ok || !hasRel(params, "next") {
				continue
			}
			u, err := url.Parse(strings.Trim(target, "<>"))
			if err != nil {
				return "", errors.New("hydra: the next-page link does not parse")
			}
			token := u.Query().Get("page_token")
			if token == "" {
				return "", errors.New("hydra: the next-page link has no page_token")
			}
			return token, nil
		}
	}
	return "", nil
}

// hasRel reports whether a link's parameters carry a rel naming want, quoted
// or a bare token, among space-separated relation types (RFC 8288 section
// 3.3).
func hasRel(params, want string) bool {
	for param := range strings.SplitSeq(params, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "rel") {
			continue
		}
		if slices.ContainsFunc(strings.Fields(strings.Trim(strings.TrimSpace(value), `"`)), func(r string) bool {
			return strings.EqualFold(r, want)
		}) {
			return true
		}
	}
	return false
}

// maxConsentSessionPages bounds ListConsentSessions: a server that never
// stops paging is an error, not an endless loop.
const maxConsentSessionPages = 100

// GrantedConsent is one consent Hydra lists for a subject. ClientID is empty when
// Hydra does not say which client.
type GrantedConsent struct {
	ConsentRequestID string
	ClientID         string
	GrantScope       []string
	Remember         bool
	HandledAt        time.Time
}

type grantedConsentWire struct {
	ConsentRequestID string                `json:"consent_request_id"`
	GrantScope       []string              `json:"grant_scope"`
	Remember         bool                  `json:"remember"`
	HandledAt        time.Time             `json:"handled_at"`
	ConsentRequest   *grantedConsentSource `json:"consent_request"`
}

type grantedConsentSource struct {
	Client *grantedConsentClient `json:"client"`
}

type grantedConsentClient struct {
	ClientID string `json:"client_id"`
}

// ListConsentSessions returns the consents of subject that Hydra lists,
// following the admin API's next-page links. A consent is not listed before the
// browser has followed its redirect.
//
// Hydra does not list every grant: it leaves out one whose consent request had
// Skip true, and one accepted with a remember_for once that has run out, also
// when the tokens are live (measured on Ory Hydra v26.2.0). So this is a list to
// show, never one to revoke from. To end everything a subject granted, call
// [Client.RevokeConsentSessions] with Subject and All, or with Subject and
// Client for one client: neither needs the list.
//
// A list it cannot read to the end is an error, never a truncated answer: a
// link without a page token or to a page already read, more than 100 pages (of
// 50 consents, or of fewer when they are large), or an entry that alone is too
// large to read. That one is an [*OversizedRecordError], which names the grant
// that made the page too large and carries the next-page token for diagnosis:
// this call takes no page token, so revoke the named grant and list again.
func (c *Client) ListConsentSessions(ctx context.Context, subject string) ([]GrantedConsent, error) {
	if subject == "" {
		return nil, errors.New("hydra: ListConsentSessions needs a subject")
	}
	var all []GrantedConsent
	pageToken := ""
	asked := map[string]bool{}
	for range maxConsentSessionPages {
		var page []grantedConsentWire
		next, err := c.page(ctx, "/admin/oauth2/auth/sessions/consent", url.Values{"subject": {subject}}, pageToken, "consent_request_id", &page)
		if err != nil {
			return nil, err
		}
		for _, w := range page {
			g := GrantedConsent{ConsentRequestID: w.ConsentRequestID, GrantScope: w.GrantScope, Remember: w.Remember, HandledAt: w.HandledAt}
			if w.ConsentRequest != nil && w.ConsentRequest.Client != nil {
				g.ClientID = w.ConsentRequest.Client.ClientID
			}
			all = append(all, g)
		}
		if next == "" {
			return all, nil
		}
		if asked[next] {
			return nil, errRepeatedPage
		}
		pageToken, asked[next] = next, true
	}
	return nil, fmt.Errorf("hydra: consent sessions run past %d pages", maxConsentSessionPages)
}

// DeleteClient deletes a registered client. A client that is already gone is
// not an error, but only when Hydra says so: any other 404 is a failure.
//
// An id that is empty, ".", ".." or ends in a slash is refused before anything is
// sent: it does not survive as a path segment, so the request would not name that
// client.
func (c *Client) DeleteClient(ctx context.Context, id string) error {
	if id == "" || id == "." || id == ".." || strings.HasSuffix(id, "/") {
		return errors.New("hydra: DeleteClient needs a client id that is not a dot segment and does not end in a slash")
	}
	err := c.remove(ctx, "/admin/clients/"+url.PathEscape(id), nil)
	var se *statusError
	if errors.As(err, &se) && se.unknownClient() {
		return nil
	}
	return err
}
