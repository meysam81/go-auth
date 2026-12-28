package oidcrp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// Intent of a Begin; the zero value is refused.
type Intent uint8

// The intents.
const (
	IntentUnset    Intent = iota
	SameOriginPost        // the request passed the application's origin guard
	ExternalEntry         // a link or a provider's redirect; needs Provider.ExternalEntry
)

// Purpose of a flow; the zero value is refused.
type Purpose uint8

// The purposes.
const (
	PurposeUnset Purpose = iota
	SignIn               // sign-in or sign-up
	Link                 // attach an identity to the signed-in subject
)

const (
	purposeSignIn = "sign_in"
	purposeLink   = "link"
	maxLoginHint  = 254
	maxAppData    = 2 << 10
)

// word is the purpose as the flow record and the events write it.
func (p Purpose) word() string {
	if p == Link {
		return purposeLink
	}
	return purposeSignIn
}

func purposeOf(word string) (Purpose, bool) {
	switch word {
	case purposeSignIn:
		return SignIn, true
	case purposeLink:
		return Link, true
	default:
		return PurposeUnset, false
	}
}

// BeginRequest is what the application asks for. Nothing of it but LoginHint
// leaves the application.
type BeginRequest struct {
	ProviderID string
	Intent     Intent
	Purpose    Purpose
	Subject    string // required for Link, else empty
	Session    string // session family; required for Link, else empty
	ReturnTo   string // "" or a value SafeReturnPath accepts
	LoginHint  string // "" or at most 254 bytes without control characters; sent as login_hint, never stored
	AppData    []byte // returned on success and on a provider error; at most 2 KiB
}

// Begun is the redirect and the cookie that binds it to this browser.
type Begun struct {
	RedirectURL string
	Binding     *http.Cookie
}

// Begin writes one flow and returns the redirect to the provider with the cookie
// that binds the flow to this browser. It answers [ErrRefused] for what the rules
// forbid, and then has written nothing. The Subject and the Session of a [Link] are
// UTF-8 of at most 255 bytes without NUL, so that a store can hold them.
func (c *Client) Begin(ctx context.Context, flows store.FlowStore, pr ProviderResolver, req BeginRequest, now time.Time) (Begun, error) {
	if err := c.ready(now); err != nil {
		return Begun{}, err
	}
	if flows == nil || pr == nil {
		return Begun{}, errNilDependency
	}
	begun, provider, err := c.begin(ctx, flows, pr, req, now)
	if err != nil {
		return Begun{}, c.settle(ctx, ErrRefused, provider, err)
	}
	return begun, nil
}

func (c *Client) begin(ctx context.Context, flows store.FlowStore, pr ProviderResolver, req BeginRequest, now time.Time) (Begun, string, error) {
	if err := judgeRequest(req); err != nil {
		return Begun{}, "", err
	}
	p, err := resolve(ctx, pr, req.ProviderID)
	if err != nil {
		return Begun{}, "", err
	}
	err = judgeEntry(p, req)
	if err != nil {
		return Begun{}, p.ID, err
	}
	if u, ok := returnAddress(p.RedirectURI); c.cfg.Cookie.kind == loopbackKind && (!ok || !loopback(u.Hostname())) {
		return Begun{}, p.ID, refuse(audit.ReasonBinding, "loopback cookie for another host")
	}

	endpoint := p.Endpoints.Authorization
	nonce := ""
	if p.Protocol == OIDC {
		var meta metadata
		if meta, err = c.metadata(ctx, p, now); err != nil {
			return Begun{}, p.ID, err
		}
		endpoint, nonce = meta.authorization, draw()
	}
	cookie, verifier := draw(), draw()
	state := stateOf(cookie)
	target, err := extend(endpoint, map[string]string{
		"response_type": "code", "client_id": p.ClientID, "redirect_uri": p.RedirectURI,
		"scope": strings.Join(p.Scopes, " "), "state": state, "nonce": nonce, "login_hint": req.LoginHint,
		"code_challenge": challengeOf(verifier), "code_challenge_method": "S256",
	})
	if err != nil {
		return Begun{}, p.ID, err
	}
	settings, err := p.digest()
	if err != nil {
		return Begun{}, p.ID, infra("write the flow", err)
	}
	payload, err := json.Marshal(flow{
		Provider: p.ID, Digest: settings, Purpose: req.Purpose.word(), Subject: req.Subject, Session: req.Session,
		ReturnTo: req.ReturnTo, AppData: append([]byte{}, req.AppData...), // never null
		Verifier: verifier, Nonce: nonce, BegunAt: now.UnixMicro(),
	})
	if err != nil {
		return Begun{}, p.ID, infra("write the flow", err)
	}
	err = flows.Put(ctx, state, store.Flow{Kind: flowKind, Payload: payload, ExpiresAt: now.Add(c.cfg.FlowTTL)}, now)
	if err != nil {
		return Begun{}, p.ID, infra("write the flow", err)
	}

	if err = audit.Record(ctx, c.cfg.Audit, audit.FederationStarted{Provider: p.ID, Purpose: req.Purpose.word()}); err != nil {
		return Begun{}, p.ID, passed("record the start", err)
	}
	return Begun{
		RedirectURL: target,
		Binding:     c.binding(cookie, state, p.ID, req.Intent == ExternalEntry),
	}, p.ID, nil
}

// judgeRequest decides what needs no provider.
func judgeRequest(req BeginRequest) error {
	var step string
	switch {
	case req.Intent != SameOriginPost && req.Intent != ExternalEntry:
		step = "intent"
	case req.Purpose != SignIn && req.Purpose != Link:
		step = "purpose"
	case req.Intent == ExternalEntry && req.Purpose == Link:
		step = "link from another site"
	case req.Purpose == Link && (!storable(req.Subject) || !storable(req.Session)):
		step = "link without a subject and a session"
	case req.Purpose == SignIn && (req.Subject != "" || req.Session != ""):
		step = "sign-in with a subject or a session"
	case req.ReturnTo != "" && !SafeReturnPath(req.ReturnTo):
		step = "return path"
	case len(req.LoginHint) > maxLoginHint || !utf8.ValidString(req.LoginHint) || strings.ContainsFunc(req.LoginHint, unicode.IsControl):
		step = "login hint"
	case len(req.AppData) > maxAppData:
		step = "application data"
	default:
		return nil
	}
	return refuse(audit.ReasonInput, step)
}

// storable reports whether s may be the subject or the session of a link.
func storable(s string) bool {
	return s != "" && len(s) <= maxSubject && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// judgeEntry decides who may start a flow with p.
func judgeEntry(p Provider, req BeginRequest) error {
	if req.Intent == ExternalEntry && (!p.ExternalEntry || p.Source != Configured) {
		return refuse(audit.ReasonInput, "external entry")
	}
	return nil
}

// resolve asks for one provider and believes the answer only when it is valid
// and bears that id, which enters identity keys. An unknown id and an invalid
// provider are one answer.
func resolve(ctx context.Context, pr ProviderResolver, id string) (Provider, error) {
	unknown := refuse(audit.ReasonProvider, "provider")
	if !validProviderID(id) {
		return Provider{}, unknown
	}
	p, err := pr.Resolve(ctx, id)
	switch {
	case verdicts.Is(err, store.ErrNotFound):
		return Provider{}, unknown
	case err != nil:
		return Provider{}, infra("resolve the provider", err)
	case p.ID != id || p.Validate() != nil:
		return Provider{}, unknown
	}
	return p, nil
}
