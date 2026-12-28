package oidcrp

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// Callback is what the application knows about the request that came back.
type Callback struct {
	Request *http.Request
	Route   string // the provider id whose redirect URI the router matched; "" for a shared redirect URI
	Subject string // the subject of the live session presented with this request, if any
	Session string // its family
}

// Complete judges the request that came back and returns what the provider
// proved. Every refusal matches [ErrInvalidCallback]; a [*ProviderError] is the
// one a caller can tell apart. What was spent stays spent: a flow that was taken
// is gone whatever the call returns.
//
// Pass a store outside any transaction that may roll back.
func (c *Client) Complete(ctx context.Context, flows store.FlowStore, pr ProviderResolver, cb Callback, now time.Time) (Result, error) {
	if err := c.ready(now); err != nil {
		return Result{}, err
	}
	if flows == nil || pr == nil {
		return Result{}, errNilDependency
	}
	res, provider, err := c.complete(ctx, flows, pr, cb, now)
	if err != nil {
		return Result{}, c.settle(ctx, ErrInvalidCallback, provider, err)
	}
	return res, nil
}

// response is the query of the callback, each parameter at most once.
type response struct {
	state, code, issuer, failure  string
	hasCode, hasIssuer, hasFailed bool
}

func (c *Client) complete(ctx context.Context, flows store.FlowStore, pr ProviderResolver, cb Callback, now time.Time) (Result, string, error) {
	in, err := readResponse(cb.Request)
	if err != nil {
		return Result{}, "", err
	}
	if !store.ValidFlowID(in.state) {
		return Result{}, "", refuse(audit.ReasonInput, "state")
	}
	cookie, err := c.own(cb.Request, in.state)
	if err != nil {
		return Result{}, "", err
	}

	payload, err := take(ctx, flows, in.state, flowKind, now)
	if err != nil {
		return Result{}, "", err
	}
	f, err := decodeFlow(payload)
	if err != nil {
		return Result{}, "", infra("read the flow", err)
	}
	p, err := c.answering(ctx, pr, f, cb)
	if err != nil {
		return Result{}, f.Provider, err
	}
	meta, err := c.believe(ctx, p, in, now)
	if err != nil {
		return Result{}, p.ID, err
	}

	purpose, _ := purposeOf(f.Purpose) // known, by decodeFlow
	res := Result{
		Purpose: purpose, Subject: f.Subject, Session: f.Session, ReturnTo: f.ReturnTo, AppData: f.AppData,
		Clear: c.cfg.Cookie.clear(cookie), state: in.state,
	}
	switch {
	case in.hasFailed && !in.hasCode:
		return Result{}, p.ID, &ProviderError{
			Code: errorCode(in.failure), Purpose: purpose, AppData: f.AppData, Clear: res.Clear,
		}
	case in.hasFailed || in.code == "":
		return Result{}, p.ID, refuse(audit.ReasonInput, "code or error")
	}

	err = c.prove(ctx, p, meta, f, in, now, &res)
	if err != nil {
		return Result{}, p.ID, err
	}
	if err = audit.Record(ctx, c.cfg.Audit, audit.FederationVerified{Provider: p.ID, Purpose: f.Purpose}); err != nil {
		return Result{}, p.ID, passed("record the sign-in", err)
	}
	return res, p.ID, nil
}

// readResponse reads the query of a GET. A form_post answer is refused: a
// SameSite=Lax cookie does not come back with it. A query that does not parse is
// refused whole, because net/url drops the broken pair in silence, and a wrong
// iss would then read as a missing one.
func readResponse(r *http.Request) (response, error) {
	if r == nil || r.URL == nil || r.Method != http.MethodGet {
		return response{}, refuse(audit.ReasonInput, "request")
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return response{}, refuse(audit.ReasonInput, "query")
	}
	for _, name := range []string{"state", "code", "error", "iss"} {
		if len(query[name]) > 1 {
			return response{}, refuse(audit.ReasonInput, "repeated parameter")
		}
	}
	return response{
		state: query.Get("state"), code: query.Get("code"), issuer: query.Get("iss"), failure: query.Get("error"),
		hasCode: query.Has("code"), hasIssuer: query.Has("iss"), hasFailed: query.Has("error"),
	}, nil
}

// own returns the name of the cookie that proves this browser began the flow. It
// is a computation: nothing is read or spent before it holds.
func (c *Client) own(r *http.Request, state string) (string, error) {
	if !c.cfg.Cookie.serves(r.Host) {
		return "", refuse(audit.ReasonBinding, "loopback cookie for another host")
	}
	cookie, ok := c.cfg.Cookie.bound(r, state)
	if !ok {
		return "", refuse(audit.ReasonBinding, "browser")
	}
	return cookie, nil
}

// take spends one record of kind and returns its payload.
func take(ctx context.Context, flows store.FlowStore, id, kind string, now time.Time) ([]byte, error) {
	taken, err := flows.Take(ctx, id, kind, now)
	if verdicts.Is(err, store.ErrNotFound) {
		return nil, refuse(audit.ReasonFlow, "no live flow")
	}
	if err == nil {
		err = judgeRecord(taken, kind, now)
	}
	if err != nil {
		return nil, infra("take the flow", err)
	}
	return taken.Payload, nil
}

// answering returns the provider the flow was begun with, never one the request
// names, if the answer came to its route and nothing about it changed.
func (c *Client) answering(ctx context.Context, pr ProviderResolver, f flow, cb Callback) (Provider, error) {
	p, err := resolve(ctx, pr, f.Provider)
	if err != nil {
		return Provider{}, err
	}
	// RFC 9700 section 4.4.2.2. On a shared URI the route may not say.
	if cb.Route != p.ID && (!p.SharedRedirect || cb.Route != "") {
		return Provider{}, refuse(audit.ReasonFlow, "route")
	}
	settings, err := p.digest()
	if err != nil {
		return Provider{}, infra("read the flow", err)
	}
	if subtle.ConstantTimeCompare([]byte(settings), []byte(f.Digest)) != 1 {
		return Provider{}, refuse(audit.ReasonFlow, "provider changed")
	}
	if f.Purpose == purposeLink && (cb.Subject != f.Subject || cb.Session != f.Session) {
		return Provider{}, refuse(audit.ReasonSubject, "link")
	}
	if p.Protocol == OIDC && !store.ValidFlowID(f.Nonce) {
		return Provider{}, infra("read the flow", errFlowRecord)
	}
	return p, nil
}

// believe compares the iss of the response (RFC 9207 section 2.4) before
// anything else in it is believed, and returns the metadata of the provider.
func (c *Client) believe(ctx context.Context, p Provider, in response, now time.Time) (metadata, error) {
	if in.hasIssuer && !p.issues(in.issuer) {
		return metadata{}, refuse(audit.ReasonProvider, "response issuer")
	}
	if !in.hasIssuer && (p.ResponseIssuer == ResponseIssuerRequired || (p.SharedRedirect && !p.SharedRedirectWithoutIssuer)) {
		return metadata{}, refuse(audit.ReasonProvider, "no response issuer")
	}
	if p.Protocol == OAuth2 {
		return metadata{}, nil
	}
	meta, err := c.metadata(ctx, p, now)
	if err != nil {
		return metadata{}, err
	}
	if !in.hasIssuer && meta.advertisesIssuer {
		return metadata{}, refuse(audit.ReasonProvider, "no response issuer")
	}
	return meta, nil
}

// issues reports whether iss, in a response, is the issuer of p. An alias is a
// spelling of the ID token only.
func (p Provider) issues(iss string) bool {
	if p.IssuerRule == TenantTemplate {
		_, ok := tenantIn(p.Issuer, iss)
		return ok
	}
	return iss == p.Issuer
}

// prove exchanges the code and fills res with what the provider proved.
func (c *Client) prove(ctx context.Context, p Provider, meta metadata, f flow, in response, now time.Time, res *Result) error {
	got, err := c.exchange(ctx, p, meta, f, in.code, now)
	if err != nil {
		return err
	}
	if p.Protocol == OAuth2 {
		if res.Verified, err = c.account(ctx, p, got.access); err != nil {
			return err
		}
	} else {
		if got.id == "" {
			return refuse(audit.ReasonClaims, "no ID token")
		}
		payload, err := c.signed(ctx, p, meta, got.id, now)
		if err != nil {
			return err
		}
		id, err := c.judge(p, f, in.issuer, payload, now)
		if err != nil {
			return err
		}
		res.Verified = facts(p, id)
	}
	if p.ReturnTokens {
		res.Tokens = &Tokens{
			Access: keyring.NewSecret(got.access), Refresh: keyring.NewSecret(got.refresh), IDToken: keyring.NewSecret(got.id),
			AccessExpiresAt: got.accessExpiry, RefreshExpiresAt: got.refreshExpiry,
		}
	}
	return nil
}

// errorCode keeps an OAuth error code that is safe to show and to compare.
func errorCode(s string) string {
	const longest = 64
	if s == "" || len(s) > longest || strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && r != '_' }) {
		return "invalid_error"
	}
	return s
}
