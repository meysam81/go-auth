package oidcrp

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// The sentinels. An error that matches none of them is an infrastructure
// failure: no answer about the person or the request. Such an error matches no
// sentinel of another package either, whatever a store or a resolver returned, but
// for audit.ErrNotRecorded, and for [httpx.ErrBlockedAddress] when the address of a
// provider is refused, which serves logs and the choice whether to retry.
var (
	// ErrRefused answers a Begin the rules forbid.
	ErrRefused = verdicts.Register(errors.New("oidcrp: refused"))
	// ErrInvalidCallback answers every failed callback and hand-off.
	ErrInvalidCallback = verdicts.Register(errors.New("oidcrp: invalid callback"))
	// ErrNoEndSession answers a LogoutURL for a provider without the endpoint.
	ErrNoEndSession = verdicts.Register(errors.New("oidcrp: no end-session endpoint"))
)

// ProviderError matches [ErrInvalidCallback]: the provider returned an error to
// a bound, unspent flow.
type ProviderError struct {
	Code    string // the OAuth error code if it is 1 to 64 of a to z and _, else "invalid_error"
	Purpose Purpose
	AppData []byte
	Clear   *http.Cookie
}

// Error names the code. It never holds the provider's description.
func (e *ProviderError) Error() string {
	return ErrInvalidCallback.Error() + ": the provider answered " + e.Code
}

// Is reports whether target is ErrInvalidCallback.
func (e *ProviderError) Is(target error) bool { return target == ErrInvalidCallback }

// refusal is a check that said no. Its step is fixed words, at most with a
// count, never a part of what was refused. It matches no sentinel until settle gives it one.
type refusal struct {
	reason audit.Reason
	step   string
}

func refuse(reason audit.Reason, step string) error { return &refusal{reason: reason, step: step} }

func (r *refusal) Error() string { return "oidcrp: " + r.step }

// failure is a refusal as a caller sees it: it matches its sentinel and carries
// the step for logs only.
type failure struct {
	sentinel error
	step     string
}

func fail(sentinel error, step string) error { return &failure{sentinel: sentinel, step: step} }

func (f *failure) Error() string { return f.sentinel.Error() + ": " + f.step }

// Is reports whether target is the sentinel.
func (f *failure) Is(target error) bool { return target == f.sentinel }

// infra reports a store, a resolver or a rule that failed at step. It is no answer
// about the request, so a cause that carries a sentinel of any package is kept as
// text only.
func infra(step string, cause error) error { return passed(step, verdicts.Outage(cause)) }

// passed reports a failure at step whose cause already says no more than it may:
// audit.Record leaves audit.ErrNotRecorded in it and nothing else, and
// [httpx.Client.Do] at most httpx.ErrBlockedAddress, which serves logs and the choice
// whether to retry. A cause whose As method hands out a [*ProviderError] is kept as
// text only as well: it matches no sentinel, and settle and the caller would both read
// the answer of a provider in it.
func passed(step string, cause error) error {
	if _, ok := errors.AsType[*ProviderError](cause); ok {
		cause = errors.New(fmt.Sprint(cause))
	}
	return fmt.Errorf("oidcrp: %s: %w", step, cause)
}

// settle is the one way out of Begin, Complete and Redeem for an error: a
// refusal gets its sentinel and its event, anything else passes as it is.
// provider is empty until the resolver or the flow record named it.
func (c *Client) settle(ctx context.Context, sentinel error, provider string, err error) error {
	var (
		no     *refusal
		denied *ProviderError
		out    error
		reason audit.Reason
	)
	switch {
	case errors.As(err, &denied):
		out, reason = denied, audit.ReasonProvider
	case errors.As(err, &no):
		out, reason = fail(sentinel, no.step), no.reason
	default:
		return err
	}
	return errors.Join(out, audit.Record(ctx, c.cfg.Audit, audit.FederationRefused{Provider: provider, Reason: reason}))
}
