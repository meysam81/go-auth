package oidcrp

import (
	"context"
	"errors"
	"slices"

	"github.com/meysam81/go-auth/v2/store"
)

// ProviderResolver answers per request from configuration or a row.
type ProviderResolver interface {
	// Resolve returns store.ErrNotFound for an unknown id.
	Resolve(ctx context.Context, id string) (Provider, error)
}

type static map[string]Provider

// Static serves a fixed list; it validates every entry, refuses a duplicate id
// and refuses two providers with one RedirectURI unless both set SharedRedirect.
// A resolver that reads rows is itself responsible for giving each provider its
// own URI.
//
// Two spellings of one route are one URI: letter case of the scheme and the
// host, and a default port that is written out, make no difference.
func Static(providers ...Provider) (ProviderResolver, error) {
	byID := make(static, len(providers))
	shared := make(map[string]bool, len(providers))
	for i := range providers {
		p := providers[i]
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if _, held := byID[p.ID]; held {
			return nil, errors.New("oidcrp: two providers have one ID")
		}
		u, _ := returnAddress(p.RedirectURI) // valid, by Validate
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		route := u.Scheme + "://" + authority(u) + path + "?" + u.RawQuery
		if both, held := shared[route]; held && (!both || !p.SharedRedirect) {
			return nil, errors.New("oidcrp: two providers have one RedirectURI and not both set SharedRedirect")
		}
		shared[route] = p.SharedRedirect
		byID[p.ID] = p.clone()
	}
	return byID, nil
}

// Resolve implements [ProviderResolver].
func (s static) Resolve(_ context.Context, id string) (Provider, error) {
	p, ok := s[id]
	if !ok {
		return Provider{}, store.ErrNotFound
	}
	return p.clone(), nil
}

// clone copies the slices, so that no caller can edit what another one reads.
func (p Provider) clone() Provider {
	for _, list := range []*[]string{
		&p.IssuerAliases, &p.Scopes, &p.Algorithms, &p.ProviderDomains,
		&p.ConsumerDomains, &p.RefusedTenants, &p.GrantErrors, &p.Claims,
	} {
		*list = slices.Clone(*list)
	}
	return p
}
