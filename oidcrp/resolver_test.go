package oidcrp_test

import (
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

func TestStatic_Refusals(t *testing.T) {
	t.Parallel()
	at := func(id, uri string, shared bool) oidcrp.Provider {
		p := generic(t)
		p.ID, p.RedirectURI = id, uri
		if shared {
			chosen(&p)
			p.SharedRedirect = true
		}
		return p
	}
	const other = "https://app.example.test/callback/other"
	for name, tc := range map[string]struct {
		given []oidcrp.Provider
		ok    bool
	}{
		"none":                    {nil, true},
		"two of their own":        {[]oidcrp.Provider{at("a", callbackURI, false), at("b", other, false)}, true},
		"both shared":             {[]oidcrp.Provider{at("a", callbackURI, true), at("b", callbackURI, true)}, true},
		"other query":             {[]oidcrp.Provider{at("a", callbackURI+"?p=a", false), at("b", callbackURI+"?p=b", false)}, true},
		"other scheme":            {[]oidcrp.Provider{at("a", "http://localhost/cb", false), at("b", "https://localhost/cb", false)}, true},
		"other case of the path":  {[]oidcrp.Provider{at("a", callbackURI, false), at("b", "https://app.example.test/Callback/idp", false)}, true},
		"an invalid entry":        {[]oidcrp.Provider{at("a", callbackURI, false), {ID: "b"}}, false},
		"a duplicate id":          {[]oidcrp.Provider{at("a", callbackURI, false), at("a", other, false)}, false},
		"one URI, neither shared": {[]oidcrp.Provider{at("a", callbackURI, false), at("b", callbackURI, false)}, false},
		"one URI, first shared":   {[]oidcrp.Provider{at("a", callbackURI, true), at("b", callbackURI, false)}, false},
		"one URI, second shared":  {[]oidcrp.Provider{at("a", callbackURI, false), at("b", callbackURI, true)}, false},
		"one URI in two spellings": {[]oidcrp.Provider{
			at("a", callbackURI, false), at("b", "HTTPS://App.Example.Test:443/callback/idp", false)}, false},
		"port 80 written out": {[]oidcrp.Provider{at("a", "http://localhost/cb", false), at("b", "http://localhost:80/cb", false)}, false},
		"the root path":       {[]oidcrp.Provider{at("a", "https://app.example.test", false), at("b", "https://app.example.test/", false)}, false},
	} {
		if _, err := oidcrp.Static(tc.given...); (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want accepted %v", name, err, tc.ok)
		}
	}

	given := []oidcrp.Provider{at("a", callbackURI, false)}
	pr, err := oidcrp.Static(given...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pr.Resolve(t.Context(), "b"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unknown id: %v, want ErrNotFound", err)
	}
	given[0].Algorithms[0] = "none"
	first, err := pr.Resolve(t.Context(), "a")
	if err != nil || first.Algorithms[0] != "RS256" {
		t.Errorf("the caller's slice is shared: %v, %v", first.Algorithms, err)
	}
	first.Algorithms[0] = "none"
	if second, err := pr.Resolve(t.Context(), "a"); err != nil || second.Algorithms[0] != "RS256" {
		t.Errorf("two answers share a slice: %v, %v", second.Algorithms, err)
	}
}
