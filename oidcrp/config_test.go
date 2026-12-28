package oidcrp_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

func TestNew_Bounds(t *testing.T) {
	t.Parallel()
	valid := config(&httpx.Client{}, audit.Discard())
	try := func(name string, ok bool, edit func(*oidcrp.Config)) {
		cfg := valid
		edit(&cfg)
		if c, err := oidcrp.New(cfg); (err == nil) != ok || (c != nil) != ok {
			t.Errorf("%s: client %v, error %v; want accepted %v", name, c != nil, err, ok)
		}
	}
	try("valid", true, func(*oidcrp.Config) {})
	try("no HTTP", false, func(c *oidcrp.Config) { c.HTTP = nil })
	try("no Audit", false, func(c *oidcrp.Config) { c.Audit = nil })
	try("a nil Logger with a type", false, func(c *oidcrp.Config) { var r *recorder; c.Audit = r })
	try("no Cookie", false, func(c *oidcrp.Config) { c.Cookie = oidcrp.CookieMode{} })
	for name, tc := range map[string]struct {
		field    func(*oidcrp.Config) *time.Duration
		min, max time.Duration
	}{
		"FlowTTL":     {func(c *oidcrp.Config) *time.Duration { return &c.FlowTTL }, time.Minute, 15 * time.Minute},
		"HandoffTTL":  {func(c *oidcrp.Config) *time.Duration { return &c.HandoffTTL }, 10 * time.Second, 2 * time.Minute},
		"MetadataTTL": {func(c *oidcrp.Config) *time.Duration { return &c.MetadataTTL }, time.Minute, 24 * time.Hour},
		"ClockSkew":   {func(c *oidcrp.Config) *time.Duration { return &c.ClockSkew }, time.Second, 5 * time.Minute},
	} {
		for d, ok := range map[time.Duration]bool{
			tc.min: true, tc.max: true, tc.min - 1: false, tc.max + 1: false, 0: false, -tc.min: false,
		} {
			try(name+" "+d.String(), ok, func(c *oidcrp.Config) { *tc.field(c) = d })
		}
	}
}

// methods calls every method of c with honest arguments and this now.
func methods(t *testing.T, c *oidcrp.Client, flows *spyStore, pr oidcrp.ProviderResolver, now time.Time) map[string]error {
	t.Helper()
	out := map[string]error{}
	req := oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}
	_, out["Begin"] = c.Begin(t.Context(), flows, pr, req, now)
	_, out["Complete"] = c.Complete(t.Context(), flows, pr, oidcrp.Callback{Request: back(t, "state="+random(t)+"&code=c")}, now)
	_, out["Handoff"] = c.Handoff(t.Context(), flows, oidcrp.Result{}, nil, now)
	_, _, out["Redeem"] = c.Redeem(t.Context(), flows, keyring.NewSecret(random(t)+"."+random(t)), back(t, ""), now)
	_, out["LogoutURL"] = c.LogoutURL(t.Context(), generic(t), keyring.Secret{}, callbackURI, now)
	return out
}

func TestClient_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]*oidcrp.Client{"nil": nil, "zero": {}} {
		flows, pr := &spyStore{next: flowtest.NewMemoryStore()}, &catalog{held: map[string]oidcrp.Provider{providerID: generic(t)}}
		for method, err := range methods(t, c, flows, pr, start) {
			if err == nil {
				t.Errorf("%s client: %s returned no error", name, method)
			}
			(&core{log: &recorder{}}).broken(t, oidcrp.Result{}, err)
		}
		if flows.calls()+pr.calls != 0 {
			t.Errorf("%s client: %d store and %d resolver calls", name, flows.calls(), pr.calls)
		}
	}
}

// Every flow and every ID token is unexpired against the zero instant.
func TestZeroNow_Refused(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	for method, err := range methods(t, w.client, w.flows, w.catalog, time.Time{}) {
		if err == nil {
			t.Errorf("%s accepted a zero now", method)
		}
		w.broken(t, oidcrp.Result{}, err)
	}
	if n := w.flows.calls() + w.catalog.calls + w.seen("/.well-known/openid-configuration"); n != 0 {
		t.Errorf("%d calls of the store, the resolver or the provider", n)
	}
}
