package webauthn_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

func withOrigin(o string) webauthntest.Tamper {
	return func(c *webauthntest.Ceremony) { c.Origin = o }
}

// untouched puts a store that fails the test on every call in place of the
// credential and the handle store.
func (r *trial) untouched(t *testing.T) { r.creds, r.handles = untouchable{t}, untouchable{t} }

// RFC 6454 section 6.2, CWE-346: a client data origin that go-webauthn folds onto
// a configured one (it ignores letter case, a default port, a path, a query, a
// fragment and user information) is not the configured one.
func TestFinish_OriginComparedExactly(t *testing.T) {
	t.Parallel()
	folded := []struct{ name, origin string }{
		{"trailing slash", origin + "/"},
		{"path", origin + "/path"},
		{"query", origin + "?q"},
		{"fragment", origin + "#f"},
		{"user information", strings.Replace(origin, "://", "://u@", 1)},
		{"default port", origin + ":443"},
		{"upper-case scheme", strings.Replace(origin, "https", "HTTPS", 1)},
		{"one upper-case letter in the host", strings.Replace(origin, "app", "aPp", 1)},
		{"all upper case", strings.ToUpper(origin)},
	}
	for _, kind := range allKinds {
		for _, tc := range folded {
			t.Run(name(kind)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				r.begin(t)
				r.answer(t, withOrigin(tc.origin))
				r.untouched(t)
				requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonClaims})
				r.requireSpent(t)
			})
		}
		t.Run(name(kind)+"/two configured", func(t *testing.T) {
			t.Parallel()
			const second = "https://example.test:8443"
			for o, ok := range map[string]bool{origin: true, second: true, second + "/": false, "": false} {
				r := newTrial(t, kind, nil)
				rp, err := webauthn.New(webauthn.Config{
					RPID: rpID, RPName: "Example", Origins: []string{origin, second}, Audit: r.h.log, Now: r.h.clock.Now,
				})
				if err != nil {
					t.Fatal(err)
				}
				r.h.rp = rp
				err = r.run(t, withOrigin(o))
				if ok && err != nil {
					t.Errorf("origin %q: %v", o, err)
				}
				if !ok {
					requireOnly(t, err, webauthn.ErrInvalidCredentials)
				}
			}
		})
	}
}

// The origin is judged before anything else in the response is: a registration
// that is wrong in its origin and in its attestation is refused for the origin.
func TestRegister_OriginJudgedBeforeAttestation(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindRegistration, nil)
	r.begin(t)
	r.answer(t, withOrigin(origin+"/"), attestation("made-up", map[string]any{}))
	requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
	r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonClaims})
}

// New keeps its own copy: a caller that changes the slice afterwards changes no
// decision.
func TestNew_CopiesOrigins(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindPasskey, nil)
	origins := []string{origin}
	rp, err := webauthn.New(webauthn.Config{RPID: rpID, RPName: "Example", Origins: origins, Audit: r.h.log, Now: r.h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	origins[0] = "https://evil.example"
	r.h.rp = rp
	requireOnly(t, r.run(t, withOrigin("https://evil.example")), webauthn.ErrInvalidCredentials)
	if err = r.run(t); err != nil {
		t.Errorf("the configured origin: %v", err)
	}
}

// A mistake in the configuration fails at start and not at every sign-in. The
// browser test measures what is relied on here.
func TestNew_RefusesOriginNoBrowserSends(t *testing.T) {
	t.Parallel()
	configure := func(rp, o string) error {
		_, err := webauthn.New(webauthn.Config{RPID: rp, RPName: "Example", Origins: []string{o}, Audit: audit.Discard()})
		return err
	}
	for _, tc := range []struct {
		rp, origin string
		ok         bool
	}{
		{rpID, "https://app.example.test:443", false},
		{"localhost", "http://localhost:80", false},
		{"localhost", "https://localhost:443", false},
		{rpID, "https://app.example.test:80", true},
		{"localhost", "http://localhost:443", true},
		{rpID, "https://app.example.test:4430", true},
		{rpID, "https://app.example.test:65535", true},
	} {
		err := configure(tc.rp, tc.origin)
		switch {
		case tc.ok && err != nil:
			t.Errorf("New with origin %q: %v", tc.origin, err)
		case !tc.ok && (err == nil || !strings.Contains(err.Error(), "default port")):
			t.Errorf("New with origin %q = %v, want an error that names the default port", tc.origin, err)
		}
	}

	const kept = "abcdefghijklmnopqrstuvwxyz0123456789" + `!"$&'()+,-.;=_~`
	for c := range 128 {
		o := fmt.Sprintf("https://a%cb.example.test", rune(c))
		if err := configure(rpID, o); (err == nil) != strings.ContainsRune(kept, rune(c)) {
			t.Errorf("New with origin %q = %v, want accepted %v", o, err, strings.ContainsRune(kept, rune(c)))
		}
	}
}
