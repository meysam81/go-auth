package oidcrp_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// exampleClient is a Client and one plain OAuth 2.0 provider, which Begin needs no
// network for.
func exampleClient() (*oidcrp.Client, oidcrp.ProviderResolver, error) {
	outbound, err := httpx.New(httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20})
	if err != nil {
		return nil, nil, err
	}
	rp, err := oidcrp.New(oidcrp.Config{
		HTTP: outbound, Audit: audit.Discard(), Cookie: oidcrp.HostCookie(),
		FlowTTL: 10 * time.Minute, HandoffTTL: time.Minute, MetadataTTL: time.Hour, ClockSkew: time.Minute,
	})
	if err != nil {
		return nil, nil, err
	}
	const at = "https://forge.example.test"
	providers, err := oidcrp.Static(oidcrp.Provider{
		ID: "forge", Source: oidcrp.Configured, Protocol: oidcrp.OAuth2, Issuer: at, IssuerRule: oidcrp.ExactIssuer,
		ClientID: "client", ClientSecret: keyring.NewSecret(keyFromTheEnvironment()), ClientAuth: oidcrp.ClientSecretPost,
		RedirectURI: "https://app.example.test/callback/forge", Scopes: []string{"user:email"},
		Endpoints: oidcrp.Endpoints{
			Authorization: at + "/authorize", Token: at + "/token", User: at + "/user", Emails: at + "/emails",
		},
		EmailProof: oidcrp.PrimaryVerifiedEmail, Authority: oidcrp.NoDomainAuthority, ResponseIssuer: oidcrp.ResponseIssuerRequired,
	})
	return rp, providers, err
}

func keyFromTheEnvironment() string { return strings.Repeat("x", 32) }

func ExampleClient_Begin() {
	rp, providers, setup := exampleClient()
	if setup != nil {
		fmt.Println(setup)
		return
	}
	flows := flowtest.NewMemoryStore() // the application's own store.FlowStore

	// Behind the application's origin guard, on a POST.
	signIn := func(w http.ResponseWriter, r *http.Request) {
		begun, err := rp.Begin(r.Context(), flows, providers, oidcrp.BeginRequest{
			ProviderID: "forge", Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn, ReturnTo: "/inbox",
		}, time.Now())
		switch {
		case errors.Is(err, oidcrp.ErrRefused):
			http.Error(w, "this sign-in is not possible", http.StatusBadRequest)
		case err != nil:
			http.Error(w, "try again later", http.StatusBadGateway)
		default:
			http.SetCookie(w, begun.Binding)
			http.Redirect(w, r, begun.RedirectURL, http.StatusSeeOther)
		}
	}

	w := httptest.NewRecorder()
	signIn(w, httptest.NewRequest(http.MethodPost, "https://app.example.test/sign-in/forge", http.NoBody))
	to, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(w.Code, to.Host+to.Path, to.Query().Get("scope"), to.Query().Get("code_challenge_method"))
	fmt.Println(strings.HasPrefix(w.Header().Get("Set-Cookie"), "__Host-oidcrp-"))
	// Output:
	// 303 forge.example.test/authorize user:email S256
	// true
}

func ExampleClient_Complete() {
	rp, providers, setup := exampleClient()
	if setup != nil {
		fmt.Println(setup)
		return
	}
	flows := flowtest.NewMemoryStore()

	callback := func(w http.ResponseWriter, r *http.Request) {
		cb := oidcrp.Callback{Request: r, Route: r.PathValue("provider")}
		// cb.Subject and cb.Session come from the session of the request, if it has
		// one that the application verified.
		res, err := rp.Complete(r.Context(), flows, providers, cb, time.Now())
		var denied *oidcrp.ProviderError
		switch {
		case errors.As(err, &denied):
			http.SetCookie(w, denied.Clear)
			http.Redirect(w, r, "/sign-in?reason="+denied.Code, http.StatusSeeOther)
		case errors.Is(err, oidcrp.ErrInvalidCallback):
			http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		case err != nil:
			http.Error(w, "try again later", http.StatusBadGateway)
		default:
			// The account is found by provider id, issuer and subject, never by an
			// address. The callback sets no session: it hands the outcome over.
			payload := []byte(res.Verified.ProviderID + " " + res.Verified.Issuer + " " + res.Verified.Subject)
			code, err := rp.Handoff(r.Context(), flows, res, payload, time.Now())
			if err != nil {
				http.Error(w, "try again later", http.StatusBadGateway)
				return
			}
			http.Redirect(w, r, res.ReturnTo+"#code="+code.Reveal(), http.StatusSeeOther)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback/{provider}", callback)

	// A callback without the cookie of a flow is refused.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://app.example.test/callback/forge?state=x&code=y", http.NoBody))
	fmt.Println(w.Code, w.Header().Get("Location"))
	// Output: 303 /sign-in
}

func ExampleClient_Handoff() {
	rp, _, setup := exampleClient()
	if setup != nil {
		fmt.Println(setup)
		return
	}
	flows := flowtest.NewMemoryStore()

	// Behind the application's origin guard: the page posts the code it found in the
	// fragment, and the browser sends the cookie of its flow.
	redeem := func(w http.ResponseWriter, r *http.Request) {
		payload, clear, err := rp.Redeem(r.Context(), flows, keyring.NewSecret(r.PostFormValue("code")), r, time.Now()) //nolint:gocritic,revive // the name says what is done with it
		switch {
		case errors.Is(err, oidcrp.ErrInvalidCallback):
			http.Error(w, "sign in again", http.StatusUnauthorized)
		case err != nil:
			http.Error(w, "try again later", http.StatusBadGateway)
		default:
			http.SetCookie(w, clear)
			fmt.Fprintf(w, "admission is decided for %s", payload) //nolint:errcheck,gosec // an example
		}
	}
	w := httptest.NewRecorder()
	redeem(w, httptest.NewRequest(http.MethodPost, "https://app.example.test/redeem", http.NoBody))
	fmt.Println(w.Code)

	// A Result that Complete did not return is refused.
	_, err := rp.Handoff(httptest.NewRequest(http.MethodGet, "/", http.NoBody).Context(), flows, oidcrp.Result{}, nil, time.Now())
	fmt.Println(errors.Is(err, oidcrp.ErrInvalidCallback))
	// Output:
	// 401
	// true
}

func ExampleStatic() {
	corp := oidcrp.GenericOIDC("https://login.example.test")
	corp.ID, corp.Source, corp.ClientID = "corp", oidcrp.Configured, "client"
	corp.ClientSecret = keyring.NewSecret(keyFromTheEnvironment())
	corp.RedirectURI = "https://app.example.test/callback/corp"
	_, err := oidcrp.Static(corp)
	fmt.Println(err)

	corp.Algorithms = append(corp.Algorithms, "none")
	_, err = oidcrp.Static(corp)
	fmt.Println(err)
	// Output:
	// <nil>
	// oidcrp: invalid provider: Algorithms[3] is not an asymmetric signature algorithm
}

func ExampleSafeReturnPath() {
	for _, path := range []string{"/inbox?page=2", "//evil.example.test", `/\evil.example.test`, "https://evil.example.test"} {
		fmt.Println(oidcrp.SafeReturnPath(path))
	}
	// Output:
	// true
	// false
	// false
	// false
}
