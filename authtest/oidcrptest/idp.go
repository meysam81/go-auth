package oidcrptest

import (
	"crypto/rand"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// Profile selects which provider's shape the mock speaks; the zero value fails the test.
type Profile uint8

// The profiles.
const (
	ProfileUnset Profile = iota
	GenericOIDC
	GoogleProfile
	MicrosoftProfile
	GitHubProfile
)

const (
	basicAuth = "client_secret_basic"
	postAuth  = "client_secret_post"
	bodyCap   = 1 << 20
)

// Request is one request the mock received.
type Request struct {
	Method, Path string
	Form         url.Values
	BasicAuth    bool
}

// listener is the one TLS server of an IdP and its peers.
type listener struct {
	server *httptest.Server
	client *httpx.Client

	mu     sync.Mutex
	routes map[string]http.HandlerFunc
	keys   int // how many were made
}

// IdP is a TLS server on loopback; it stops with the test.
type IdP struct { //nolint:revive,staticcheck // the usual spelling of the term
	t       *testing.T
	on      *listener
	profile Profile

	base     string // the address below which this issuer answers
	issuer   string // with {tenantid} for MicrosoftProfile
	clientID string
	proof    keyring.Secret // of the client

	mu        sync.Mutex
	now       func() time.Time
	attack    Attack
	armed     map[Fetch]Attack
	account   *Identity
	signing   key
	second    key // published too; it signs when no key has an id
	sealing   key // published with use enc
	redirects []string
	methods   []string
	overrides map[string]string
	codes     map[string]*grant
	accesses  map[string]*grant
	requests  []Request

	omitIssuer, omitEndSession, omitKeyID bool
}

// NewIdP starts a provider. The test it is given owns it and every peer of it.
func NewIdP(t *testing.T, p Profile) *IdP { //nolint:revive,staticcheck // the usual spelling of the term
	t.Helper()
	on := &listener{routes: map[string]http.HandlerFunc{}}
	on.server = httptest.NewUnstartedServer(on)
	on.server.Config.ErrorLog = log.New(io.Discard, "", 0) // a client that hangs up on an oversized answer
	on.server.StartTLS()
	t.Cleanup(on.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(on.server.Certificate())
	client, err := httpx.NewPinned(httpx.PinnedConfig{
		Config:  httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: bodyCap, RootCAs: roots},
		Address: on.server.Listener.Addr().String(),
	})
	if err != nil {
		t.Fatalf("oidcrptest: %v", err)
	}
	on.client = client
	return on.open(t, on.server.URL, "", p)
}

// ServeHTTP hands a request to the issuer that has the path.
func (l *listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	serve := l.routes[r.URL.Path]
	l.mu.Unlock()
	if serve == nil {
		http.NotFound(w, r)
		return
	}
	serve(w, r)
}

func (l *listener) open(t *testing.T, base, slash string, p Profile) *IdP {
	t.Helper()
	i := &IdP{
		t: t, on: l, profile: p, base: base, issuer: base + slash,
		clientID: "client-" + rand.Text(), proof: keyring.NewSecret(rand.Text()),
		now: time.Now, armed: map[Fetch]Attack{}, methods: []string{basicAuth, postAuth},
		overrides: map[string]string{}, codes: map[string]*grant{}, accesses: map[string]*grant{},
		signing: l.newKey(), second: l.newKey(), sealing: l.newKey(),
	}
	switch p {
	case GenericOIDC, GoogleProfile:
	case MicrosoftProfile:
		i.issuer = base + "/{tenantid}/v2.0"
	case GitHubProfile:
		i.issuer = base + "/login/oauth"
	default:
		t.Fatalf("oidcrptest: profile %d names no provider", p)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for path, serve := range i.handlers() {
		at := strings.TrimPrefix(base, l.server.URL) + path
		if l.routes[at] != nil {
			t.Fatalf("oidcrptest: %s already answers", at)
		}
		l.routes[at] = serve
	}
	return i
}

// Peer returns a further issuer on the same listener, at the issuer URL of i plus
// "/" plus path, with its own keys, client, codes, identity, attack and requests.
// A path ending in "/" gives an issuer ending in "/".
func (i *IdP) Peer(path string, p Profile) *IdP {
	i.t.Helper()
	name, slashed := strings.CutSuffix(path, "/")
	slash := ""
	if slashed {
		slash = "/"
	}
	return i.on.open(i.t, i.base+"/"+name, slash, p)
}

// Provider is the preset pointed at this issuer: Source Configured, the client id
// and secret filled in, redirectURI registered with the mock.
func (i *IdP) Provider(id, redirectURI string) oidcrp.Provider {
	i.mu.Lock()
	i.redirects = append(i.redirects, redirectURI)
	i.mu.Unlock()

	var p oidcrp.Provider
	switch i.profile {
	case GoogleProfile:
		p = oidcrp.Google()
		p.Issuer, p.IssuerAliases = i.issuer, []string{strings.TrimPrefix(i.issuer, "https://")}
	case MicrosoftProfile:
		p = oidcrp.Microsoft()
		p.Issuer, p.DiscoveryURL = i.issuer, i.base+discoveryPath(MicrosoftProfile)
	case GitHubProfile:
		p = oidcrp.Provider{
			Protocol: oidcrp.OAuth2, Issuer: i.issuer, IssuerRule: oidcrp.ExactIssuer,
			ClientAuth: oidcrp.ClientSecretPost, Scopes: []string{"user:email"},
			Endpoints: oidcrp.Endpoints{
				Authorization: i.base + authorizePath(GitHubProfile), Token: i.base + tokenPath(GitHubProfile),
				User: i.base + userPath, Emails: i.base + emailsPath + "?per_page=100",
			},
			EmailProof: oidcrp.PrimaryVerifiedEmail, Authority: oidcrp.NoDomainAuthority,
			ResponseIssuer: oidcrp.ResponseIssuerRequired, GrantErrors: []string{badVerificationCode},
			Claims: []string{"login", "name", "avatar_url"},
		}
	default:
		p = oidcrp.GenericOIDC(i.issuer)
	}
	p.ID, p.Source, p.RedirectURI = id, oidcrp.Configured, redirectURI
	p.ClientID, p.ClientSecret = i.clientID, i.proof
	return p
}

// Client is pinned to the listener, so it reaches every peer. Its body cap is
// 1 MiB.
func (i *IdP) Client() *httpx.Client { return i.on.client }

// set changes a setting of the mock.
func (i *IdP) set(change func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	change()
}

// OmitResponseIssuer makes the mock neither send iss nor advertise it.
func (i *IdP) OmitResponseIssuer() { i.set(func() { i.omitIssuer = true }) }

// OmitEndSession leaves the end-session endpoint out of discovery.
func (i *IdP) OmitEndSession() { i.set(func() { i.omitEndSession = true }) }

// OmitKeyID makes tokens and keys carry no kid. The second published key then
// signs, so a relying party that tries only the first one fails. Under [SharedKeyID]
// all 128 keys then fit the token, none has an id, and the key published 127 times
// signs, not the last.
func (i *IdP) OmitKeyID() { i.set(func() { i.omitKeyID = true }) }

// SetDiscovery overrides one discovery member.
func (i *IdP) SetDiscovery(member, value string) { i.set(func() { i.overrides[member] = value }) }

// SetTokenAuthMethods sets how a client may authenticate, and what discovery
// says about it.
func (i *IdP) SetTokenAuthMethods(methods ...string) {
	i.set(func() { i.methods = slices.Clone(methods) })
}

// SetNow sets the mock's clock; the default is time.Now.
func (i *IdP) SetNow(now func() time.Time) { i.set(func() { i.now = now }) }

// SignIn sets the account that is signed in. Without one the authorization
// endpoint refuses.
func (i *IdP) SignIn(id Identity) { i.set(func() { i.account = &id }) }

// Requests returns what the mock received, the oldest first, the visits of
// Authorize included.
func (i *IdP) Requests() []Request {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.Clone(i.requests)
}
