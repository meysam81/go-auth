package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// providerID names the one provider of this program. It is in the callback's path and in every
// link, so it never changes.
const providerID = "example"

// idp is a stand-in for an OpenID provider, so that the program runs without one. It signs in
// one person without asking anything, and checks nothing that a provider must: no client, no
// secret, no PKCE, no single use of a code. An application has nothing like it. It registers at
// a real provider and gives its values to oidcrp.GenericOIDC or a preset.
type idp struct {
	issuer   string
	back     string // the one address it sends a browser to
	client   string
	identity identity
	cert     tls.Certificate
	key      *ecdsa.PrivateKey
	now      func() time.Time
}

// identity is who the stand-in signs in.
type identity struct {
	Subject, Address string
	Unproven         bool // it does not vouch for the address
}

const (
	idpKeyID    = "1"
	idpKeyPath  = "/keys"
	idpAuthor   = "/authorize"
	idpExchange = "/token"
)

// newIDP makes the key of the stand-in for one start of the program. It serves for the
// connection and for the tokens, which at a real provider are two. address is where it will
// listen, and part of its issuer: with another port every linked identity is another one.
func newIDP(address, origin string, now func() time.Time) (*idp, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "the stand-in provider of the complete example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), // by the clock of the machine, as TLS judges it
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &idp{
		issuer: "https://" + address, back: origin + callbackPath + providerID, client: "complete",
		identity: identity{Subject: "1", Address: "federated@example.test"},
		cert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, key: key, now: now,
	}, nil
}

// provider is what the application knows of it.
func (i *idp) provider() oidcrp.Provider {
	p := oidcrp.GenericOIDC(i.issuer)
	p.ID, p.Source, p.RedirectURI = providerID, oidcrp.Configured, i.back
	p.ClientID = i.client
	p.ClientSecret = keyring.NewSecret(rand.Text())
	return p
}

// outbound reaches the stand-in and nothing else: its address alone, with its certificate as
// the only root. A provider on the internet is reached with httpx.New, which refuses the
// addresses of private networks, and with the roots of the system.
func (i *idp) outbound() (*httpx.Client, error) {
	roots := x509.NewCertPool()
	roots.AddCert(i.cert.Leaf)
	return httpx.NewPinned(httpx.PinnedConfig{
		Config:  httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20, RootCAs: roots},
		Address: i.issuer[len("https://"):],
	})
}

type idpDiscovery struct {
	Issuer      string   `json:"issuer"`
	Authorize   string   `json:"authorization_endpoint"`
	Exchange    string   `json:"token_endpoint"`
	Keys        string   `json:"jwks_uri"`
	Responses   []string `json:"response_types_supported"`
	Subjects    []string `json:"subject_types_supported"`
	Algorithms  []string `json:"id_token_signing_alg_values_supported"`
	NamesIssuer bool     `json:"authorization_response_iss_parameter_supported"`
}

type idpKey struct {
	Type  string `json:"kty"`
	Curve string `json:"crv"`
	Use   string `json:"use"`
	Alg   string `json:"alg"`
	ID    string `json:"kid"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

type idpKeys struct {
	Keys []idpKey `json:"keys"`
}

type idpHeader struct {
	Alg string `json:"alg"`
	ID  string `json:"kid"`
}

type idpClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Expires  int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	Nonce    string `json:"nonce"`
	Address  string `json:"email"`
	Proven   bool   `json:"email_verified"`
}

type idpGrant struct {
	Access string `json:"access_token"`
	Kind   string `json:"token_type"`
	Signed string `json:"id_token"`
}

func (i *idp) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answerJSON(w, idpDiscovery{
			Issuer: i.issuer, Authorize: i.issuer + idpAuthor, Exchange: i.issuer + idpExchange, Keys: i.issuer + idpKeyPath,
			Responses: []string{"code"}, Subjects: []string{"public"}, Algorithms: []string{"ES256"}, NamesIssuer: true,
		})
	})
	mux.HandleFunc("GET "+idpKeyPath, func(w http.ResponseWriter, _ *http.Request) {
		point, err := i.key.PublicKey.Bytes() // 4, then x, then y
		if err != nil {
			http.Error(w, "no key", http.StatusInternalServerError)
			return
		}
		answerJSON(w, idpKeys{Keys: []idpKey{{
			Type: "EC", Curve: "P-256", Use: "sig", Alg: "ES256", ID: idpKeyID, X: encoded(point[1:33]), Y: encoded(point[33:]),
		}}})
	})
	mux.HandleFunc("GET "+idpAuthor, func(w http.ResponseWriter, r *http.Request) {
		given := r.URL.Query()
		// The nonce serves as the code, so the stand-in remembers nothing. It goes back to the
		// address it was made with, whatever the request says.
		q := url.Values{"code": {given.Get("nonce")}, "state": {given.Get("state")}, "iss": {i.issuer}}
		http.Redirect(w, r, i.back+"?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST "+idpExchange, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		signed, err := i.sign(r.PostFormValue("code"))
		if err != nil {
			http.Error(w, "cannot sign", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		answerJSON(w, idpGrant{Access: rand.Text(), Kind: "Bearer", Signed: signed})
	})
	return mux
}

// sign makes the ID token (RFC 7515, and RFC 7518 section 3.4: r and s, 32 bytes each).
func (i *idp) sign(nonce string) (string, error) {
	now := i.now()
	head, err := json.Marshal(idpHeader{Alg: "ES256", ID: idpKeyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(idpClaims{
		Issuer: i.issuer, Subject: i.identity.Subject, Audience: i.client, Expires: now.Add(5 * time.Minute).Unix(), IssuedAt: now.Unix(),
		Nonce: nonce, Address: i.identity.Address, Proven: !i.identity.Unproven,
	})
	if err != nil {
		return "", err
	}
	input := encoded(head) + "." + encoded(claims)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + encoded(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)), nil
}

func encoded(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func answerJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(body) //nolint:errcheck,errchkjson,gosec // strings and a number, to a client that may have left
}

// server is the stand-in with its certificate.
func (i *idp) server() *http.Server {
	return &http.Server{
		Handler: i.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{i.cert}, MinVersion: tls.VersionTLS12},
	}
}
