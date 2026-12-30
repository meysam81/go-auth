package oidcrp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
)

const maxEndpoint = 2048

// errDocument answers every document of a provider that breaks a rule. Its
// callers never wrap what the decoder said, which quotes the document.
var errDocument = errors.New("the document of the provider breaks a rule")

// metadata is what a discovery document says that this package uses.
type metadata struct {
	issuer, authorization, token, jwks, endSession string

	methods          []string // token_endpoint_auth_methods_supported
	advertisesIssuer bool     // authorization_response_iss_parameter_supported
}

// parseMetadata reads a discovery document. An endpoint that is not https never
// reaches a browser or a request.
func parseMetadata(b []byte) (metadata, error) {
	m, err := members(b)
	if err != nil {
		return metadata{}, errDocument
	}
	var out metadata
	var ok bool
	if out.issuer, ok = text(m["issuer"]); !ok {
		return metadata{}, errDocument
	}
	for name, into := range map[string]*string{
		"authorization_endpoint": &out.authorization, "token_endpoint": &out.token,
		"jwks_uri": &out.jwks, "end_session_endpoint": &out.endSession,
	} {
		raw, present := m[name]
		if !present && name == "end_session_endpoint" {
			continue
		}
		if *into, ok = text(raw); !ok || len(*into) > maxEndpoint {
			return metadata{}, errDocument
		}
		if _, err := httpx.ParseHTTPSURL(*into); err != nil {
			return metadata{}, errDocument
		}
	}
	if raw, present := m["token_endpoint_auth_methods_supported"]; present {
		if out.methods, ok = texts(raw); !ok {
			return metadata{}, errDocument
		}
	}
	if raw, present := m["authorization_response_iss_parameter_supported"]; present {
		if json.Unmarshal(raw, &out.advertisesIssuer) != nil || string(raw) == "null" {
			return metadata{}, errDocument
		}
	}
	return out, nil
}

// discoveryURL is where the document of p is read (OIDC Discovery section 4.1).
func (p Provider) discoveryURL() string {
	if p.IssuerRule == TenantTemplate {
		return p.DiscoveryURL
	}
	return strings.TrimSuffix(p.Issuer, "/") + "/.well-known/openid-configuration"
}

// metadata returns the discovery document of p. The issuer is compared on every
// use and not once at the fetch, since providers share cached documents (OIDC
// Discovery section 4.3).
func (c *Client) metadata(ctx context.Context, p Provider, now time.Time) (metadata, error) {
	at := place{kind: metadataDocument, url: p.discoveryURL()}
	doc, err := c.documents.get(ctx, p.ID, at, now, func(ctx context.Context) (*document, error) {
		body, err := c.read(ctx, at.url)
		if err != nil {
			return nil, passed("read the discovery document", err)
		}
		m, err := parseMetadata(body)
		if err != nil {
			return nil, infra("read the discovery document", err)
		}
		return &document{metadata: m}, nil
	})
	if err != nil {
		return metadata{}, err
	}
	if doc.metadata.issuer != p.Issuer {
		return metadata{}, infra("compare the issuer of the discovery document", errDocument)
	}
	return doc.metadata, nil
}

// clientAuth is the one method the secret is sent with.
func (p Provider) clientAuth(meta metadata) ClientAuth {
	if p.ClientAuth != ClientAuthDiscovered {
		return p.ClientAuth
	}
	if slices.Contains(meta.methods, "client_secret_post") && !slices.Contains(meta.methods, "client_secret_basic") {
		return ClientSecretPost
	}
	return ClientSecretBasic
}

// read fetches one document. Only a 200 is one.
func (c *Client) read(ctx context.Context, from string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, http.NoBody)
	if err != nil {
		return nil, errDocument // the parse error quotes the URL
	}
	got, err := c.send(req)
	if err != nil {
		return nil, err
	}
	if got.status != http.StatusOK {
		return nil, statusError(got.status)
	}
	return got.body, nil
}

// reply is an answer of a provider, read whole.
type reply struct {
	status int
	header http.Header
	body   []byte
}

// send is the one way out to a provider. The HTTP client follows no redirect and
// caps the body.
func (c *Client) send(req *http.Request) (reply, error) {
	req.Header.Set("Accept", "application/json")
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return reply{}, err
	}
	// httpx has read the body and says how long it is; without the hint a second copy
	// costs five times its size.
	var body bytes.Buffer
	body.Grow(int(max(resp.ContentLength, 0)) + bytes.MinRead)
	_, err = body.ReadFrom(resp.Body)
	return reply{status: resp.StatusCode, header: resp.Header, body: body.Bytes()}, errors.Join(err, resp.Body.Close())
}

// statusError names the number of a status and never its text, which the
// provider writes.
func statusError(code int) error { return fmt.Errorf("the provider answered %d", code) }
