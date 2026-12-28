package oidcrp

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

const (
	flowKind      = "oidcrp.flow.v1"
	providerLabel = "go-auth/oidcrp/provider/v1"
)

// flow is the payload of an oidcrp.flow.v1 record. It is a stored format: a
// changed member takes a new kind.
type flow struct {
	Provider string `json:"provider"`
	Digest   string `json:"digest"`
	Purpose  string `json:"purpose"`
	Subject  string `json:"subject"`
	Session  string `json:"session"`
	ReturnTo string `json:"return_to"`
	AppData  []byte `json:"app_data"`
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"` // empty for the OAuth 2.0 profile
	BegunAt  int64  `json:"begun_at"`
}

var errFlowRecord = errors.New("the store returned a flow that was not asked for")

// decodeFlow reads a payload with every member present and of its type.
func decodeFlow(payload []byte) (flow, error) {
	m, err := members(payload)
	if err != nil {
		return flow{}, errFlowRecord
	}
	var f flow
	for name, into := range map[string]*string{
		"provider": &f.Provider, "digest": &f.Digest, "purpose": &f.Purpose, "subject": &f.Subject,
		"session": &f.Session, "return_to": &f.ReturnTo, "verifier": &f.Verifier, "nonce": &f.Nonce,
	} {
		var ok bool
		if *into, ok = text(m[name]); !ok {
			return flow{}, errFlowRecord
		}
	}
	if _, ok := text(m["app_data"]); !ok || json.Unmarshal(m["app_data"], &f.AppData) != nil {
		return flow{}, errFlowRecord
	}
	if f.BegunAt, err = strconv.ParseInt(string(m["begun_at"]), 10, 64); err != nil {
		return flow{}, errFlowRecord
	}
	if _, ok := purposeOf(f.Purpose); !ok || f.Provider == "" || !store.ValidFlowID(f.Verifier) {
		return flow{}, errFlowRecord
	}
	return f, nil
}

// judgeRecord refuses a taken flow the store should not have returned: a store
// that ignores the kind or the expiry is a fault, never a pass.
func judgeRecord(taken store.Flow, kind string, now time.Time) error {
	if taken.Kind != kind || !taken.ExpiresAt.After(now) {
		return errFlowRecord
	}
	return nil
}

// digest names what a flow was begun with: where the browser, the code and the
// secret are sent, and as whom. It is a stored format; the numbers of the enums
// are part of it.
func (p Provider) digest() (string, error) {
	type endpoints struct {
		Authorization string `json:"authorization"`
		Token         string `json:"token"`
		User          string `json:"user"`
		Emails        string `json:"emails"`
	}
	document, err := json.Marshal(struct {
		Protocol     Protocol       `json:"protocol"`
		Source       ProviderSource `json:"source"`
		Issuer       string         `json:"issuer"`
		Aliases      []string       `json:"issuer_aliases"`
		IssuerRule   IssuerRule     `json:"issuer_rule"`
		DiscoveryURL string         `json:"discovery_url"`
		Endpoints    endpoints      `json:"endpoints"`
		ClientID     string         `json:"client_id"`
		RedirectURI  string         `json:"redirect_uri"`
	}{
		Protocol: p.Protocol, Source: p.Source, Issuer: p.Issuer,
		Aliases:    append([]string{}, p.IssuerAliases...), // never null
		IssuerRule: p.IssuerRule, DiscoveryURL: p.DiscoveryURL, Endpoints: endpoints(p.Endpoints),
		ClientID: p.ClientID, RedirectURI: p.RedirectURI,
	})
	if err != nil {
		return "", errors.New("the provider has no JSON form")
	}
	return digest(providerLabel, string(document)), nil
}
