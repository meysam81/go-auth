package webauthn_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// base64Members are the base64url members of a response, by ceremony. All but id
// and rawId are inside its response member.
var base64Members = map[string][]string{
	webauthn.KindRegistration: {"id", "rawId", "clientDataJSON", "attestationObject", "authenticatorData", "publicKey"},
	webauthn.KindPasskey:      {"id", "rawId", "clientDataJSON", "authenticatorData", "signature", "userHandle"},
	webauthn.KindSecondFactor: {"id", "rawId", "clientDataJSON", "authenticatorData", "signature", "userHandle"},
}

func topLevel(member string) bool { return member == "id" || member == "rawId" }

// memberOf returns the string the response holds under member.
func memberOf(t *testing.T, resp []byte, member string) string {
	t.Helper()
	var s string
	read := func(m map[string]json.RawMessage) {
		if err := json.Unmarshal(m[member], &s); err != nil {
			t.Fatalf("decode %s: %v", member, err)
		}
	}
	if topLevel(member) {
		editJSON(t, resp, read)
	} else {
		editResponse(t, resp, read)
	}
	return s
}

// setMember returns the response with the raw JSON value under member.
func setMember(t *testing.T, resp []byte, member string, value json.RawMessage) []byte {
	t.Helper()
	set := func(m map[string]json.RawMessage) { m[member] = value }
	if topLevel(member) {
		return editJSON(t, resp, set)
	}
	return editResponse(t, resp, set)
}

func quoted(t *testing.T, s string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// looseSpellings are the spellings of a value that decoders let pass for it. An
// answer of "" says that this value has no such spelling.
var looseSpellings = []struct {
	name  string
	spell func(s string) string
}{
	{"padding", func(s string) string {
		if len(s)%4 == 0 {
			return ""
		}
		return s + strings.Repeat("=", 4-len(s)%4)
	}},
	{"three pads", func(s string) string { return s + "===" }},
	{"line feed inside", func(s string) string { return s[:4] + "\n" + s[4:] }},
	{"line feed at the end", func(s string) string { return s + "\n" }},
	{"carriage return inside", func(s string) string { return s[:4] + "\r" + s[4:] }},
	{"carriage return at the end", func(s string) string { return s + "\r" }},
	{"line break inside", func(s string) string { return s[:4] + "\r\n" + s[4:] }},
	{"line break at the end", func(s string) string { return s + "\r\n" }},
	{"space", func(s string) string { return s + " " }},
	{"space before", func(s string) string { return " " + s }},
	{"tab", func(s string) string { return s + "\t" }},
	{"non-zero trailing bits", func(s string) string {
		if len(s)%4 == 0 {
			return ""
		}
		return s[:len(s)-1] + string(base64url[strings.IndexByte(base64url, s[len(s)-1])|1])
	}},
	{"plus of the other alphabet", func(s string) string { return "+" + s[1:] }},
	{"slash of the other alphabet", func(s string) string { return "/" + s[1:] }},
}

// RFC 4648 sections 3.2, 3.3 and 3.5: one message has one spelling. A decoder that
// skips line breaks, padding and trailing bits accepts any number of them, and
// whatever compares, logs or limits messages by their bytes sees different ones.
func TestFinish_NonCanonicalBase64URLRefused(t *testing.T) {
	t.Parallel()
	rows := 0
	for _, kind := range allKinds {
		for _, member := range base64Members[kind] {
			for _, loose := range looseSpellings {
				rows++
				t.Run(name(kind)+"/"+member+"/"+loose.name, func(t *testing.T) {
					t.Parallel()
					r, spelled := looselySpelled(t, kind, member, loose.spell)
					r.response = setMember(t, r.response, member, quoted(t, spelled))
					r.untouched(t)
					requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
					r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonMalformed})
					r.requireSpent(t)
				})
			}
		}
	}
	if want := 3 * 6 * 14; rows != want {
		t.Errorf("%d rows, want %d: every member of every ceremony in every spelling", rows, want)
	}
}

// looselySpelled returns an answered ceremony whose member has a loose spelling.
// A value whose length is a multiple of 3 can be neither padded nor given trailing
// bits, so it draws ceremonies until one has another length: no row is left out.
func looselySpelled(t *testing.T, kind, member string, spell func(string) string) (*trial, string) {
	t.Helper()
	for n := range 200 {
		r := newTrial(t, kind, nil)
		// A credential ID of 32 to 34 bytes, for every length modulo 3; the
		// client data takes its length from the origin's port.
		id := append(r.a.CredentialID(), make([]byte, n%3)...)
		port := []string{"", ":8", ":84"}[n%3]
		rp, err := webauthn.New(webauthn.Config{
			RPID: rpID, RPName: "Example", Origins: []string{origin + port}, Audit: r.h.log, Now: r.h.clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		r.h.rp = rp
		if kind != webauthn.KindRegistration {
			r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.ID = id })
		}
		r.begin(t)
		r.answer(t, withOrigin(origin+port), withCredentialID(id))
		// The members beside the edited one must be right: the response as it
		// is passes.
		if s := spell(memberOf(t, r.response, member)); s != "" {
			return r, s
		}
	}
	t.Fatalf("no %s with this spelling in 200 ceremonies", member)
	return nil, ""
}

func withCredentialID(id []byte) webauthntest.Tamper {
	return func(c *webauthntest.Ceremony) { c.CredentialID = id }
}

// spliceInner is spliceMember inside the response member.
func spliceInner(t *testing.T, resp []byte, member string, first bool) []byte {
	t.Helper()
	return editJSON(t, resp, func(top map[string]json.RawMessage) {
		top["response"] = spliceMember(t, top["response"], member, first)
	})
}

// The JSON decoder binds a name whatever its letter case and keeps the last of two
// copies. Neither may hide a loose spelling.
func TestFinish_NonCanonicalHiddenByName(t *testing.T) {
	t.Parallel()
	// Each member has a good copy beside the loose one.
	loose := func(t *testing.T, r *trial, member string) string {
		t.Helper()
		return string(quoted(t, memberOf(t, r.response, member)+"\n"))
	}
	type row struct {
		name   string
		kinds  []string
		member string
		spoil  func(t *testing.T, resp []byte, value string) []byte
	}
	top := func(name string, first bool) func(*testing.T, []byte, string) []byte {
		return func(t *testing.T, resp []byte, value string) []byte {
			t.Helper()
			return spliceMember(t, resp, name+":"+value, first)
		}
	}
	inner := func(name string, first bool) func(*testing.T, []byte, string) []byte {
		return func(t *testing.T, resp []byte, value string) []byte {
			t.Helper()
			return spliceInner(t, resp, name+":"+value, first)
		}
	}
	around := func(name string, first bool) func(*testing.T, []byte, string) []byte {
		return func(t *testing.T, resp []byte, value string) []byte {
			t.Helper()
			return spliceMember(t, resp, name+`:{"clientDataJSON":`+value+`}`, first)
		}
	}
	rows := []row{
		{"id before", allKinds, "id", top(`"id"`, true)},
		{"id after", allKinds, "id", top(`"id"`, false)},
		{"id in capitals", allKinds, "id", top(`"ID"`, true)},
		{"id escaped", allKinds, "id", top(`"\u0069d"`, true)},
		{"rawId before", allKinds, "rawId", top(`"rawId"`, true)},
		{"rawId in capitals", allKinds, "rawId", top(`"RAWID"`, true)},
		{"clientDataJSON before", allKinds, "clientDataJSON", inner(`"clientDataJSON"`, true)},
		{"clientDataJSON after", allKinds, "clientDataJSON", inner(`"clientDataJSON"`, false)},
		{"clientDataJSON with a long s", allKinds, "clientDataJSON", inner(`"clientDataJſON"`, true)},
		{"clientDataJSON escaped", allKinds, "clientDataJSON", inner(`"client\u0044ataJSON"`, true)},
		{"attestationObject with a long s", allKinds[:1], "attestationObject", inner(`"atteſtationObject"`, true)},
		{"authenticatorData in capitals", allKinds, "authenticatorData", inner(`"AUTHENTICATORDATA"`, true)},
		{"publicKey with a Kelvin sign", allKinds[:1], "publicKey", inner(`"publicKey"`, true)},
		{"signature with a long s", assertions, "signature", inner(`"ſignature"`, true)},
		{"userHandle in lower case", assertions, "userHandle", inner(`"userhandle"`, true)},
		{"a second response before", allKinds, "clientDataJSON", around(`"response"`, true)},
		{"a second response with a long s", allKinds, "clientDataJSON", around(`"reſponse"`, true)},
		{"a second response escaped", allKinds, "clientDataJSON", around(`"\u0072esponse"`, true)},
	}
	for _, row := range rows {
		for _, kind := range row.kinds {
			t.Run(name(kind)+"/"+row.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				r.begin(t)
				r.answer(t)
				r.response = row.spoil(t, r.response, loose(t, r, row.member))
				r.untouched(t)
				requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonMalformed})
			})
		}
	}
}

// What is not a loose spelling passes: a member that may be missing, and one whose
// JSON string spells a letter as an escape, which is gone once it is decoded.
func TestFinish_CanonicalSpellingsAccepted(t *testing.T) {
	t.Parallel()
	without := func(members ...string) func(*testing.T, []byte) []byte {
		return func(t *testing.T, resp []byte) []byte {
			t.Helper()
			return editResponse(t, resp, func(m map[string]json.RawMessage) {
				for _, member := range members {
					delete(m, member)
				}
			})
		}
	}
	escaped := func(member string) func(*testing.T, []byte) []byte {
		return func(t *testing.T, resp []byte) []byte {
			t.Helper()
			s := memberOf(t, resp, member)
			plain := quoted(t, s)
			out := bytes.Replace(resp, plain, fmt.Appendf(nil, `"\u%04x%s"`, s[0], s[1:]), 1)
			if bytes.Equal(out, resp) || !json.Valid(out) {
				t.Fatalf("no escape was written into %s", out)
			}
			return out
		}
	}
	for _, tc := range []struct {
		name  string
		kinds []string
		edit  func(*testing.T, []byte) []byte
	}{
		{"no user handle", allKinds[2:], without("userHandle")},
		{"null user handle", allKinds[2:], func(t *testing.T, resp []byte) []byte {
			t.Helper()
			return setMember(t, resp, "userHandle", json.RawMessage("null"))
		}},
		{"no copies of the attested data", allKinds[:1], without("authenticatorData", "publicKey")},
		{"clientDataJSON escaped", allKinds, escaped("clientDataJSON")},
		{"authenticatorData escaped", allKinds, escaped("authenticatorData")},
	} {
		for _, kind := range tc.kinds {
			t.Run(name(kind)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				if err := r.runEdited(t, func(resp []byte) []byte { return tc.edit(t, resp) }); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
