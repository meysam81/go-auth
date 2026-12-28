package oidcrptest

import (
	"bytes"
	"encoding/json"
	"time"
)

// Claim is a tri-state for claims whose absence differs from false.
type Claim uint8

// The values of a claim.
const (
	Absent Claim = iota
	True
	False
	StringTrue
	StringFalse
)

// Membership drives acct; the zero value sends none.
type Membership uint8

// The memberships.
const (
	MembershipAbsent Membership = iota
	Member
	Guest
)

// Identity is the account the mock signs in as.
type Identity struct {
	Subject             string // GitHubProfile sends a JSON number as one, verbatim
	Tenant              string
	Email               string
	PreferredUsername   string
	HostedDomain        string
	EmailVerified       Claim
	DomainOwnerVerified Claim
	Membership          Membership
	SecondaryEmail      string // GitHubProfile: a verified address that is not primary
	IdentityProvider    string // idp; empty sends none
	Name                string
	GivenName           string
	FamilyName          string
	AMR                 []string
	ACR                 string
	AuthTime            time.Time // zero sends none
	// Extra is an object of further members of the ID token, or of the answer of
	// the user endpoint. They are sent as written, a repeated name included, and
	// replace the mock's own of the same name.
	Extra json.RawMessage
}

// member is one name and its value as it is written.
type member struct {
	name string
	raw  json.RawMessage
}

// object keeps the order of its members and lets a test repeat one.
type object []member

func (o *object) add(name string, value any) { *o = append(*o, member{name: name, raw: encode(value)}) }

// addText adds a non-empty string.
func (o *object) addText(name, value string) {
	if value != "" {
		o.add(name, value)
	}
}

// addClaim adds a claim that is not Absent.
func (o *object) addClaim(name string, value Claim) {
	switch value {
	case True, False:
		o.add(name, value == True)
	case StringTrue:
		o.add(name, "true")
	case StringFalse:
		o.add(name, "false")
	default:
	}
}

// remove drops every member called name.
func (o *object) remove(name string) {
	var kept object
	for _, m := range *o {
		if m.name != name {
			kept = append(kept, m)
		}
	}
	*o = kept
}

// set replaces the member called name.
func (o *object) set(name string, value any) {
	o.remove(name)
	o.add(name, value)
}

// render writes o with the members of extra after it, as they are written.
func (o object) render(extra json.RawMessage) []byte {
	inner := bytes.TrimSpace(extra)
	if len(inner) >= 2 {
		var named map[string]json.RawMessage
		must(json.Unmarshal(inner, &named))
		for name := range named {
			o.remove(name)
		}
		inner = bytes.TrimSpace(inner[1 : len(inner)-1])
	}
	var out bytes.Buffer
	for _, m := range o {
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.Write(encode(m.name))
		out.WriteByte(':')
		out.Write(m.raw)
	}
	if out.Len() > 0 && len(inner) > 0 {
		out.WriteByte(',')
	}
	out.Write(inner)
	return []byte("{" + out.String() + "}")
}

func encode(value any) json.RawMessage {
	b, err := json.Marshal(value)
	must(err)
	return b
}

// must stops the program on a fault of the mock itself or of the Extra a test
// gave it. The mock runs in tests only.
func must(err error) {
	if err != nil {
		panic("oidcrptest: " + err.Error())
	}
}
