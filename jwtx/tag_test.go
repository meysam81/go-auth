package jwtx_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/jwtx"
)

// Attack: versions of Go read the json tag of a field differently, so an issuer
// and a verifier disagree on a claim, or a reserved claim is read into Custom
// (RFC 8725 section 3.12). Only a plain name and the options every version
// knows are taken.
func TestCustom_AmbiguousTagRefused(t *testing.T) {
	t.Parallel()

	cfg, want := config(ecSet(t)), "json tag"
	constructs[struct {
		X Harmless `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "embed", cfg, want)
	constructs[struct {
		X Harmless `json:",omitempty,embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "embed after another option", cfg, want)
	constructs[struct {
		X Harmless `json:",embed'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote after embed", cfg, want)
	constructs[struct {
		X Harmless `json:",embed;"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a semicolon after embed", cfg, want)
	constructs[struct {
		X Harmless `json:",omitempty,embed)"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a bracket after embed", cfg, want)
	constructs[struct {
		X Harmless `json:",format:'x'embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "embed after a quoted format", cfg, want)
	constructs[struct {
		X Harmless `json:",format:x"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "format", cfg, want)
	constructs[struct {
		X Harmless `json:",embedded"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an unknown option", cfg, want)
	constructs[struct {
		X Harmless `json:",Omitempty"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "another case", cfg, want)
	constructs[struct {
		X Harmless `json:",string'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote after string", cfg, want)
	constructs[struct {
		X Harmless `json:",omitempty;"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a semicolon after omitempty", cfg, want)
	constructs[struct {
		X Harmless `json:",omitzero)"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a bracket after omitzero", cfg, want)
	constructs[struct {
		X Harmless `json:",case:strict"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "case strict", cfg, want)
	constructs[struct {
		X Harmless `json:",case:ignore"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "case ignore", cfg, want)
	constructs[struct {
		X Harmless `json:",omitempty,"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an empty option", cfg, want)
	constructs[struct {
		X Harmless `json:",,omitempty"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an empty option first", cfg, want)
	constructs[struct {
		X Harmless `json:"who,embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a name and embed", cfg, want)
	constructs[struct {
		X *Harmless `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a pointer and embed", cfg, want)
	constructs[struct {
		X map[string]any `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a map and embed", cfg, want)
	constructs[struct {
		X json.RawMessage `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a raw message and embed", cfg, want)
	constructs[struct {
		Harmless `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an embedded struct and embed", cfg, want)
	constructs[struct {
		tagged `json:"who,embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an embedded unexported struct, a name and embed", cfg, want)
	constructs[struct {
		X string `json:"a'b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote in the name", cfg, want)
	constructs[struct {
		X string `json:"'b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote first", cfg, want)
	constructs[struct {
		X string `json:"sub'x"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a reserved name and a quote", cfg, want)
	constructs[struct {
		X string `json:"sub.x'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote last", cfg, want)
	constructs[struct {
		X string `json:"a\\b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a backslash", cfg, want)
	constructs[struct {
		X string `json:"iss!"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "an exclamation mark", cfg, want)
	constructs[struct {
		X string `json:"a/b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a slash", cfg, want)
	constructs[struct {
		X string `json:"a:b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a colon", cfg, want)
	constructs[struct {
		X string "json:\"\u20ac\""
	}](t, "a symbol outside ASCII", cfg, want)
	constructs[struct {
		X string "json:\"\u00e9\""
	}](t, "a letter outside ASCII", cfg, want)
	constructs[struct {
		X string "json:\"a`b\"" //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a backquote", cfg, want)

	// The same holds wherever encoding/json reads the tag.
	type bad struct {
		X Harmless `json:",embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}
	constructs[struct{ bad }](t, "in an embedded struct", cfg, want)
	constructs[struct{ X bad }](t, "in the type of a field", cfg, want)
	constructs[struct{ X *bad }](t, "behind a pointer", cfg, want)
	constructs[struct{ X []bad }](t, "in a slice", cfg, want)
	constructs[struct{ X [1]bad }](t, "in an array", cfg, want)
	constructs[struct{ X map[string][]*bad }](t, "in a map of slices", cfg, want)
	constructs[struct {
		bad `json:"who"`
	}](t, "in an embedded struct under a name", cfg, want)
	constructs[struct {
		A halfOwn
	}](t, "in a type that only writes its own JSON", cfg, want)
	constructs[struct{ A halfRead }](t, "in a type that only reads its own JSON", cfg, want)
}

type halfOwn struct {
	X string `json:"a'b"` //nolint:staticcheck // SA5008: malformed on purpose
}

func (halfOwn) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

type halfRead struct {
	X string `json:"a'b"` //nolint:staticcheck // SA5008: malformed on purpose
}

func (*halfRead) UnmarshalJSON([]byte) error { return nil }

// own reads and writes its own JSON, so nothing reads its tags.
type own struct {
	X string `json:"a'b"` //nolint:staticcheck // SA5008: malformed on purpose
}

func (own) MarshalJSON() ([]byte, error) { return []byte(`"own"`), nil }
func (*own) UnmarshalJSON([]byte) error  { return nil }

type ownPointer struct {
	X string `json:"a'b"` //nolint:staticcheck // SA5008: malformed on purpose
}

func (*ownPointer) MarshalText() ([]byte, error) { return []byte("own"), nil }
func (*ownPointer) UnmarshalText([]byte) error   { return nil }

type (
	list []list
	tree struct {
		Next []*tree          `json:"next"`
		All  map[string]*tree `json:"all"`
	}
)

func TestCustom_PlainTagAccepted(t *testing.T) {
	t.Parallel()

	cfg := config(ecSet(t))
	constructs[struct {
		A string  `json:"aZ09_.-"`
		B string  `json:",omitempty"`
		C int     `json:"c,string"`
		D float64 `json:"d,omitempty,omitzero,string"`
		E string  `json:""`
	}](t, "names and options", cfg, "")
	constructs[struct{ A own }](t, "a type with its own JSON", cfg, "")
	constructs[struct{ A *ownPointer }](t, "a pointer with its own text", cfg, "")
	constructs[struct{ A time.Time }](t, "a time", cfg, "")
	constructs[struct{ A list }](t, "a type that holds itself", cfg, "")
	constructs[struct{ A tree }](t, "a struct that holds itself", cfg, "")
	constructs[struct {
		A struct {
			Sub string `json:"sub"`
		}
	}](t, "a reserved name one level down", cfg, "")
}

// The payload of an accepted T is the same under every supported version of Go.
func TestIssue_SamePayloadOnEveryGo(t *testing.T) {
	t.Parallel()

	type Tail struct {
		Tenant string `json:"tenant"`
	}
	samePayload(t, "an embedded struct", `"tenant":"t"`, struct{ Tail }{Tail{"t"}})
	samePayload(t, "an embedded struct under a name", `"who":{"tenant":"t"}`, struct {
		Tail `json:"who"`
	}{Tail{"t"}})
	samePayload(t, "the options", `"c":"5","f":"1.5","b":"true","s":"\"x\""`, struct {
		A string  `json:"a,omitempty"`
		B Tail    `json:"z,omitzero"`
		C int     `json:"c,string"`
		F float64 `json:"f,string"`
		G bool    `json:"b,omitempty,string"`
		S string  `json:"s,string"`
	}{C: 5, F: 1.5, G: true, S: "x"})
	samePayload(t, "a plain name", `"a.b-c_D1":"x"`, struct {
		X string `json:"a.b-c_D1"`
	}{"x"})
	samePayload(t, "a plain field", `"X":{"tenant":"t"}`, struct{ X Tail }{Tail{"t"}})
}

// samePayload issues custom and wants its members, after the reserved ones, to
// be the bytes want. It wants Verify to read them back.
func samePayload[T comparable](t *testing.T, name, want string, custom T) {
	t.Helper()
	cfg := config(ecSet(t))
	token, _ := issue(t, mustIssuer[T](t, cfg), jwtx.Claims[T]{Subject: "alice", Custom: custom}, t0)
	_, body, _ := segments(t, token)
	if _, got, _ := strings.Cut(string(body), `"gav":1,`); got != want+"}" {
		t.Errorf("%s: the custom claims are %s, want %s}", name, got, want)
	}
	if read := accepted(t, mustVerifier[T](t, cfg), token, name); read.Custom != custom {
		t.Errorf("%s: read %+v, want %+v", name, read.Custom, custom)
	}
}
