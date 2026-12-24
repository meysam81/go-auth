package jwtx_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/jwtx"
)

// Attack: Go 1.27 reads the option "embed" and writes the members of the field
// into the payload, so a reserved claim is read into Custom. Go 1.26 writes the
// field under its own name. Every spelling that Go 1.27 takes for the option is
// refused on both (RFC 8725 section 3.12).
func TestCustom_EmbedOptionRefused(t *testing.T) {
	t.Parallel()

	cfg, want := config(ecSet(t)), `the option "embed" and no name`
	type claim struct {
		Sub string `json:"sub,omitempty"`
	}
	constructs[struct {
		In claim `json:",embed"`
	}](t, "embed", cfg, want)
	constructs[struct {
		In *claim `json:",omitempty,embed"`
	}](t, "a pointer, after another option", cfg, want)
	constructs[struct {
		In claim `json:",embed'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a quote after embed", cfg, want)
	constructs[struct {
		In claim `json:",embed;"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a semicolon after embed", cfg, want)
	constructs[struct {
		In claim `json:",omitempty,embed)"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a bracket after embed", cfg, want)
	constructs[struct {
		In claim `json:",format:'x'embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "embed after a quoted format, no comma", cfg, want)
	constructs[struct {
		In claim `json:"'b,embed"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "a name every version ignores", cfg, want)

	// These two take every claim no other field takes.
	constructs[struct {
		Rest map[string]any `json:",embed"`
	}](t, "a map", cfg, want)
	constructs[struct {
		Rest json.RawMessage `json:",embed"`
	}](t, "a raw message", cfg, want)

	// Without a reserved name in it the payload still depends on the version.
	constructs[struct {
		X Harmless `json:",embed"`
	}](t, "harmless", cfg, want)
	constructs[struct {
		Sub Harmless `json:",embed"`
	}](t, "a field named like a claim", cfg, want)
	constructs[struct {
		Exp *Harmless `json:",embed"`
	}](t, "a pointer field named like a claim", cfg, want)
	constructs[struct {
		Harmless
		X Harmless `json:",embed"`
	}](t, "after an embedded struct", cfg, want)
	type inner struct {
		X Harmless `json:",embed"`
	}
	constructs[struct{ inner }](t, "inside an embedded struct", cfg, want)
}

// The payload of an accepted T is the same under every supported version of Go.
func TestIssue_SamePayloadOnEveryGo(t *testing.T) {
	t.Parallel()

	type Tail struct {
		Tenant string `json:"tenant"`
	}
	samePayload(t, "a name and embed", `"who":{"tenant":"t"}`, struct {
		X Tail `json:"who,embed"`
	}{Tail{"t"}})
	samePayload(t, "an embedded struct", `"tenant":"t"`, struct{ Tail }{Tail{"t"}})
	samePayload(t, "an embedded struct with embed", `"tenant":"t"`, struct {
		Tail `json:",embed"`
	}{Tail{"t"}})
	samePayload(t, "an embedded struct under a name", `"who":{"tenant":"t"}`, struct {
		Tail `json:"who"`
	}{Tail{"t"}})
	samePayload(t, "a longer option", `"X":{"tenant":"t"}`, struct {
		X Tail `json:",embedded"` //nolint:staticcheck // SA5008: unknown on purpose
	}{Tail{"t"}})
	samePayload(t, "another case", `"X":{"tenant":"t"}`, struct {
		X Tail `json:",Embed"` //nolint:staticcheck // SA5008: unknown on purpose
	}{Tail{"t"}})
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
