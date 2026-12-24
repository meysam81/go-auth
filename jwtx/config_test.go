package jwtx_test

import (
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	family   = "access"
	issuer   = "https://issuer.example"
	audience = "api"
	lifetime = 10 * time.Minute
)

type custom struct {
	Role  string `json:"role,omitempty"`
	Level int    `json:"level,omitempty"`
}

func config(keys *jwtx.KeySet) jwtx.Config {
	return jwtx.Config{Family: family, Issuer: issuer, Audience: audience, Lifetime: lifetime, Keys: keys}
}

func ecSet(tb testing.TB) *jwtx.KeySet {
	tb.Helper()
	return mustSet(tb, active("k1", jwtx.ES256, ecKeys()[0]))
}

// constructs runs both constructors and wants the same answer from them: an
// error that holds want and no value, or no error when want is "".
func constructs[T any](t *testing.T, name string, cfg jwtx.Config, want string) {
	t.Helper()
	i, issuerErr := jwtx.NewIssuer[T](cfg)
	v, verifierErr := jwtx.NewVerifier[T](cfg)
	for which, got := range map[string]struct {
		made bool
		err  error
	}{"NewIssuer": {i != nil, issuerErr}, "NewVerifier": {v != nil, verifierErr}} {
		if want == "" {
			if got.err != nil || !got.made {
				t.Errorf("%s: %s = %v; want it accepted", name, which, got.err)
			}
			continue
		}
		if got.err == nil || got.made || !strings.HasPrefix(got.err.Error(), "jwtx: ") || !strings.Contains(got.err.Error(), want) {
			t.Errorf("%s: %s = %v; want nothing and an error that holds %q", name, which, got.err, want)
		}
	}
}

func TestConfig_MissingFieldRefused(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, want string
		edit       func(*jwtx.Config)
	}{
		{"nothing", "", func(*jwtx.Config) {}},
		{"family", "a family is", func(c *jwtx.Config) { c.Family = "" }},
		{"issuer", "the issuer is", func(c *jwtx.Config) { c.Issuer = "" }},
		{"audience", "the audience is", func(c *jwtx.Config) { c.Audience = "" }},
		{"lifetime", "the lifetime is", func(c *jwtx.Config) { c.Lifetime = 0 }},
		{"keys", "a key set is", func(c *jwtx.Config) { c.Keys = nil }},
		{"any key", "a key set is", func(c *jwtx.Config) { c.Keys = &jwtx.KeySet{} }},
	} {
		cfg := config(ecSet(t))
		tc.edit(&cfg)
		constructs[custom](t, "without "+tc.name, cfg, tc.want)
	}
	constructs[custom](t, "zero", jwtx.Config{}, "a family is")
}

func TestConfig_Family(t *testing.T) {
	t.Parallel()

	keys := ecSet(t)
	for _, name := range badFamilies {
		cfg := config(keys)
		cfg.Family = name
		constructs[custom](t, "family "+name, cfg, "a family is 1 to 32")
	}
	for _, name := range goodFamilies {
		cfg := config(keys)
		cfg.Family = name
		constructs[custom](t, "family "+name, cfg, "")
	}
}

func TestConfig_LifetimeBounds(t *testing.T) {
	t.Parallel()

	for d, ok := range map[time.Duration]bool{
		-time.Second: false, 0: false, 1: false, 999 * time.Millisecond: false, time.Second + 1: false,
		1500 * time.Millisecond: false, 24*time.Hour + 1: false, 24*time.Hour + time.Second: false,
		time.Second: true, 2 * time.Second: true, 24 * time.Hour: true,
	} {
		cfg, want := config(ecSet(t)), "the lifetime is whole seconds"
		cfg.Lifetime = d
		if ok {
			want = ""
		}
		constructs[custom](t, "lifetime "+d.String(), cfg, want)
	}
}

func TestConfig_LeewayBounds(t *testing.T) {
	t.Parallel()

	for d, ok := range map[time.Duration]bool{
		-1: false, -time.Minute: false, time.Minute + 1: false, time.Hour: false,
		0: true, 1: true, 1500 * time.Millisecond: true, time.Minute: true,
	} {
		cfg, want := config(ecSet(t)), "the leeway is 0 to"
		cfg.Leeway = d
		if ok {
			want = ""
		}
		constructs[custom](t, "leeway "+d.String(), cfg, want)
	}
}

// Attack: ring keys of one family wired into another, so that the subkey no
// longer keeps the families apart (RFC 8725 section 3.11).
func TestConfig_RingFamilyMustMatch(t *testing.T) {
	t.Parallel()

	ring := mustRing(t, ringKey("k1", 0, keyring.Active))
	constructs[custom](t, "same family", config(mustRingKeys(t, ring, family)), "")
	constructs[custom](t, "other family", config(mustRingKeys(t, ring, "refresh")), `made for the family "refresh", not "access"`)
}

// RFC 8725 section 3.7: a comparison is only as good as the text it compares.
func TestConfig_InvalidUTF8Refused(t *testing.T) {
	t.Parallel()

	cfg := config(ecSet(t))
	cfg.Issuer = "issuer\xff"
	constructs[custom](t, "issuer", cfg, "the issuer is")
	cfg = config(ecSet(t))
	cfg.Audience = "\xc0\xafapi"
	constructs[custom](t, "audience", cfg, "the audience is")
}

func TestNewIssuer_NeedsSigningKey(t *testing.T) {
	t.Parallel()

	cfg := config(mustSet(t, verifyOnly("k1", jwtx.ES256, ecKeys()[0])))
	if i, err := jwtx.NewIssuer[custom](cfg); err == nil || i != nil || !strings.Contains(err.Error(), "no active key") {
		t.Errorf("NewIssuer = %v, %v; want an error", i, err)
	}
	if _, err := jwtx.NewVerifier[custom](cfg); err != nil {
		t.Errorf("NewVerifier: %v", err)
	}
}

func TestCustom_MustBeStruct(t *testing.T) {
	t.Parallel()

	cfg, want := config(ecSet(t)), "the custom claims are a struct, not "
	constructs[string](t, "string", cfg, want+"string")
	constructs[int](t, "int", cfg, want)
	constructs[map[string]any](t, "map", cfg, want)
	constructs[[]custom](t, "slice", cfg, want)
	constructs[*custom](t, "pointer", cfg, want)
	constructs[any](t, "any", cfg, want)
	constructs[struct{}](t, "empty struct", cfg, "")
	constructs[custom](t, "struct", cfg, "")
}

type (
	sub          string
	hidden       struct{ Sub string }
	deep         struct{ hidden }
	self         struct{ *self }
	selfSub      struct{ Next *selfSubInner }
	loop         struct{ *LoopInner }
	LoopInner    struct{ *loop }
	Exp          int64
	Named        struct{ Iss string }
	tagged       struct{ Subject string }
	hiddenExp    int64
	Harmless     struct{ Subject string }
	Sid          struct{ Subject string }
	selfSubInner struct{ Sub string }
)

// Attack: a custom claim named like a reserved one is written beside it, or
// read from it, and a token means two things (RFC 8725 section 3.12).
func TestCustom_ReservedFieldRefused(t *testing.T) {
	t.Parallel()

	cfg, want := config(ecSet(t)), "named like a reserved claim"
	constructs[struct {
		X string `json:"iss"`
	}](t, "iss", cfg, want)
	constructs[struct {
		X string `json:"aud"`
	}](t, "aud", cfg, want)
	constructs[struct {
		X string `json:"sub"`
	}](t, "sub", cfg, want)
	constructs[struct {
		X string `json:"jti"`
	}](t, "jti", cfg, want)
	constructs[struct {
		X string `json:"sid"`
	}](t, "sid", cfg, want)
	constructs[struct {
		X string `json:"iat"`
	}](t, "iat", cfg, want)
	constructs[struct {
		X string `json:"exp"`
	}](t, "exp", cfg, want)
	constructs[struct {
		X string `json:"nbf"`
	}](t, "nbf", cfg, want)
	constructs[struct {
		X string `json:"auth_time"`
	}](t, "auth_time", cfg, want)
	constructs[struct {
		X string `json:"amr"`
	}](t, "amr", cfg, want)
	constructs[struct {
		X string `json:"gav"`
	}](t, "gav", cfg, want)

	constructs[struct {
		X string `json:"ISS"`
	}](t, "ISS", cfg, want)
	constructs[struct {
		X string `json:"AUD"`
	}](t, "AUD", cfg, want)
	constructs[struct {
		X string `json:"SUB"`
	}](t, "SUB", cfg, want)
	constructs[struct {
		X string `json:"JTI"`
	}](t, "JTI", cfg, want)
	constructs[struct {
		X string `json:"SID"`
	}](t, "SID", cfg, want)
	constructs[struct {
		X string `json:"IAT"`
	}](t, "IAT", cfg, want)
	constructs[struct {
		X string `json:"EXP"`
	}](t, "EXP", cfg, want)
	constructs[struct {
		X string `json:"NBF"`
	}](t, "NBF", cfg, want)
	constructs[struct {
		X string `json:"AUTH_TIME"`
	}](t, "AUTH_TIME", cfg, want)
	constructs[struct {
		X string `json:"AMR"`
	}](t, "AMR", cfg, want)
	constructs[struct {
		X string `json:"GAV"`
	}](t, "GAV", cfg, want)

	constructs[struct {
		X string `json:"Auth_Time"`
	}](t, "Auth_Time", cfg, want)
	constructs[struct {
		X string "json:\"i\u017fs\""
	}](t, "long s, folded", cfg, want)
	constructs[struct {
		X string `json:"sub,omitempty"`
	}](t, "with an option", cfg, want)
	constructs[struct{ Sub string }](t, "field Sub", cfg, want)
	constructs[struct{ ISS string }](t, "field ISS", cfg, want)
	constructs[struct{ Exp int64 }](t, "field Exp", cfg, want)
	constructs[struct {
		Jti string `json:",omitempty"`
	}](t, "field Jti, no name", cfg, want)
	constructs[struct {
		Sub string "json:\"\u20ac\""
	}](t, "field Sub, a name encoding/json ignores", cfg, want)
	constructs[struct{ First, Sub string }](t, "a later field", cfg, want)

	constructs[struct{ Named }](t, "embedded", cfg, want)
	constructs[struct{ *Named }](t, "embedded pointer", cfg, want)
	constructs[struct{ hidden }](t, "embedded unexported", cfg, want)
	constructs[struct{ deep }](t, "embedded twice", cfg, want)
	constructs[struct{ Exp }](t, "embedded number", cfg, want)
	constructs[struct {
		Named `json:"sub"`
	}](t, "embedded under a name", cfg, want)
	constructs[struct {
		Named "json:\"\u20ac\""
	}](t, "embedded under a name encoding/json ignores", cfg, want)
	constructs[struct {
		X string `json:"sub'x"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "sub before a quote", cfg, want)
	constructs[struct {
		X string `json:"sub\\x"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "sub before a backslash", cfg, want)
	constructs[struct {
		Sub string `json:"a\\b"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "field Sub, a name with a backslash", cfg, want)
	// From Go 1.27 the name of a malformed tag is what it starts with.
	constructs[struct {
		X string `json:"sub.x'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "sub before a dot", cfg, want)
	constructs[struct {
		X string "json:\"iss x`\"" //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "iss before a space", cfg, want)
	constructs[struct {
		X string `json:"jti-\\"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "jti before a hyphen", cfg, want)
	constructs[struct {
		X string `json:"auth_time/'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "auth_time before a slash", cfg, want)
}

// An embedded struct with a tag name is written under that name, also when its
// type is unexported (RFC 8725 section 3.12).
func TestCustom_ReservedEmbeddedTagRefused(t *testing.T) {
	t.Parallel()

	cfg, want := config(ecSet(t)), "named like a reserved claim"
	type under struct {
		tagged `json:"sub"`
	}
	constructs[under](t, "unexported", cfg, want)
	constructs[struct{ under }](t, "two levels", cfg, want)
	constructs[struct {
		tagged `json:"EXP"`
	}](t, "unexported, another case", cfg, want)
	constructs[struct {
		*tagged `json:"sub"`
	}](t, "unexported pointer", cfg, want)
	constructs[struct {
		Harmless `json:"sub'x"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "exported, sub before a quote", cfg, want)
	constructs[struct {
		tagged `json:"sub\\"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "unexported, sub before a backslash", cfg, want)
}

func TestCustom_HarmlessFieldAccepted(t *testing.T) {
	t.Parallel()

	cfg := config(ecSet(t))
	constructs[struct {
		Sub string `json:"subject"`
	}](t, "another name", cfg, "")
	constructs[struct {
		Sub string `json:"-"`
	}](t, "left out", cfg, "")
	constructs[struct {
		X string `json:"-,"` //nolint:staticcheck // SA5008: the name "-" is meant
	}](t, "named -", cfg, "")
	constructs[struct {
		X string `json:"x\\sub"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "sub after a backslash", cfg, "")
	constructs[struct {
		X string `json:"subs.x'"` //nolint:staticcheck // SA5008: malformed on purpose
	}](t, "subs before a dot", cfg, "")
	constructs[struct {
		tagged `json:"who"`
	}](t, "embedded unexported under a name", cfg, "")
	constructs[struct {
		X Named `json:",omitzero"`
	}](t, "a named struct with another option", cfg, "")
	constructs[struct{ User struct{ Sub string } }](t, "inside a named struct", cfg, "")
	constructs[struct {
		Named `json:"who"`
	}](t, "embedded under a name", cfg, "")
	constructs[struct{ hiddenExp }](t, "embedded unexported number", cfg, "")
	constructs[struct{ Subject, Subs, Authtime, ID, Session string }](t, "near names", cfg, "")
	constructs[struct {
		X string `json:"subs"`
		Y string `json:"iss!"`
	}](t, "longer names", cfg, "")
	constructs[struct{ tagged }](t, "embedded, harmless", cfg, "")
	// An embedded struct with no tag name is not written under its type's name.
	constructs[struct{ Sid }](t, "embedded, a type named like a claim", cfg, "")
	constructs[self](t, "a type that embeds itself", cfg, "")
	constructs[loop](t, "two types that embed each other", cfg, "")
	constructs[selfSub](t, "a reserved name one level down", cfg, "")
	constructs[struct {
		sub
		exp string
	}](t, "unexported", cfg, "")
}

func TestMaxLifetime_IsLifetimeWithoutLeeway(t *testing.T) {
	t.Parallel()

	cfg := config(ecSet(t))
	cfg.Leeway = time.Minute
	v, err := jwtx.NewVerifier[custom](cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.MaxLifetime(); got != lifetime {
		t.Errorf("MaxLifetime = %v, want %v", got, lifetime)
	}
}
