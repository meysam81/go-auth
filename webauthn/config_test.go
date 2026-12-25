package webauthn

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
)

func validConfig() Config {
	return Config{RPID: "example.test", RPName: "Example", Origins: []string{"https://app.example.test"}, Audit: audit.Discard()}
}

func TestNew_RejectsBadConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		edit func(*Config)
		want string // substring naming the rule that must fire
	}{
		{"empty RPID", func(c *Config) { c.RPID = "" }, "RPID is required"},
		{"RPID with scheme", func(c *Config) { c.RPID = "https://example.test" }, "bare domain"},
		{"RPID with port", func(c *Config) { c.RPID = "example.test:8443" }, "bare domain"},
		{"RPID with path", func(c *Config) { c.RPID = "example.test/x" }, "bare domain"},
		{"RPID uppercase", func(c *Config) { c.RPID = "Example.Test" }, "must be lowercase"},
		{"RPID is IP", func(c *Config) { c.RPID = "192.0.2.1"; c.Origins = []string{"https://192.0.2.1"} }, "must not be an IP"},
		{"RPID bad label", func(c *Config) { c.RPID = "-example.test" }, "valid DNS name"},
		{"RPID too long", func(c *Config) { // 254 bytes
			l := strings.Repeat("a", 63)
			c.RPID = l + "." + l + "." + l + "." + l[:62]
			c.Origins = []string{"https://" + c.RPID}
		}, "RPID is too long"},
		{"empty RPName", func(c *Config) { c.RPName = "" }, "RPName is required"},
		{"no origins", func(c *Config) { c.Origins = nil }, "at least one origin"},
		{"unparsable origin", func(c *Config) { c.Origins = []string{"https://app.example.test:80a"} }, `invalid port ":80a"`},
		{"http localhost under another RP ID", func(c *Config) { c.Origins = []string{"http://localhost"} }, "must be https"},
		{"trailing slash", func(c *Config) { c.Origins = []string{"https://app.example.test/"} }, "optional port only"},
		{"path", func(c *Config) { c.Origins = []string{"https://app.example.test/x"} }, "optional port only"},
		{"query", func(c *Config) { c.Origins = []string{"https://app.example.test?x=1"} }, "optional port only"},
		{"fragment", func(c *Config) { c.Origins = []string{"https://app.example.test#x"} }, "optional port only"},
		{"empty query", func(c *Config) { c.Origins = []string{"https://app.example.test?"} }, "optional port only"},
		{"empty fragment", func(c *Config) { c.Origins = []string{"https://app.example.test#"} }, "optional port only"},
		{"percent sign in the host", func(c *Config) { c.Origins = []string{"https://a%25b.example.test"} }, "no browser writes"},
		{"percent sign at the end of a label", func(c *Config) { c.Origins = []string{"https://app%25.example.test"} }, "no browser writes"},
		{"userinfo", func(c *Config) { c.Origins = []string{"https://u@app.example.test"} }, "optional port only"},
		{"uppercase host", func(c *Config) { c.Origins = []string{"https://App.Example.Test"} }, "lowercase host"},
		{"uppercase subdomain only", func(c *Config) { c.Origins = []string{"https://App.example.test"} }, "lowercase host"},
		{"uppercase scheme", func(c *Config) { c.Origins = []string{"HTTPS://app.example.test"} }, "lowercase scheme"},
		{"non-ASCII host", func(c *Config) { c.Origins = []string{"https://app.exämple.test"} }, "punycode"},
		{"host byte 0x80", func(c *Config) { c.Origins = []string{"https://app\x80.example.test"} }, "punycode"},
		{"empty port", func(c *Config) { c.Origins = []string{"https://app.example.test:"} }, "port"},
		{"port too large", func(c *Config) { c.Origins = []string{"https://app.example.test:99999"} }, "port"},
		{"port zero", func(c *Config) { c.Origins = []string{"https://app.example.test:0"} }, "port"},
		{"port leading zero", func(c *Config) { c.Origins = []string{"https://app.example.test:0443"} }, "port"},
		{"port leading zero, not a default", func(c *Config) { c.Origins = []string{"https://app.example.test:08443"} }, "invalid port"},
		{"port one above the highest", func(c *Config) { c.Origins = []string{"https://app.example.test:65536"} }, "invalid port"},
		{"http outside localhost", func(c *Config) { c.Origins = []string{"http://app.example.test"} }, "must be https"},
		{"foreign host", func(c *Config) { c.Origins = []string{"https://evil.test"} }, "neither the RP ID nor a subdomain"},
		{"suffix without dot", func(c *Config) { c.Origins = []string{"https://badexample.test"} }, "neither the RP ID nor a subdomain"},
		{"duplicate origin", func(c *Config) { c.Origins = []string{"https://example.test", "https://example.test"} }, "duplicate origin"},
		{"unknown algorithm", func(c *Config) { c.Algorithms = []int{-7, -35} }, "not allowed"},
		{"duplicate algorithm", func(c *Config) { c.Algorithms = []int{-7, -7} }, "duplicate algorithm"},
		{"timeout too short", func(c *Config) { c.Timeout = 10 * time.Second }, "outside"},
		{"timeout too long", func(c *Config) { c.Timeout = 16 * time.Minute }, "outside"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			tc.edit(&cfg)
			rp, err := New(cfg)
			if err == nil {
				t.Fatalf("New accepted a bad config: %+v", rp)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name the rule %q", err, tc.want)
			}
		})
	}
}

func TestNew_Boundaries(t *testing.T) {
	t.Parallel()
	for _, d := range []time.Duration{30 * time.Second, 15 * time.Minute} {
		cfg := validConfig()
		cfg.Timeout = d
		rp, err := New(cfg)
		if err != nil {
			t.Fatalf("timeout %s: %v", d, err)
		}
		c := rp.wa.Config
		for _, tc := range []gowebauthn.TimeoutConfig{c.Timeouts.Login, c.Timeouts.Registration} {
			if tc.Timeout != d || tc.TimeoutUVD != d || !tc.Enforce {
				t.Fatalf("timeout %s not pinned: %+v", d, tc)
			}
		}
	}
	cfg := validConfig()
	cfg.Algorithms = []int{-257, -7}
	rp, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rp.algorithms, []int{-257, -7}) {
		t.Fatalf("algorithms = %v", rp.algorithms)
	}
	cfg = validConfig()
	cfg.Origins = []string{"https://app.example.test:1", "https://app.example.test:65535"}
	if _, err := New(cfg); err != nil {
		t.Fatalf("port bounds: %v", err)
	}
	l := strings.Repeat("a", 63)
	cfg = validConfig()
	cfg.RPID = l + "." + l + "." + l + "." + l[:61] // 253 bytes, the longest DNS name
	cfg.Origins = []string{"https://" + cfg.RPID}
	if _, err := New(cfg); err != nil {
		t.Fatalf("253-byte RPID: %v", err)
	}
}

func TestNew_AcceptsLocalhostHTTP(t *testing.T) {
	t.Parallel()
	rp, err := New(Config{RPID: "localhost", RPName: "Dev", Origins: []string{"http://localhost:8080"}, Audit: audit.Discard()})
	if err != nil {
		t.Fatal(err)
	}
	if rp.ID() != "localhost" {
		t.Fatalf("ID = %q", rp.ID())
	}
}

func TestNew_AcceptsSubdomainAndPort(t *testing.T) {
	t.Parallel()
	cfg := validConfig()
	cfg.Origins = []string{"https://example.test", "https://app.example.test:8443"}
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestNew_Defaults(t *testing.T) {
	t.Parallel()
	rp, err := New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rp.algorithms, []int{-8, -7, -257}) {
		t.Fatalf("algorithms = %v", rp.algorithms)
	}
	if rp.timeout != 5*time.Minute {
		t.Fatalf("timeout = %s", rp.timeout)
	}
	if rp.now == nil || rp.wa == nil {
		t.Fatal("now or go-webauthn instance unset")
	}
}

func TestNew_GoWebauthnPolicy(t *testing.T) {
	t.Parallel()
	rp, err := New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	c := rp.wa.Config
	if c.RPTopOriginVerificationMode != protocol.TopOriginExplicitVerificationMode || len(c.RPTopOrigins) != 0 || c.RPAllowCrossOrigin {
		t.Fatal("cross-origin must be refused")
	}
	if c.AttestationPreference != protocol.PreferNoAttestation {
		t.Fatalf("attestation = %q", c.AttestationPreference)
	}
	if !c.Timeouts.Login.Enforce || !c.Timeouts.Registration.Enforce {
		t.Fatal("timeouts must be enforced")
	}
	if c.Timeouts.Login.Timeout != 5*time.Minute || c.Timeouts.Registration.TimeoutUVD != 5*time.Minute {
		t.Fatalf("timeouts = %+v", c.Timeouts)
	}
	if c.ExtensionsUnsolicitedOutputPolicy != protocol.UnsolicitedOutputPolicyReject {
		t.Fatal("unsolicited extension outputs must be rejected")
	}
}

func TestRP_ID(t *testing.T) {
	t.Parallel()
	rp, err := New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if rp.ID() != "example.test" {
		t.Fatalf("ID = %q", rp.ID())
	}
}

func TestFailure(t *testing.T) {
	t.Parallel()
	cause := &protocol.Error{Type: "verification_error", Details: "bad"}
	err := fail(ErrInvalidCredentials, audit.ReasonSignature, "assertion", cause)
	if !errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrCloneSuspected) {
		t.Fatal("Is must match only its sentinel")
	}
	var pe *protocol.Error
	if !errors.As(err, &pe) || pe != cause {
		t.Fatal("As must reach the cause")
	}
	if want := "webauthn: assertion: " + cause.Error(); err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
	wrapped := fmt.Errorf("outer: %w", fail(ErrUnknownCredential, audit.ReasonSignature, "handle", nil))
	if !errors.Is(wrapped, ErrUnknownCredential) {
		t.Fatal("Is through wrap")
	}
	if got := fail(ErrInvalidCredentials, audit.ReasonSignature, "counter", nil).Error(); got != "webauthn: counter" {
		t.Fatalf("Error() = %q", got)
	}
}

// A *CloneSuspectedError matches ErrCloneSuspected and no other sentinel,
// directly and through a wrap, and errors.As retrieves it.
func TestCloneSuspectedError(t *testing.T) {
	t.Parallel()
	built := &CloneSuspectedError{Subject: "s", CredentialID: []byte{1}, New: true, reason: "counter 5 did not advance past the stored 10"}
	for _, err := range []error{built, fmt.Errorf("outer: %w", built)} {
		if !errors.Is(err, ErrCloneSuspected) || errors.Is(err, ErrInvalidCredentials) ||
			errors.Is(err, ErrUnknownCredential) || errors.Is(err, store.ErrDuplicate) {
			t.Fatalf("%v must match ErrCloneSuspected only", err)
		}
		var cs *CloneSuspectedError
		if !errors.As(err, &cs) || cs != built {
			t.Fatalf("errors.As(%v) did not retrieve the *CloneSuspectedError", err)
		}
	}
	if got, want := built.Error(), "webauthn: clone suspected: counter 5 did not advance past the stored 10"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if got := (&CloneSuspectedError{}).Error(); got != "webauthn: clone suspected" {
		t.Fatalf("Error() of a zero CloneSuspectedError = %q", got)
	}
}

func TestFailure_MatchesExactlyOneSentinel(t *testing.T) {
	t.Parallel()
	sentinels := []error{ErrInvalidCredentials, ErrUnknownCredential, ErrCloneSuspected}
	inner := fail(ErrUnknownCredential, audit.ReasonSignature, "inner", nil)
	causes := []error{nil, errors.New("plain"), &protocol.Error{Details: "x"}, fmt.Errorf("w: %w", inner), inner,
		&CloneSuspectedError{}}
	for _, sent := range sentinels[:2] { // fail builds these two; ErrCloneSuspected is a *CloneSuspectedError
		for _, cause := range causes {
			err := fail(sent, audit.ReasonSignature, "r", cause)
			n := 0
			for _, s := range sentinels {
				if errors.Is(err, s) {
					n++
					if !errors.Is(sent, s) {
						t.Fatalf("%v with cause %v matches foreign sentinel %v", sent, cause, s)
					}
				}
			}
			if n != 1 {
				t.Fatalf("%v with cause %v matches %d sentinels", sent, cause, n)
			}
		}
	}
	var pe *protocol.Error
	if !errors.As(fail(ErrInvalidCredentials, audit.ReasonSignature, "r", &protocol.Error{}), &pe) {
		t.Fatal("a sentinel-free cause must stay reachable")
	}
}

// A refusal without a reason would leave an event that says nothing.
func TestFail_RequiresAReason(t *testing.T) {
	t.Parallel()
	for _, sentinel := range []error{ErrInvalidCredentials, ErrUnknownCredential} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("fail(%v) without a reason did not panic", sentinel)
				}
			}()
			err := fail(sentinel, audit.NoReason, "r", nil)
			t.Errorf("fail(%v) without a reason = %v", sentinel, err)
		}()
	}
}

func TestFail_RejectsForeignSentinel(t *testing.T) {
	t.Parallel()
	for _, sentinel := range []error{errors.New("other"), ErrCloneSuspected} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Fatalf("fail must panic for %v", sentinel)
				}
			}()
			err := fail(sentinel, audit.ReasonSignature, "r", nil)
			t.Fatalf("fail returned %v", err)
		})
	}
}
