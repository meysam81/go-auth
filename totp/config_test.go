package totp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

func TestNewRefusesBounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, field string
		edit        func(*totp.Config)
	}{
		{"a nil ring", "Ring", func(c *totp.Config) { c.Ring = nil }},
		{"a zero ring", "Ring", func(c *totp.Config) { c.Ring = &keyring.Ring{} }},
		{"a nil logger", "Audit", func(c *totp.Config) { c.Audit = nil }},
		{"no issuer", "Issuer", func(c *totp.Config) { c.Issuer = "" }},
		{"an issuer of 65 bytes", "Issuer", func(c *totp.Config) { c.Issuer = strings.Repeat("i", 65) }},
		{"an issuer of 33 characters in 66 bytes", "Issuer", func(c *totp.Config) { c.Issuer = strings.Repeat("é", 33) }},
		{"a colon first", "Issuer", func(c *totp.Config) { c.Issuer = ":ab" }},
		{"a colon in the middle", "Issuer", func(c *totp.Config) { c.Issuer = "a:b" }},
		{"a colon last", "Issuer", func(c *totp.Config) { c.Issuer = "ab:" }},
		{"no lifetime", "PendingTTL", func(c *totp.Config) { c.PendingTTL = 0 }},
		{"a negative lifetime", "PendingTTL", func(c *totp.Config) { c.PendingTTL = -time.Minute }},
		{"a lifetime under a minute", "PendingTTL", func(c *totp.Config) { c.PendingTTL = time.Minute - 1 }},
		{"a lifetime over 30 minutes", "PendingTTL", func(c *totp.Config) { c.PendingTTL = 30*time.Minute + 1 }},
		{"a negative cap", "MaxFailures", func(c *totp.Config) { c.MaxFailures = -1 }},
		{"no cap", "MaxFailures", func(c *totp.Config) { c.MaxFailures = 0 }},
		{"a cap of 4", "MaxFailures", func(c *totp.Config) { c.MaxFailures = 4 }},
		{"a cap of 101", "MaxFailures", func(c *totp.Config) { c.MaxFailures = 101 }},
	} {
		cfg := config(t)
		tc.edit(&cfg)
		m, err := totp.New(cfg)
		if m != nil {
			t.Errorf("%s: a Manager came back", tc.name)
		}
		wantPlain(t, tc.name, err)
		if !strings.Contains(err.Error(), "Config."+tc.field) {
			t.Errorf("%s: error %q does not name %s", tc.name, err, tc.field)
		}
	}
	for name, edit := range map[string]func(*totp.Config){
		"an issuer of 1 byte":     func(c *totp.Config) { c.Issuer = "i" },
		"an issuer of 64 bytes":   func(c *totp.Config) { c.Issuer = strings.Repeat("i", 64) },
		"a lifetime of a minute":  func(c *totp.Config) { c.PendingTTL = time.Minute },
		"a lifetime of 30 minute": func(c *totp.Config) { c.PendingTTL = 30 * time.Minute },
		"a cap of 5":              func(c *totp.Config) { c.MaxFailures = 5 },
		"a cap of 100":            func(c *totp.Config) { c.MaxFailures = 100 },
	} {
		cfg := config(t)
		edit(&cfg)
		if m, err := totp.New(cfg); err != nil || m == nil {
			t.Errorf("%s: New = (%v, %v), want a Manager", name, m, err)
		}
	}
}

// A typed nil passes a comparison with nil, and the first event would panic.
func TestNew_RefusesTypedNilLogger(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Audit = (*recorder)(nil)
	m, err := totp.New(cfg)
	if m != nil {
		t.Error("a Manager came back")
	}
	wantPlain(t, "a typed nil logger", err)
}

// A cap of a few attempts lets a stranger who knows the password disable the
// factor by accident of typing; NIST SP 800-63B-4 section 3.2.2 allows up to
// 100.
func TestMaxFailuresBelowFloorRefused(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.MaxFailures = 4
	if _, err := totp.New(cfg); err == nil {
		t.Error("a cap of 4 was accepted")
	}
	cfg.MaxFailures = 5
	if _, err := totp.New(cfg); err != nil {
		t.Errorf("a cap of 5: %v", err)
	}
}

func TestNilManagerRefuses(t *testing.T) {
	t.Parallel()
	for name, m := range map[string]*totp.Manager{"nil": nil, "zero": {}} {
		for _, method := range methods {
			got, err := method.call(t, m, untouchable{}, subject, now)
			wantPlain(t, method.name+" of a "+name+" Manager", err)
			wantZero(t, method.name+" of a "+name+" Manager", got)
		}
	}
}

func TestManager_RefusesNilStore(t *testing.T) {
	t.Parallel()
	log := &recorder{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	for _, method := range methods {
		got, err := method.call(t, m, nil, subject, now)
		wantPlain(t, method.name+" with a nil store", err)
		wantZero(t, method.name+" with a nil store", got)
	}
	if events := log.logged(); len(events) != 0 {
		t.Errorf("events were logged: %+v", events)
	}
}

// badSubjects are the subjects no method takes: PostgreSQL text refuses
// invalid UTF-8 and NUL, SQLite accepts both, and a longer one is truncated by
// a column that is too short.
func badSubjects() map[string]string {
	return map[string]string{
		"empty":                       "",
		"256 bytes":                   strings.Repeat("s", 256),
		"128 characters in 256 bytes": strings.Repeat("é", 128),
		"invalid UTF-8":               "a\xffb",
		"a NUL first":                 "\x00ab",
		"a NUL in the middle":         "a\x00b",
		"a NUL last":                  "ab\x00",
	}
}

func TestManager_RefusesUnstorableSubject(t *testing.T) {
	t.Parallel()
	log := &recorder{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	for name, bad := range badSubjects() {
		for _, method := range methods {
			got, err := method.call(t, m, untouchable{}, bad, now)
			wantPlain(t, method.name+" with a subject: "+name, err)
			wantZero(t, method.name+" with a subject: "+name, got)
			if bad != "" && strings.Contains(err.Error(), bad) {
				t.Errorf("%s: the error repeats the subject: %q", method.name, err)
			}
		}
	}
	if events := log.logged(); len(events) != 0 {
		t.Errorf("events were logged: %+v", events)
	}
}

func TestManager_AcceptsSubjectsAtTheLimits(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"a", strings.Repeat("s", 255), strings.Repeat("é", 127) + "s"} {
		s := newScene(t)
		s.enrolled(t, good, now)
		for _, method := range methods {
			_, err := method.call(t, s.m, s.st, good, now)
			if trace := s.st.trace(); trace == "" {
				t.Errorf("%s with a subject of %d bytes made no store call: %v", method.name, len(good), err)
			}
			s.forget()
		}
	}
}

func TestSentinelsAreApart(t *testing.T) {
	t.Parallel()
	if errors.Is(totp.ErrInvalidCode, totp.ErrLocked) || errors.Is(totp.ErrLocked, totp.ErrInvalidCode) {
		t.Fatal("one sentinel matches the other")
	}
}
