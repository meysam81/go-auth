package recovery_test

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

func TestNewRefusesBounds(t *testing.T) {
	t.Parallel()
	type row struct {
		name, field string
		edit        func(*recovery.Config)
	}
	library := []amr.Method{amr.PWD, amr.OTP, amr.HWK, amr.SWK, amr.MFA, amr.FED}
	rows := append(make([]row, 0, 8+len(library)), []row{
		{"a nil ring", "Ring", func(c *recovery.Config) { c.Ring = nil }},
		{"a zero ring", "Ring", func(c *recovery.Config) { c.Ring = &keyring.Ring{} }},
		{"a nil logger", "Audit", func(c *recovery.Config) { c.Audit = nil }},
		{"a negative count", "Count", func(c *recovery.Config) { c.Count = -1 }},
		{"no count", "Count", func(c *recovery.Config) { c.Count = 0 }},
		{"7 codes", "Count", func(c *recovery.Config) { c.Count = 7 }},
		{"21 codes", "Count", func(c *recovery.Config) { c.Count = 21 }},
		{"no method", "Method", func(c *recovery.Config) { c.Method = "" }},
	}...)
	// A code that counts as another proof could meet a rule meant for that one.
	for _, m := range library {
		rows = append(rows, row{"the method " + string(m), "Method", func(c *recovery.Config) { c.Method = m }})
	}
	for _, tc := range rows {
		cfg := config(t)
		tc.edit(&cfg)
		m, err := recovery.New(cfg)
		if m != nil {
			t.Errorf("%s: a Manager came back", tc.name)
		}
		wantPlain(t, tc.name, err)
		if !strings.Contains(err.Error(), "Config."+tc.field) {
			t.Errorf("%s: error %q does not name %s", tc.name, err, tc.field)
		}
	}
	for name, edit := range map[string]func(*recovery.Config){
		"8 codes":          func(c *recovery.Config) { c.Count = 8 },
		"20 codes":         func(c *recovery.Config) { c.Count = 20 },
		"a method of ours": func(c *recovery.Config) { c.Method = "paper" },
	} {
		cfg := config(t)
		edit(&cfg)
		if m, err := recovery.New(cfg); err != nil || m == nil {
			t.Errorf("%s: New = (%v, %v), want a Manager", name, m, err)
		}
	}
}

// A typed nil passes a comparison with nil, and the first event would panic.
func TestNew_RefusesTypedNilLogger(t *testing.T) {
	t.Parallel()
	cfg := config(t)
	cfg.Audit = (*recorder)(nil)
	m, err := recovery.New(cfg)
	if m != nil {
		t.Error("a Manager came back")
	}
	wantPlain(t, "a typed nil logger", err)
}

func TestNilManagerRefuses(t *testing.T) {
	t.Parallel()
	for name, m := range map[string]*recovery.Manager{"nil": nil, "zero": {}} {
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

// badSubjects are the subjects no method takes: PostgreSQL text refuses invalid
// UTF-8 and NUL, SQLite accepts both, and a longer one is truncated by a column
// that is too short.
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
		s.spend(t, "a code", good, s.generated(t, good).Codes[0].Reveal())
		for _, method := range methods {
			s.forget()
			_, err := method.call(t, s.m, s.st, good, now)
			if s.st.trace() == "" {
				t.Errorf("%s with a subject of %d bytes made no store call: %v", method.name, len(good), err)
			}
		}
	}
}
