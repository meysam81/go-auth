package token_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

func TestNew_RefusesBadConfig(t *testing.T) {
	t.Parallel()
	type row struct {
		name, field string
		edit        func(*token.Config)
	}
	rows := make([]row, 0, 64)
	rows = append(rows,
		row{"nil Ring", "Ring", func(c *token.Config) { c.Ring = nil }},
		row{"zero Ring", "Ring", func(c *token.Config) { c.Ring = &keyring.Ring{} }},
		row{"nil Audit", "Audit", func(c *token.Config) { c.Audit = nil }},
		row{"typed nil Audit", "Audit", func(c *token.Config) { c.Audit = (*spyLog)(nil) }},
	)
	purposes := map[string]string{
		"empty": "", "49 characters": strings.Repeat("a", 49), "a digit first": "1a", "a dot first": ".a", "a hyphen first": "-a",
		"an underscore first": "_a", "an upper-case first": "Reset", "an upper-case letter": "rEset", "a space": "re set", "a slash": "re/set",
		"a colon": "re:set", "a NUL": "re\x00set", "a newline": "reset\n", "an accent": "r\u00e9set", "the character before a": "a`", "the character after z": "a{",
		"the character after 9": "a:", "only a character before a": "`",
	}
	for name, p := range purposes {
		rows = append(rows, row{"Purpose with " + name, "Purpose", func(c *token.Config) { c.Purpose = token.Purpose(p) }})
	}
	for name, d := range map[string]time.Duration{
		"zero": 0, "negative": -time.Hour, "under a minute": time.Minute - 1, "over 30 days": 30*24*time.Hour + 1,
	} {
		rows = append(rows, row{"TTL " + name, "TTL", func(c *token.Config) { c.TTL = d }})
	}
	for name, o := range map[string]token.Older{"unset": token.OlderUnset, "3": 3, "255": 255} {
		rows = append(rows, row{"Older " + name, "Older", func(c *token.Config) { c.Older = o }})
	}
	for name, p := range map[string]string{
		"33 characters": strings.Repeat("p", 33), "a dot": "a.b", "a space": "a b", "a slash": "a/b", "a plus": "a+b", "an equals sign": "a=",
		"an accent": "\u00e9", "a newline": "a\n", "@": "@", "[": "[", "a backquote": "`", "a brace": "{", "a colon": ":",
	} {
		rows = append(rows, row{"Prefix with " + name, "Prefix", func(c *token.Config) { c.Prefix = p }})
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config(t)
			tc.edit(&cfg)
			m, err := token.New(cfg)
			plainError(t, "New", err)
			if m != nil {
				t.Error("New returned a Manager beside its error")
			}
			if !strings.Contains(err.Error(), "Config."+tc.field) {
				t.Errorf("error = %q, want one that names Config.%s", err, tc.field)
			}
		})
	}
}

// Every accepted configuration also issues and spends, so a purpose that the
// ring would refuse later cannot pass here.
func TestNew_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	const purposeChars, prefixChars = "abcdefghijklmnopqrstuvwxyz0123456789.-_", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	edits := map[string]func(*token.Config){
		"TTL of a minute":            func(c *token.Config) { c.TTL = time.Minute },
		"TTL of 30 days":             func(c *token.Config) { c.TTL = 30 * 24 * time.Hour },
		"RevokeOlder":                func(c *token.Config) { c.Older = token.RevokeOlder },
		"KeepOlder":                  func(c *token.Config) { c.Older = token.KeepOlder },
		"Discard":                    func(c *token.Config) { c.Audit = audit.Discard() },
		"a purpose of 1 character":   func(c *token.Config) { c.Purpose = "z" },
		"a purpose of 48 characters": func(c *token.Config) { c.Purpose = token.Purpose(strings.Repeat("a", 48)) },
		"no prefix":                  func(c *token.Config) { c.Prefix = "" },
		"a prefix of 1 character":    func(c *token.Config) { c.Prefix = "p" },
		"a prefix of 32 characters":  func(c *token.Config) { c.Prefix = strings.Repeat("p", 32) },
	}
	for i := 0; i < len(purposeChars); i += 13 {
		part := purposeChars[i:min(i+13, len(purposeChars))]
		edits["a purpose of "+part] = func(c *token.Config) { c.Purpose = token.Purpose("a" + part) }
	}
	for i := 0; i < len(prefixChars); i += 16 {
		part := prefixChars[i:min(i+16, len(prefixChars))]
		edits["a prefix of "+part] = func(c *token.Config) { c.Prefix = part }
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := config(t)
			edit(&cfg)
			m, st := newManager(t, cfg), newSpy()
			tok := issue(t, m, st, subject)
			g, err := m.Consume(t.Context(), st, tok, now)
			wantGrant(t, "Consume", subject, g, err)
		})
	}
}

// methods calls each method of a Manager with good arguments, st and at apart,
// and fails when a result comes beside an error.
func methods(tok keyring.Secret) map[string]func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
	grant := func(t *testing.T, g token.Grant, err error) error {
		t.Helper()
		if err != nil && !isZeroGrant(g) {
			t.Errorf("a grant came beside the error: %+v", g)
		}
		return err
	}
	// A nil fullStore must reach the method as a nil interface of its own type.
	return map[string]func(*testing.T, *token.Manager, fullStore, time.Time) error{
		"Issue": func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
			t.Helper()
			var narrow token.Store
			if st != nil {
				narrow = st
			}
			got, err := m.Issue(t.Context(), narrow, token.IssueRequest{Subject: subject, Binding: binding}, at)
			if err != nil && (!got.Token.IsZero() || !got.ExpiresAt.IsZero()) {
				t.Error("a token came beside the error")
			}
			return err
		},
		"Consume": func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
			t.Helper()
			var narrow token.Store
			if st != nil {
				narrow = st
			}
			g, err := m.Consume(t.Context(), narrow, tok, at)
			return grant(t, g, err)
		},
		"Check": func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
			t.Helper()
			var narrow token.Finder
			if st != nil {
				narrow = st
			}
			g, err := m.Check(t.Context(), narrow, tok, at)
			return grant(t, g, err)
		},
		"Invalidate": func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
			t.Helper()
			var narrow token.Store
			if st != nil {
				narrow = st
			}
			n, err := m.Invalidate(t.Context(), narrow, subject, at)
			if err != nil && n != 0 {
				t.Errorf("the count %d came beside the error", n)
			}
			return err
		},
		"Import": func(t *testing.T, m *token.Manager, st fullStore, at time.Time) error {
			t.Helper()
			var narrow token.Importer
			if st != nil {
				narrow = st
			}
			return m.Import(t.Context(), narrow, importRequest("rst_"+printable(t, 40)), at)
		},
	}
}

func TestManager_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for kind, m := range map[string]*token.Manager{"nil": nil, "zero": {}} {
		for name, call := range methods(keyring.NewSecret(printable(t, 43))) {
			st := newSpy()
			plainError(t, name+" of a "+kind+" Manager", call(t, m, st, now))
			if got := st.methods(); got != "" {
				t.Errorf("%s of a %s Manager called the store: %s", name, kind, got)
			}
		}
	}
}

// The attack: against the zero instant every expired token is live (CWE-613).
func TestManager_RefusesZeroNow(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	for zone, at := range map[string]time.Time{"UTC": {}, "another zone": time.Time{}.In(time.FixedZone("+14", 14*3600))} {
		for name, call := range methods(keyring.NewSecret("rst_" + printable(t, 43))) {
			st := newSpy()
			plainError(t, name+" at zero in "+zone, call(t, m, st, at))
			if got := st.methods(); got != "" {
				t.Errorf("%s at zero in %s called the store: %s", name, zone, got)
			}
		}
	}
	if got := log.logged(); len(got) != 0 {
		t.Errorf("a zero now logged %v", got)
	}
}

func TestManager_RefusesNilStore(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	for name, call := range methods(keyring.NewSecret("rst_" + printable(t, 43))) {
		plainError(t, name+" without a store", call(t, m, nil, now))
	}
	if got := log.logged(); len(got) != 0 {
		t.Errorf("a nil store logged %v", got)
	}
}

var _ audit.Logger = (*spyLog)(nil)

var _ fullStore = (*spyStore)(nil)

// Check takes a Finder and nothing wider, so a store without one does not
// compile there.
var _ func(*token.Manager, context.Context, token.Finder, keyring.Secret, time.Time) (token.Grant, error) = (*token.Manager).Check
