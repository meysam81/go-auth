package audit_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

// eventCase is one row of the contract's event table.
type eventCase struct {
	populated audit.Event // every field set, or its boolean chosen on purpose
	zero      audit.Event
	kind      string
	refusal   bool
	fields    []string // in declaration order
}

// allEvents is the contract, written out: the code is compared with it and
// never the other way round. The order is that of testdata/slog.golden.
var allEvents = []eventCase{
	{
		populated: audit.SessionMinted{Subject: "sub-1", Family: "fam-1", Replaced: "fam-0", Methods: []amr.Method{amr.PWD, amr.OTP}},
		zero:      audit.SessionMinted{},
		kind:      "session_minted", refusal: false,
		fields: []string{"Subject", "Family", "Replaced", "Methods"},
	},
	{
		populated: audit.SessionRefused{Family: "fam-1", Reason: audit.ReasonMalformed},
		zero:      audit.SessionRefused{},
		kind:      "session_refused", refusal: true,
		fields: []string{"Family", "Reason"},
	},
	{
		populated: audit.SessionRefreshed{Subject: "sub-1", Family: "fam-1", Generation: math.MaxUint64, Replayed: true},
		zero:      audit.SessionRefreshed{},
		kind:      "session_refreshed", refusal: false,
		fields: []string{"Subject", "Family", "Generation", "Replayed"},
	},
	{
		populated: audit.SessionReuseDetected{Subject: "sub-1", Family: "fam-1"},
		zero:      audit.SessionReuseDetected{},
		kind:      "session_reuse_detected", refusal: true,
		fields: []string{"Subject", "Family"},
	},
	{
		populated: audit.SessionReauthenticated{Subject: "sub-1", Family: "fam-1", Methods: []amr.Method{amr.PWD, amr.OTP}},
		zero:      audit.SessionReauthenticated{},
		kind:      "session_reauthenticated", refusal: false,
		fields: []string{"Subject", "Family", "Methods"},
	},
	{
		populated: audit.SessionRevoked{Subject: "sub-1", Family: "fam-1"},
		zero:      audit.SessionRevoked{},
		kind:      "session_revoked", refusal: false,
		fields: []string{"Subject", "Family"},
	},
	{
		populated: audit.SubjectSessionsRevoked{Subject: "sub-1", Kept: "fam-2", Count: 3},
		zero:      audit.SubjectSessionsRevoked{},
		kind:      "subject_sessions_revoked", refusal: false,
		fields: []string{"Subject", "Kept", "Count"},
	},
	{
		populated: audit.SubjectSessionsPurged{Subject: "sub-1"},
		zero:      audit.SubjectSessionsPurged{},
		kind:      "subject_sessions_purged", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.TokenIssued{Purpose: "purpose-1", Subject: "sub-1"},
		zero:      audit.TokenIssued{},
		kind:      "token_issued", refusal: false,
		fields: []string{"Purpose", "Subject"},
	},
	{
		populated: audit.TokenConsumed{Purpose: "purpose-1", Subject: "sub-1"},
		zero:      audit.TokenConsumed{},
		kind:      "token_consumed", refusal: false,
		fields: []string{"Purpose", "Subject"},
	},
	{
		populated: audit.TokenRefused{Purpose: "purpose-1", Reason: audit.ReasonUnknown},
		zero:      audit.TokenRefused{},
		kind:      "token_refused", refusal: true,
		fields: []string{"Purpose", "Reason"},
	},
	{
		populated: audit.AttemptsExceeded{Budget: "budget-1", Scope: "scope-1", Decision: "decision-1"},
		zero:      audit.AttemptsExceeded{},
		kind:      "attempts_exceeded", refusal: true,
		fields: []string{"Budget", "Scope", "Decision"},
	},
	{
		populated: audit.TOTPEnrolled{Subject: "sub-1"},
		zero:      audit.TOTPEnrolled{},
		kind:      "totp_enrolled", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.TOTPConfirmed{Subject: "sub-1"},
		zero:      audit.TOTPConfirmed{},
		kind:      "totp_confirmed", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.TOTPVerified{Subject: "sub-1"},
		zero:      audit.TOTPVerified{},
		kind:      "totp_verified", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.TOTPRefused{Subject: "sub-1", Reason: audit.ReasonNotActive},
		zero:      audit.TOTPRefused{},
		kind:      "totp_refused", refusal: true,
		fields: []string{"Subject", "Reason"},
	},
	{
		populated: audit.TOTPDisabled{Subject: "sub-1", Reason: audit.ReasonExpired},
		zero:      audit.TOTPDisabled{},
		kind:      "totp_disabled", refusal: true,
		fields: []string{"Subject", "Reason"},
	},
	{
		populated: audit.TOTPRemoved{Subject: "sub-1"},
		zero:      audit.TOTPRemoved{},
		kind:      "totp_removed", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.RecoveryGenerated{Subject: "sub-1", Count: 3},
		zero:      audit.RecoveryGenerated{},
		kind:      "recovery_generated", refusal: false,
		fields: []string{"Subject", "Count"},
	},
	{
		populated: audit.RecoveryUsed{Subject: "sub-1", Remaining: 7},
		zero:      audit.RecoveryUsed{},
		kind:      "recovery_used", refusal: false,
		fields: []string{"Subject", "Remaining"},
	},
	{
		populated: audit.RecoveryRefused{Subject: "sub-1", Reason: audit.ReasonIdle},
		zero:      audit.RecoveryRefused{},
		kind:      "recovery_refused", refusal: true,
		fields: []string{"Subject", "Reason"},
	},
	{
		populated: audit.RecoveryRemoved{Subject: "sub-1"},
		zero:      audit.RecoveryRemoved{},
		kind:      "recovery_removed", refusal: false,
		fields: []string{"Subject"},
	},
	{
		populated: audit.PasswordRefused{Decision: "decision-1", Matched: true},
		zero:      audit.PasswordRefused{},
		kind:      "password_refused", refusal: true,
		fields: []string{"Decision", "Matched"},
	},
	{
		populated: audit.PasswordSucceeded{},
		zero:      audit.PasswordSucceeded{},
		kind:      "password_succeeded", refusal: false,
		fields: []string{},
	},
	{
		populated: audit.StepUpMarked{},
		zero:      audit.StepUpMarked{},
		kind:      "step_up_marked", refusal: true,
		fields: []string{},
	},
	{
		populated: audit.StepUpLifted{},
		zero:      audit.StepUpLifted{},
		kind:      "step_up_lifted", refusal: false,
		fields: []string{},
	},
	{
		populated: audit.ChallengeStarted{Subject: "sub-1", Class: "class-1", Action: "action-1"},
		zero:      audit.ChallengeStarted{},
		kind:      "challenge_started", refusal: false,
		fields: []string{"Subject", "Class", "Action"},
	},
	{
		populated: audit.ChallengeCompleted{Subject: "sub-1", Class: "class-1", Action: "action-1", Methods: []amr.Method{amr.PWD, amr.OTP}},
		zero:      audit.ChallengeCompleted{},
		kind:      "challenge_completed", refusal: false,
		fields: []string{"Subject", "Class", "Action", "Methods"},
	},
	{
		populated: audit.ChallengeRefused{Subject: "sub-1", Class: "class-1", Reason: audit.ReasonUsed},
		zero:      audit.ChallengeRefused{},
		kind:      "challenge_refused", refusal: true,
		fields: []string{"Subject", "Class", "Reason"},
	},
	{
		populated: audit.PasskeyRegistered{Subject: "sub-1", CredentialRef: "ref-1", UserVerified: true},
		zero:      audit.PasskeyRegistered{},
		kind:      "passkey_registered", refusal: false,
		fields: []string{"Subject", "CredentialRef", "UserVerified"},
	},
	{
		populated: audit.PasskeySignedIn{Subject: "sub-1", CredentialRef: "ref-1", UserVerified: true, CounterRegressed: false},
		zero:      audit.PasskeySignedIn{},
		kind:      "passkey_signed_in", refusal: false,
		fields: []string{"Subject", "CredentialRef", "UserVerified", "CounterRegressed"},
	},
	{
		populated: audit.SecondFactorVerified{Subject: "sub-1", CredentialRef: "ref-1", UserVerified: false, CounterRegressed: true},
		zero:      audit.SecondFactorVerified{},
		kind:      "second_factor_verified", refusal: false,
		fields: []string{"Subject", "CredentialRef", "UserVerified", "CounterRegressed"},
	},
	{
		populated: audit.WebAuthnRefused{Purpose: "purpose-1", Subject: "sub-1", Reason: audit.ReasonCredentialChanged},
		zero:      audit.WebAuthnRefused{},
		kind:      "webauthn_refused", refusal: true,
		fields: []string{"Purpose", "Subject", "Reason"},
	},
	{
		populated: audit.PasskeyCloneSuspected{Subject: "sub-1", CredentialRef: "ref-1", New: true},
		zero:      audit.PasskeyCloneSuspected{},
		kind:      "passkey_clone_suspected", refusal: true,
		fields: []string{"Subject", "CredentialRef", "New"},
	},
	{
		populated: audit.FederationStarted{Provider: "provider-1", Purpose: "purpose-1"},
		zero:      audit.FederationStarted{},
		kind:      "federation_started", refusal: false,
		fields: []string{"Provider", "Purpose"},
	},
	{
		populated: audit.FederationVerified{Provider: "provider-1", Purpose: "purpose-1"},
		zero:      audit.FederationVerified{},
		kind:      "federation_verified", refusal: false,
		fields: []string{"Provider", "Purpose"},
	},
	{
		populated: audit.FederationRefused{Provider: "provider-1", Reason: audit.ReasonMintRaced},
		zero:      audit.FederationRefused{},
		kind:      "federation_refused", refusal: true,
		fields: []string{"Provider", "Reason"},
	},
	{
		populated: audit.RequestRefused{Reason: audit.ReasonNotAdmitted},
		zero:      audit.RequestRefused{},
		kind:      "request_refused", refusal: true,
		fields: []string{"Reason"},
	},
}

// allReasons is the closed set of refusal causes by constant name.
func allReasons() map[string]string {
	return map[string]string{ //nolint:gosec // G101: names of refusal causes, not credentials
		"ReasonMalformed":         "malformed",
		"ReasonUnknown":           "unknown",
		"ReasonNotActive":         "not_active",
		"ReasonExpired":           "expired",
		"ReasonIdle":              "idle",
		"ReasonUsed":              "used",
		"ReasonCredentialChanged": "credential_changed",
		"ReasonMintRaced":         "mint_raced",
		"ReasonNotAdmitted":       "not_admitted",
		"ReasonFactorRequired":    "factor_required",
		"ReasonLocked":            "locked",
		"ReasonReplayed":          "replayed",
		"ReasonFlow":              "flow",
		"ReasonBinding":           "binding",
		"ReasonSignature":         "signature",
		"ReasonClaims":            "claims",
		"ReasonProvider":          "provider",
		"ReasonInput":             "input",
		"ReasonSubject":           "subject",
		"ReasonOrigin":            "origin",
		"ReasonFetchSite":         "fetch_site",
		"ReasonTooManyFailures":   "too_many_failures",
	}
}

// fieldNames are the only names an event field may have. A new one is a
// decision about what a log may hold, so it is added here by hand.
var fieldNames = []string{
	"Subject", "Family", "Replaced", "Methods", "Reason", "Generation", "Replayed", "Kept", "Count",
	"Purpose", "Budget", "Scope", "Decision", "Remaining", "Class", "Action", "CredentialRef",
	"UserVerified", "CounterRegressed", "New", "Matched", "Provider",
}

// declared is what the package's own source declares, so that a new event or
// constant cannot be left out of the tables above unnoticed.
type declared struct {
	events []string          // types with a sealed method
	consts map[string]string // every exported constant and its value
}

// parseSources parses the package's files, tests left out, by file name.
func parseSources(t *testing.T) map[string]*ast.File {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = file
	}
	return files
}

func parseDeclared(t *testing.T) declared {
	t.Helper()
	d := declared{consts: map[string]string{}}
	for _, file := range parseSources(t) {
		for _, decl := range file.Decls {
			d.add(t, decl)
		}
	}
	slices.Sort(d.events)
	return d
}

func (d *declared) add(t *testing.T, decl ast.Decl) {
	t.Helper()
	switch decl := decl.(type) {
	case *ast.FuncDecl:
		if decl.Name.Name != "sealed" || decl.Recv == nil {
			return
		}
		recv, ok := decl.Recv.List[0].Type.(*ast.Ident)
		if !ok {
			t.Fatalf("sealed has a pointer receiver at offset %d; an event is passed by value", decl.Pos())
		}
		d.events = append(d.events, recv.Name)
	case *ast.GenDecl:
		if decl.Tok != token.CONST {
			return
		}
		for _, spec := range decl.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || len(value.Names) != 1 || len(value.Values) != 1 {
				t.Fatalf("constant at offset %d: one name and one value per line", spec.Pos())
			}
			if !value.Names[0].IsExported() {
				continue
			}
			lit, ok := value.Values[0].(*ast.BasicLit)
			if !ok {
				t.Fatalf("constant %s is not a literal", value.Names[0].Name)
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			d.consts[value.Names[0].Name] = text
		}
	}
}

func TestEvents_KindsUniqueAndLevels(t *testing.T) {
	t.Parallel()
	names := make([]string, 0, len(allEvents))
	seen := map[audit.Kind]string{}
	wantConsts := map[string]string{"NoKind": "", "NoReason": ""}
	maps.Copy(wantConsts, allReasons())
	for _, c := range allEvents {
		name := reflect.TypeOf(c.zero).Name()
		names = append(names, name)
		wantConsts["Kind"+name] = c.kind
		for _, e := range []audit.Event{c.zero, c.populated} {
			if got := e.Kind(); string(got) != c.kind || got == audit.NoKind {
				t.Errorf("%s: Kind() = %q, want %q", name, got, c.kind)
			}
			if got := e.Refusal(); got != c.refusal {
				t.Errorf("%s: Refusal() = %t, want %t", name, got, c.refusal)
			}
		}
		if other, dup := seen[c.zero.Kind()]; dup {
			t.Errorf("%s and %s share the kind %q", name, other, c.zero.Kind())
		}
		seen[c.zero.Kind()] = name
	}

	src := parseDeclared(t)
	slices.Sort(names)
	if !slices.Equal(src.events, names) {
		t.Errorf("events declared:\n%v\nevents listed:\n%v", src.events, names)
	}
	if !maps.Equal(src.consts, wantConsts) {
		t.Errorf("constants declared:\n%v\nwant:\n%v", src.consts, wantConsts)
	}
}

// Every declared event type carries the marker that closes the vocabulary, and
// the marker can be called on a zero and on a populated value. A type that is
// declared and not listed fails here.
func TestEvents_MarkerOnEveryType(t *testing.T) {
	t.Parallel()
	called := make([]string, 0, len(allEvents))
	for _, c := range allEvents {
		for _, e := range []audit.Event{c.zero, c.populated} {
			audit.CallSealed(e)
		}
		called = append(called, reflect.TypeOf(c.zero).Name())
	}
	slices.Sort(called)
	if declared := parseDeclared(t).events; !slices.Equal(called, declared) {
		t.Errorf("marker called on:\n%v\nevents declared:\n%v", called, declared)
	}
}

// outsideEvent has every exported method of an event and a field none may have.
type outsideEvent struct{ Password string }

func (outsideEvent) Kind() audit.Kind { return "outside" }
func (outsideEvent) Refusal() bool    { return false }

// The vocabulary is closed: a type from another package is no Event, so that no
// caller can hand a Logger a field that carries a credential (CWE-532).
func TestEvent_RefusesOutsideType(t *testing.T) {
	t.Parallel()
	e := any(outsideEvent{Password: "hunter2"})
	if _, ok := e.(audit.Event); ok {
		t.Error("a type declared outside the package is an Event")
	}
}

// A struct that embeds an event is sealed by promotion: it would be an Event
// with fields nobody reviewed, and the tests that list the events by their own
// sealed methods would not see it (CWE-532).
func TestEvents_NoStructEmbedsAnother(t *testing.T) {
	t.Parallel()
	for name, file := range parseSources(t) {
		ast.Inspect(file, func(n ast.Node) bool {
			s, ok := n.(*ast.StructType)
			if !ok {
				return true
			}
			for _, f := range s.Fields.List {
				if len(f.Names) == 0 {
					t.Errorf("%s: a struct embeds %s", name, types.ExprString(f.Type))
				}
			}
			return true
		})
	}
}

// A struct that embeds an event is promoted to an event without declaring
// sealed itself, so the search for sealed methods does not see it. Every struct
// but the adapter and the discarding logger must therefore be a listed event.
func TestEvents_EveryStructIsListed(t *testing.T) {
	t.Parallel()
	var declared []string
	for _, file := range parseSources(t) {
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || spec.Name.Name == "Slog" || spec.Name.Name == "discard" {
				return true
			}
			if _, ok := spec.Type.(*ast.StructType); ok {
				declared = append(declared, spec.Name.Name)
			}
			return true
		})
	}
	listed := make([]string, 0, len(allEvents))
	for _, c := range allEvents {
		listed = append(listed, reflect.TypeOf(c.zero).Name())
	}
	slices.Sort(declared)
	slices.Sort(listed)
	if !slices.Equal(declared, listed) {
		t.Errorf("structs declared:\n%v\nevents listed:\n%v", declared, listed)
	}
}

// A field that can hold free-form or structured data is where a credential ends
// up in a log (OWASP ASVS 16.2.5, CWE-532). A field of a new type or name fails
// here until somebody has reviewed it.
func TestEvents_NoFieldCanCarryCredentialMaterial(t *testing.T) {
	t.Parallel()
	allowed := []reflect.Type{
		reflect.TypeFor[string](),
		reflect.TypeFor[audit.Reason](),
		reflect.TypeFor[int](),
		reflect.TypeFor[uint64](),
		reflect.TypeFor[bool](),
		reflect.TypeFor[[]amr.Method](),
	}
	used := map[string]bool{}
	for _, c := range allEvents {
		typ := reflect.TypeOf(c.zero)
		if typ.Kind() != reflect.Struct {
			t.Errorf("%s is a %s, want a struct", typ, typ.Kind())
			continue
		}
		got := make([]string, 0, typ.NumField())
		for i := range typ.NumField() {
			f := typ.Field(i)
			got = append(got, f.Name)
			used[f.Name] = true
			if !f.IsExported() || f.Anonymous {
				t.Errorf("%s.%s is unexported or embedded", typ.Name(), f.Name)
			}
			if !slices.Contains(allowed, f.Type) {
				t.Errorf("%s.%s has type %s, which no event field may have", typ.Name(), f.Name, f.Type)
			}
			if !slices.Contains(fieldNames, f.Name) {
				t.Errorf("%s.%s is not a reviewed field name", typ.Name(), f.Name)
			}
		}
		if !slices.Equal(got, c.fields) {
			t.Errorf("%s has the fields %v, want %v", typ.Name(), got, c.fields)
		}
	}
	if len(used) != len(fieldNames) {
		t.Errorf("%d field names in use, %d reviewed", len(used), len(fieldNames))
	}
}

func TestReasons_ClosedSet(t *testing.T) {
	t.Parallel()
	if audit.NoReason != "" {
		t.Errorf("NoReason = %q, want the empty string", audit.NoReason)
	}
	want := allReasons()
	got := map[string]string{}
	seen := map[string]string{}
	for name, value := range parseDeclared(t).consts {
		if !strings.HasPrefix(name, "Reason") {
			continue
		}
		got[name] = value
		if value == "" {
			t.Errorf("%s is empty: only NoReason is", name)
		}
		if other, dup := seen[value]; dup {
			t.Errorf("%s and %s share the value %q", name, other, value)
		}
		seen[value] = name
	}
	if !maps.Equal(got, want) {
		t.Errorf("reasons declared:\n%v\nwant:\n%v", got, want)
	}
}
