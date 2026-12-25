package recovery_test

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

// canonicalOf is the 16 characters of a code as it is shown.
func canonicalOf(tb testing.TB, shown keyring.Secret) string {
	tb.Helper()
	code, ok := recovery.Normalise(shown.Reveal())
	if !ok {
		tb.Fatal("a generated code is not one")
	}
	return code
}

// rawOf is the 10 bytes behind a canonical code.
func rawOf(tb testing.TB, canonical string) []byte {
	tb.Helper()
	raw, err := base32.NewEncoding(crockford()).WithPadding(base32.NoPadding).DecodeString(canonical)
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}

func TestGenerate_SheetIsExact(t *testing.T) {
	t.Parallel()
	for _, n := range []int{8, 20} {
		s := newScene(t)
		s.cfg.Count = n
		s.m = newManager(t, s.cfg)
		g := s.generated(t, subject)
		if trace := s.st.trace(); trace != "Replace" {
			t.Fatalf("store calls %q, want one Replace", trace)
		}
		c := s.st.made()[0]
		at := now.Truncate(time.Microsecond)
		if c.sheet.Subject != subject || c.sheet.ID != g.SheetID || len(c.sheet.Digests) != n || !c.sheet.CreatedAt.Equal(at) || !c.now.Equal(at) {
			t.Errorf("Replace got the sheet %+v at %v", c.sheet, c.now)
		}
		if len(g.Codes) != n {
			t.Errorf("%d codes came back, want %d", len(g.Codes), n)
		}
		for _, code := range g.Codes {
			if shown := code.Reveal(); shown != recovery.Display(canonicalOf(t, code)) {
				t.Errorf("a code is not shown in four groups of four: %d bytes", len(shown))
			}
		}
		s.wantEvents(t, "Generate", audit.RecoveryGenerated{Subject: subject, Count: n})
	}
}

// seenBits notes which bits were seen set and clear.
type seenBits struct{ set, clear []byte }

func (b *seenBits) add(raw []byte) {
	if b.set == nil {
		b.set, b.clear = make([]byte, len(raw)), make([]byte, len(raw))
	}
	for i := range raw {
		b.set[i] |= raw[i]
		b.clear[i] |= ^raw[i]
	}
}

func (b *seenBits) all() bool {
	for i := range b.set {
		if b.set[i] != 0xff || b.clear[i] != 0xff {
			return false
		}
	}
	return len(b.set) > 0
}

// The attack: guess a code whose bits are not all random (CWE-330).
func TestGenerate_CodesAndIDsAreRandom(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	seen := map[string]bool{}
	var codes, ids seenBits
	for range 1000 {
		g := s.generated(t, subject)
		id, err := base64.RawURLEncoding.DecodeString(g.SheetID)
		if err != nil || len(id) != 16 || len(g.SheetID) != 22 {
			t.Fatalf("the sheet id %q is not 16 bytes in base64url: %v", g.SheetID, err)
		}
		ids.add(id)
		values := append(make([]string, 0, 1+len(g.Codes)), g.SheetID)
		for _, code := range g.Codes {
			canonical := canonicalOf(t, code)
			raw := rawOf(t, canonical)
			if len(raw) != 10 {
				t.Fatalf("a code has %d bytes, want 10", len(raw))
			}
			codes.add(raw)
			values = append(values, canonical)
		}
		for _, v := range values {
			if seen[v] {
				t.Fatal("a code or an id was drawn twice")
			}
			seen[v] = true
		}
	}
	if !codes.all() || !ids.all() {
		t.Error("a bit never changes")
	}
}

// The stored value is a persisted format: another message or purpose voids every
// sheet there is.
func TestGenerate_DigestIsPinned(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	for i, d := range s.st.made()[0].digests {
		message := binary.BigEndian.AppendUint32(nil, uint32(len(subject)))
		message = append(message, subject...)
		message = append(message, 0, 0, 0, 16)
		message = append(message, canonicalOf(t, g.Codes[i])...)
		want, err := s.cfg.Ring.Digest("recovery.code", message)
		if err != nil {
			t.Fatal(err)
		}
		if id, _ := d.KeyID(); !d.Equal(want) || id != "k1" {
			t.Errorf("code %d: the stored digest is not that of the framed subject and code, or names the key %q", i, id)
		}
	}
}

// spellings are the forms in which a code could leak: as shown, canonical, its
// bytes and their hex.
func spellings(tb testing.TB, shown keyring.Secret) []string {
	tb.Helper()
	canonical := canonicalOf(tb, shown)
	raw := rawOf(tb, canonical)
	return []string{shown.Reveal(), canonical, strings.ToLower(canonical), string(raw), hex.EncodeToString(raw), hex.EncodeToString([]byte(canonical))}
}

// holding returns the first of the forbidden strings that text holds, or "".
func holding(text string, forbidden []string) string {
	for _, f := range forbidden {
		if strings.Contains(text, f) {
			return f
		}
	}
	return ""
}

// text is every argument of a store call.
func (c *call) text() string {
	all := c.method + "\n" + c.subject + "\n" + c.sheet.Subject + "\n" + c.sheet.ID + "\n" + c.now.String()
	for _, d := range append(append([]keyring.Digest(nil), c.digests...), c.sheet.Digests...) {
		all += "\n" + string(d) + "\n" + hex.EncodeToString(d)
	}
	return all
}

// The attack: read the database and use what is in it (F-05, F-06; CWE-257).
func TestGenerate_CodeNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	forbidden := make([]string, 0, 6*len(g.Codes))
	for _, code := range g.Codes {
		forbidden = append(forbidden, spellings(t, code)...)
	}
	for _, code := range g.Codes {
		if err := s.m.Check(t.Context(), s.st, subject, code.Reveal(), now); err != nil {
			t.Fatal(err)
		}
		s.spend(t, "a code", subject, code.Reveal())
	}
	if err := s.m.Remove(t.Context(), s.st, subject, now); err != nil {
		t.Fatal(err)
	}
	calls := s.st.made()
	if len(calls) != 2+2*len(g.Codes) {
		t.Fatalf("%d store calls", len(calls))
	}
	for i := range calls {
		if holding(calls[i].text(), forbidden) != "" {
			t.Errorf("an argument of %s holds a code", calls[i].method)
		}
	}
	for i, planted := range forbidden { // the search finds what it looks for
		c := call{digests: []keyring.Digest{keyring.Digest("x" + planted)}}
		if holding(c.text(), forbidden) == "" {
			t.Errorf("a planted copy, form %d, was not found", i)
		}
	}
}

// The attack: read the codes in a log (CWE-532).
func TestGenerated_PrintsNoCode(t *testing.T) {
	t.Parallel()
	g := newScene(t).generated(t, subject)
	encoded, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("generated", "sheet", g, "codes", g.Codes) //nolint:sloglint // the point is to log it
	printed := fmt.Sprintf("%v %+v %#v %s", g, g, g, g.Codes) + string(encoded) + logged.String()
	if !strings.Contains(printed, g.SheetID) {
		t.Error("nothing was printed")
	}
	for _, code := range g.Codes {
		if holding(printed, spellings(t, code)) != "" {
			t.Error("a printed sheet holds a code")
		}
	}
}

// The attack: keep a photo of a sheet that its owner has replaced.
func TestReplacedSheetCodesRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	old := s.generated(t, subject)
	s.spend(t, "a code of the old sheet", subject, old.Codes[0].Reveal())
	fresh := s.generated(t, subject)
	for _, code := range old.Codes {
		s.refused(t, "a code of the old sheet", subject, code.Reveal(), audit.ReasonUnknown)
	}
	for i, code := range fresh.Codes {
		if err := s.m.Check(t.Context(), s.st, subject, code.Reveal(), now); err != nil {
			t.Fatalf("a code of the new sheet: Check: %v", err)
		}
		if got := s.spend(t, "a code of the new sheet", subject, code.Reveal()); got.Remaining != count-1-i {
			t.Errorf("code %d of the new sheet left %d", i, got.Remaining)
		}
	}
}

// Every new sheet ends the sessions that the old one was held in.
func TestFingerprintInputs_NewSheetIDIsNew(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	seen := map[string]bool{}
	var proof amr.Proof
	for round := range 10 {
		g := s.generated(t, subject)
		in := recovery.FingerprintInputs(s.held(t, subject))
		if seen[g.SheetID] || !in.Contains([]byte(g.SheetID)) || len(in.IDs()) != 1 {
			t.Fatalf("sheet %d: ids %q, want a new one", round, in.IDs())
		}
		seen[g.SheetID] = true
		if round > 0 {
			if in.Contains(proof.ID) {
				t.Error("the proof of the old sheet names a held one")
			}
			proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, proof}
			if policy().Backed([]amr.Method{amr.PWD, written}, proofs, stateWith(in)) {
				t.Error("a sign-in with a code of the old sheet is still backed")
			}
		}
		proof = s.spend(t, "a code", subject, g.Codes[0].Reveal()).Proof
	}
}
