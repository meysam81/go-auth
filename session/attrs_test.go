package session_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// spellings returns how fmt, json and slog could show data.
func spellings(data []byte) []string {
	decimal := strings.Trim(fmt.Sprintf("%d", data), "[]")
	quoted := strconv.Quote(string(data))
	hexed := hex.EncodeToString(data)
	goSyntax := make([]string, 0, len(data))
	for _, b := range data {
		goSyntax = append(goSyntax, fmt.Sprintf("0x%x", b))
	}
	return []string{
		string(data), quoted[1 : len(quoted)-1], hexed, strings.ToUpper(hexed), decimal, strings.ReplaceAll(decimal, " ", ","),
		strings.Join(goSyntax, ", "),
		base64.StdEncoding.EncodeToString(data), base64.RawStdEncoding.EncodeToString(data), base64.RawURLEncoding.EncodeToString(data),
	}
}

// shows returns the spelling of data found in text, or "".
func shows(text string, data []byte) string {
	for _, s := range spellings(data) {
		if strings.Contains(text, s) {
			return s
		}
	}
	return ""
}

// The attack: a session is logged, or sent to a client as JSON, and with it what
// the application kept private in its attributes (CWE-532).
func TestSession_MarshalAndJSONLogHideAttrs(t *testing.T) {
	t.Parallel()
	data := []byte("opened from kiosk number 7421")
	a := session.Attrs{Version: 31337, Data: data, Rev: 5}
	s := session.Session{Family: "family", Attrs: a}
	token := randomID(t, "") + randomID(t, "")
	issued := session.Issued{Token: keyring.NewSecret(token), Session: s}
	values := map[string]any{
		"Attrs": a, "*Attrs": &a, "Session": s, "*Session": &s, "Issued": issued, "*Issued": &issued,
		"[]Attrs": []session.Attrs{a}, "[]Session": []session.Session{s}, "[]Issued": []session.Issued{issued},
		"map": map[string]session.Session{"s": s}, "MintRequest": session.MintRequest{Attrs: a},
	}
	for name, v := range values {
		// fmt calls no method for %p and %w on a value that is neither a pointer nor
		// an error; go vet reports both.
		texts := make([]string, 0, 128)
		for _, verb := range "vsqxX" + "dobc" + "eEfFgG" + "tTU" {
			for _, flags := range []string{"", "+", "#", " ", "+#", "40"} {
				texts = append(texts, fmt.Sprintf("%"+flags+string(verb), v))
			}
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, string(raw), fmt.Errorf("refused: %w: %v", errors.New("x"), v).Error())
		var buf bytes.Buffer
		slog.New(slog.NewTextHandler(&buf, nil)).Info("m", "v", v)
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("m", "v", v)
		texts = append(texts, buf.String())
		for _, text := range texts {
			if found := shows(text, data); found != "" {
				t.Errorf("%s shows the attributes as %q: %.200s", name, found, text)
			}
			if strings.Contains(text, token) {
				t.Errorf("%s shows the token: %.200s", name, text)
			}
		}
		for _, text := range []string{fmt.Sprint(v), string(raw), buf.String()} {
			if strings.HasPrefix(name, "*") && !strings.Contains(text, "{") && name != "*Attrs" {
				continue // the address of a struct
			}
			if !strings.Contains(text, "31337") || !strings.Contains(text, "29") {
				t.Errorf("%s does not say the version and the length: %.300s", name, text)
			}
		}
	}
	if got := issued.Token.String(); got != "[redacted]" {
		t.Errorf("Issued.Token prints %q", got)
	}
	// The search finds each spelling when it is there.
	type bare struct {
		Version uint16
		Data    []byte
	}
	leak := bare{31337, data}
	raw, err := json.Marshal(leak)
	if err != nil {
		t.Fatal(err)
	}
	texts := make([]string, 0, 7)
	texts = append(texts, string(raw))
	for _, verb := range []string{"%v", "%#v", "%x", "%X", "%s", "%q"} {
		texts = append(texts, fmt.Sprintf(verb, leak))
	}
	for _, text := range texts {
		if shows(text, data) == "" {
			t.Errorf("the search misses a planted leak: %.200s", text)
		}
	}
	if a.String() != a.GoString() || a.LogValue().Kind() != slog.KindGroup {
		t.Errorf("String %q, GoString %q, LogValue %v", a.String(), a.GoString(), a.LogValue())
	}
}

func TestSetAttrs_CompareAndSet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	first := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: []byte("one")} })
	set := func(s session.Session, a session.Attrs) error { return w.m.SetAttrs(w.ctx, w.st, s, a, base) }
	next := session.Attrs{Version: 2, Data: []byte("two"), Rev: first.Session.Attrs.Rev}
	if err := set(first.Session, next); err != nil {
		t.Fatal(err)
	}
	s, err := w.verify(first.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	if string(s.Attrs.Data) != "two" || s.Attrs.Version != 2 || s.Attrs.Rev == next.Rev {
		t.Fatalf("attributes = %d %q at %d", s.Attrs.Version, s.Attrs.Data, s.Attrs.Rev)
	}
	requireOnly(t, "a stale revision", set(first.Session, next), session.ErrConflict)
	requireOnly(t, "a revision that was never read", set(s, session.Attrs{Data: []byte("x")}), session.ErrConflict)

	w.forget()
	long := session.Attrs{Data: make([]byte, 4097), Rev: s.Attrs.Rev}
	requireInfra(t, "4097 bytes", set(s, long))
	requireInfra(t, "no family", set(session.Session{Subject: w.subject}, next))
	requireInfra(t, "no subject", set(session.Session{Family: s.Family}, next))
	w.requireCalls("attributes nobody can store")
	long.Data = long.Data[:4096]
	if err = set(s, long); err != nil {
		t.Fatalf("4096 bytes: %v", err)
	}
	if s, err = w.verify(first.Token, base); err != nil || !bytes.Equal(s.Attrs.Data, long.Data) {
		t.Fatalf("4096 bytes do not come back: %v", err)
	}
	if err = w.m.Revoke(w.ctx, w.st, w.subject, s.Family, base); err != nil {
		t.Fatal(err)
	}
	requireOnly(t, "an ended family", set(s, session.Attrs{Rev: s.Attrs.Rev}), session.ErrConflict)
	w.tape.fail("SetAttrs", 1, before)
	requireInfra(t, "a store that fails", set(s, session.Attrs{Rev: s.Attrs.Rev}))
}

// Attributes belong to one sign-in. Were they carried over, what was noted about
// one browser would mark the next.
func TestAttrs_NeverCarriedOver(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	first := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: []byte("one")} })
	second := w.mint(func(r *session.MintRequest) { r.Replaces = first.Session.Family })
	s, err := w.verify(second.Token, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Attrs.Data) != 0 || s.Attrs.Version != 0 || len(second.Session.Attrs.Data) != 0 {
		t.Fatalf("a new sign-in has the attributes of the one it replaced: %+v", s.Attrs)
	}
	if r := w.record(first.Session.Family); len(r.Attrs) != 0 {
		t.Fatal("the replaced session still holds its attributes")
	}
}

func TestFormat_SealedAttrs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 0x0102, Data: []byte("data")} })
	r := w.record(i.Session.Family)
	owner := func(subject, family string, version uint16) []byte {
		return keyring.Frame([]byte(subject), []byte(family), binary.BigEndian.AppendUint16(nil, version))
	}
	got, err := w.ring.Open("session.attrs", owner(w.subject, r.Family, 0x0102), r.Attrs)
	if err != nil || string(got) != "data" {
		t.Fatalf("the attributes do not open under the documented owner: %q, %v", got, err)
	}
	for _, other := range [][]byte{owner("other", r.Family, 0x0102), owner(w.subject, "other", 0x0102), owner(w.subject, r.Family, 0x0201)} {
		if _, err = w.ring.Open("session.attrs", other, r.Attrs); err == nil {
			t.Error("the attributes open for another owner")
		}
	}
	if r.AttrsVersion != 0x0102 || slices.Equal(r.Attrs, []byte("data")) {
		t.Errorf("version %d", r.AttrsVersion)
	}
	if none := w.record(w.mint().Session.Family); len(none.Attrs) != 0 {
		t.Error("a mint without attributes stored some")
	}
	empty := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 9} })
	if s, err := w.verify(empty.Token, base); err != nil || s.Attrs.Version != 9 || len(s.Attrs.Data) != 0 {
		t.Errorf("a version without data = %+v, %v", s.Attrs, err)
	}
}

// Attributes are written by compare-and-set on a revision the caller has read.
// A request that never read one carries 0 and loses.
func TestSetAttrs_UnreadRevisionIsAConflict(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	err := w.m.SetAttrs(w.ctx, w.st, i.Session, session.Attrs{Version: 1, Data: []byte("unread")}, base)
	if !errors.Is(err, session.ErrConflict) {
		t.Errorf("SetAttrs with revision 0 = %v, want ErrConflict", err)
	}
}
