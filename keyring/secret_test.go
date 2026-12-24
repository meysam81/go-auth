package keyring_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"iter"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

var (
	_ fmt.Formatter  = keyring.Secret{}
	_ fmt.Stringer   = keyring.Secret{}
	_ fmt.GoStringer = keyring.Secret{}
	_ slog.LogValuer = keyring.Secret{}
	_ json.Marshaler = keyring.Secret{}
)

const (
	redacted = "[redacted]"

	// printed is the value the leak search looks for. Its quote makes the quoted
	// spelling differ from the raw one, and its first bytes make the two base64
	// alphabets differ.
	printed = `~~~???"Zk7qLw2XbR9_tVnE4mHs-JcAyUdPf0G`
)

type needle struct{ name, text string }

// needles returns every spelling of value the leak search looks for.
func needles(value string) []needle {
	head := []byte(value[:8])
	quoted := strconv.Quote(value[:8])
	found := append(make([]needle, 0, 18),
		needle{"raw", value[:8]},
		needle{"quoted", quoted[1 : len(quoted)-1]},
		needle{"hex", fmt.Sprintf("%x", head)},
		needle{"HEX", fmt.Sprintf("%X", head)},
		needle{"hex spaced", fmt.Sprintf("% x", head)},
		needle{"HEX spaced", fmt.Sprintf("% X", head)},
		needle{"decimal", inner(fmt.Sprintf("%d", head))},
		needle{"octal", inner(fmt.Sprintf("%o", head))},
		needle{"binary", inner(fmt.Sprintf("%b", head))},
		needle{"unicode", inner(fmt.Sprintf("%U", head))},
		needle{"characters", inner(fmt.Sprintf("%c", head))},
		needle{"go literal", strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", head), "[]byte{"), "}")},
	)
	// Nine bytes encode to twelve whole characters, and three offsets cover
	// every alignment the value can have inside a longer encoded text.
	for offset := range 3 {
		window := []byte(value[offset : offset+9])
		found = append(found,
			needle{fmt.Sprintf("base64 +%d", offset), base64.RawStdEncoding.EncodeToString(window)},
			needle{fmt.Sprintf("base64url +%d", offset), base64.RawURLEncoding.EncodeToString(window)},
		)
	}
	return found
}

// spellings returns the names of the needles that out holds.
func spellings(out string, search []needle) []string {
	var found []string
	for _, n := range search {
		if strings.Contains(out, n.text) {
			found = append(found, n.name)
		}
	}
	return found
}

// inner drops the brackets fmt puts around a slice.
func inner(s string) string { return strings.Trim(s, "[]") }

const verbs = "vsqdxXoObcteEfFgGUpT"

var flags = []string{"", "+", "#", " ", "0", "-", "+#", "50", ".3"}

// outputs yields v under every fmt verb and flag, both slog handlers and JSON.
func outputs(v any) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, verb := range verbs {
			for _, flag := range flags {
				format := "%" + flag + string(verb)
				if !yield(format, fmt.Sprintf(format, v)) {
					return
				}
			}
		}
		wrap := "%w"
		if !yield("Errorf %w", fmt.Errorf(wrap, v).Error()) {
			return
		}
		var text, structured bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&text, nil), slog.NewJSONHandler(&structured, nil)} {
			slog.New(h).Info("m", "k", v, slog.Group("g", "k", v))
		}
		if !yield("slog text", text.String()) || !yield("slog json", structured.String()) {
			return
		}
		encoded, err := json.Marshal(v)
		yield("json", fmt.Sprintf("%s %v", encoded, err))
	}
}

type exported[T any] struct{ V T }

type hidden[T any] struct{ v T }

// holders returns v bare, in an exported and in an unexported field, each by
// value and by pointer.
func holders[T any](v T) map[string]any {
	return map[string]any{
		"bare":      v,
		"*bare":     &v,
		"exported":  exported[T]{v},
		"*exported": &exported[T]{v},
		"hidden":    hidden[T]{v},
		"*hidden":   &hidden[T]{v},
	}
}

// Attack: a secret reaches a log line through a verb, a flag, a container or an
// encoder nobody thought of (CWE-532).
func TestSecret_NeverPrints(t *testing.T) {
	t.Parallel()

	search := needles(printed)
	secret := keyring.NewSecret(printed)
	k := keyring.Key{ID: "k1", Secret: secret, State: keyring.Active}
	ring := mustRing(t, k)
	values := map[string]map[string]any{
		"Secret":            holders(secret),
		"*Secret":           holders(&secret),
		"[]Secret":          holders([]keyring.Secret{secret}),
		"map[string]Secret": holders(map[string]keyring.Secret{"k": secret}),
		"Key":               holders(k),
		"*Key":              holders(&k),
		"[]Key":             holders([]keyring.Key{k}),
		"Ring":              holders(*ring),
		"*Ring":             holders(ring),
	}
	for name, held := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for holder, v := range held {
				for encoder, out := range outputs(v) {
					if found := spellings(out, search); found != nil {
						t.Errorf("%s under %s shows the secret as %v: %s", holder, encoder, found, out)
					}
				}
			}
		})
	}

	t.Run("exact", func(t *testing.T) {
		t.Parallel()
		for name, s := range map[string]keyring.Secret{"set": secret, "zero": {}, "empty": keyring.NewSecret("")} {
			for _, verb := range verbs {
				if verb == 'T' || verb == 'p' {
					continue // fmt answers these two before it asks the value
				}
				for _, flag := range flags {
					format := "%" + flag + string(verb)
					if got := fmt.Sprintf(format, s); got != redacted {
						t.Errorf("%s secret under %s = %q, want %q", name, format, got, redacted)
					}
					if got := fmt.Sprintf(format, &s); got != redacted {
						t.Errorf("pointer to %s secret under %s = %q, want %q", name, format, got, redacted)
					}
				}
				format := "%" + string(verb)
				if got := fmt.Sprintf(format, exported[keyring.Secret]{s}); got != "{"+redacted+"}" {
					t.Errorf("%s secret in an exported field under %s = %q", name, format, got)
				}
			}
			for want, v := range map[string]any{
				`"[redacted]"`:       s,
				`{"V":"[redacted]"}`: exported[keyring.Secret]{s},
			} {
				got, err := json.Marshal(v)
				if err != nil || string(got) != want {
					t.Errorf("json.Marshal of the %s secret = %s, %v, want %s", name, got, err, want)
				}
			}
		}
	})

	// The search and the walker must find what they claim to look for.
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		asJSON := func(v any) string {
			out, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		}
		raw := []byte(printed)
		for _, c := range []struct{ want, out string }{
			{"raw", "x" + printed},
			{"quoted", fmt.Sprintf("%q", printed)},
			{"quoted", asJSON(printed)},
			{"hex", fmt.Sprintf("%x", printed)},
			{"HEX", fmt.Sprintf("%X", printed)},
			{"hex spaced", fmt.Sprintf("% x", printed)},
			{"HEX spaced", fmt.Sprintf("% X", printed)},
			{"decimal", fmt.Sprintf("%d", raw)},
			{"octal", fmt.Sprintf("%o", raw)},
			{"binary", fmt.Sprintf("%b", raw)},
			{"unicode", fmt.Sprintf("%U", raw)},
			{"characters", fmt.Sprintf("%c", raw)},
			{"go literal", fmt.Sprintf("%#v", raw)},
			{"base64 +0", asJSON(raw)},
			{"base64 +2", base64.StdEncoding.EncodeToString([]byte("a" + printed))},
			{"base64 +1", base64.StdEncoding.EncodeToString([]byte("ab" + printed))},
			{"base64url +0", base64.RawURLEncoding.EncodeToString(raw)},
			{"base64url +2", base64.RawURLEncoding.EncodeToString([]byte("a" + printed))},
			{"base64url +1", base64.RawURLEncoding.EncodeToString([]byte("ab" + printed))},
		} {
			if got := spellings(c.out, search); !slices.Equal(got, []string{c.want}) {
				t.Errorf("planted %s: the search found %v in %s", c.want, got, c.out)
			}
		}

		type bytesInside struct{ b []byte }
		for name, v := range map[string]any{
			"string":           hidden[struct{ s string }]{struct{ s string }{printed}},
			"pointer to bytes": hidden[struct{ p *bytesInside }]{struct{ p *bytesInside }{&bytesInside{raw}}},
		} {
			leaked := false
			for encoder, out := range outputs(v) {
				if encoder == "%s" {
					leaked = spellings(out, search) != nil
				}
			}
			if !leaked {
				t.Errorf("the walker does not see a plain %s in an unexported field", name)
			}
		}
	})
}

// fmt asks Format first and slog asks LogValue, so only a direct call reaches
// the other methods (CWE-532).
func TestSecret_MethodsReturnRedaction(t *testing.T) {
	t.Parallel()

	for name, s := range map[string]keyring.Secret{"set": keyring.NewSecret(printed), "zero": {}, "empty": keyring.NewSecret("")} {
		if got := s.String(); got != redacted {
			t.Errorf("%s: String() = %q", name, got)
		}
		if got := s.GoString(); got != redacted {
			t.Errorf("%s: GoString() = %q", name, got)
		}
		if got := s.LogValue(); got.Kind() != slog.KindString || got.String() != redacted {
			t.Errorf("%s: LogValue() = %v of kind %v", name, got, got.Kind())
		}
		if got, err := s.MarshalJSON(); err != nil || string(got) != `"[redacted]"` {
			t.Errorf("%s: MarshalJSON() = %s, %v", name, got, err)
		}
	}
}

func TestSecret_RevealReturnsExactValue(t *testing.T) {
	t.Parallel()

	for name, v := range map[string]string{
		"ascii":         "correct horse",
		"multi-byte":    "p\u00e4ssw\u00f6rd \u6f22\u5b57",
		"invalid UTF-8": "\xff\xfe\x80",
		"NUL":           "a\x00b\x00",
		"1 MiB":         strings.Repeat("0123456789abcdef", 1<<16),
	} {
		if got := keyring.NewSecret(v).Reveal(); got != v {
			t.Errorf("%s: Reveal() differs from the value (%d bytes, want %d)", name, len(got), len(v))
		}
	}
}

// Attack: an empty configuration value passes a required check (CWE-258).
func TestSecret_EmptyIsZero(t *testing.T) {
	t.Parallel()

	for name, s := range map[string]keyring.Secret{"zero": {}, "empty": keyring.NewSecret("")} {
		if !s.IsZero() || s.Reveal() != "" {
			t.Errorf("%s: IsZero() = %v, Reveal() = %q", name, s.IsZero(), s.Reveal())
		}
	}
	for _, v := range []string{" ", "\x00", "0"} {
		if keyring.NewSecret(v).IsZero() {
			t.Errorf("NewSecret(%q) is zero", v)
		}
	}
}

// Attack: == on a secret returns at the first byte that differs (CWE-208).
func TestSecret_NotComparable(t *testing.T) {
	t.Parallel()

	for _, typ := range []reflect.Type{reflect.TypeFor[keyring.Secret](), reflect.TypeFor[keyring.Key]()} {
		if typ.Comparable() {
			t.Errorf("%v is comparable", typ)
		}
	}
}
