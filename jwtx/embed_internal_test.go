package jwtx

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type probe struct {
	Sub string `json:"sub,omitempty"`
}

// tagged is a struct type of one field X with that json tag.
func tagged(tag string, field reflect.Type) reflect.Type {
	return reflect.StructOf([]reflect.StructField{{
		Name: "X", Type: field, Tag: reflect.StructTag("json:" + strconv.Quote(tag)),
	}})
}

// promotes reports whether the encoding/json of the running Go reads a member
// of the payload into the struct in a field with those options.
func promotes(options string) bool {
	v := reflect.New(tagged(","+options, reflect.TypeFor[probe]()))
	return json.Unmarshal([]byte(`{"sub":"alice"}`), v.Interface()) == nil && v.Elem().Field(0).Field(0).String() != ""
}

func TestEmbeds_Spellings(t *testing.T) {
	t.Parallel()

	for options, want := range map[string]bool{
		"embed": true, "omitempty,embed": true, "embed,omitempty": true, ",,embed": true,
		"embed'": true, "embed x": true, "embed;": true, "embed:x": true, "omitempty,embed)": true,
		"case:ignore,embed": true, "format:x,embed": true, "format:'x',embed": true,
		"format:'x'embed": true, "format:'a,b'embed": true, `format:'a\'b'embed`: true, `format:'a"b'embed`: true,
		`format:'a\"b'embed`: true, `format:'\\'embed`: true, "format:'x'format:'y'embed": true,
		"format:'a,embed": true, "format:'',embed": true,

		"": false, "embedded": false, "Embed": false, "embed1": false, "embed_": false, "embed\u00e9": false,
		"1embed": false, " embed": false, "'embed'": false, "omitempty embed": false, "omitempty;embed": false,
		"case:embed": false, "case:'x'embed": false, "case:xembed": false, "format:embed": false,
		"format:'embed'": false, "format:'a,embed'": false, "format:''embed": false, `format:'\q'embed`: false,
		"format'x'embed": false, "xformat:'x'embed": false, "format:'x' embed": false,
	} {
		if got := embeds(options); got != want {
			t.Errorf("embeds(%q) = %v, want %v", options, got, want)
		}
		// Before Go 1.27 nothing is promoted, and the table above is the proof.
		if promotes("embed") && promotes(options) != want {
			t.Errorf("encoding/json reads %q otherwise than the table, which has %v", options, want)
		}
		if err := checkCustom(tagged(","+options, reflect.TypeFor[probe]())); (err != nil) != want {
			t.Errorf("a field with the options %q: %v; want it refused: %v", options, err, want)
		}
	}
}

// Attack: a malformed option list that encoding/json takes for "embed" and this
// package does not (RFC 8725 section 3.12). Under Go 1.27 the two readings are
// equal; before it nothing is promoted.
func TestEmbeds_AsEncodingJSON(t *testing.T) {
	t.Parallel()

	knows := promotes("embed")
	parts := []string{"embed", "format:", "format:'", "case:", "omitempty", "x", "1", "_", "\u00e9", ",", "'", `\`, `"`, " ", ":", "\xff", "\n"}
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	check := func(options string) {
		if got, reads := embeds(options), promotes(options); reads && !got || knows && got && !reads {
			t.Errorf("seed %d: embeds(%q) = %v, and encoding/json promotes: %v", seed, options, got, reads)
		}
	}
	for _, a := range parts {
		for _, b := range parts {
			for _, c := range parts {
				check(a + b + c)
			}
		}
	}
	for range 10_000 {
		var options strings.Builder
		for range 4 + random.IntN(6) {
			options.WriteString(parts[random.IntN(len(parts))])
		}
		check(options.String())
	}
}

// Attack: a field through which encoding/json reads or writes a reserved claim,
// whatever its tag and its type (RFC 8725 section 3.12).
func TestCheckCustom_NoFieldReachesAReservedClaim(t *testing.T) {
	t.Parallel()

	names := []string{"", "x", "sub", "SUB", "sub'", "'sub", `sub\`, "sub.x'", "\u20ac", "-"}
	options := []string{"", ",", ",embed", ",embed'", ",embed x", ",embed;", ",omitempty,embed)", ",format:'x'embed", ",'embed", ",embedded"}
	fill := func(v reflect.Value) {
		switch p := v.Addr().Interface().(type) {
		case *probe:
			p.Sub = "alice"
		case **probe:
			*p = &probe{Sub: "alice"}
		case *map[string]any:
			*p = map[string]any{"sub": "alice"}
		case *json.RawMessage:
			*p = json.RawMessage(`{"sub":"alice"}`)
		case *string:
			*p = "alice"
		}
	}
	for _, field := range []reflect.Type{
		reflect.TypeFor[probe](), reflect.TypeFor[*probe](), reflect.TypeFor[map[string]any](),
		reflect.TypeFor[json.RawMessage](), reflect.TypeFor[string](),
	} {
		for _, name := range names {
			for _, option := range options {
				custom := tagged(name+option, field)
				v := reflect.New(custom)
				err := json.Unmarshal([]byte(`{"sub":"alice"}`), v.Interface())
				reaches := err == nil && !v.Elem().Field(0).IsZero()
				fill(v.Elem().Field(0))
				if out, err := json.Marshal(v.Interface()); err == nil {
					written, err := members(out, 10)
					if err != nil {
						t.Fatal(err)
					}
					for member := range written {
						reaches = reaches || reserved(member)
					}
				}
				if reaches && checkCustom(custom) == nil {
					t.Errorf("%v is accepted and reaches a reserved claim", custom)
				}
			}
		}
	}
}
