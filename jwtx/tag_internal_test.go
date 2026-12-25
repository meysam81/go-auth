package jwtx

import (
	"encoding/json"
	"reflect"
	"strconv"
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

// Each spelling that versions of Go were seen to read differently, and its
// near misses. go vet refuses some of these tags in the source.
func TestCheckCustom_TagGrammar(t *testing.T) {
	t.Parallel()

	for tag, want := range map[string]bool{
		"": true, "-": true, "-,": true, "who": true, "a.b-c_D1": true, "who,omitempty": true, ",string": true,
		"who,omitempty,omitzero,string": true, ",omitzero,string": true, "azAZ09": true,

		"a b": false, " a": false, "a'b": false, `a"b`: false, "a`b": false, `a\b`: false, "a/b": false, "a:b": false,
		"a@b": false, "a[b": false, "a{b": false, "\u00e9": false, "\u20ac": false, "a\xff": false, "a\n": false,
		",embed": false, ",embed x": false, ", embed": false, ",embed'": false, "who,embed": false,
		",omitempty x": false, ",omitempty ": false, ", omitempty": false, ",string'": false, ",string1": false,
		",omitzero;": false, ",OmitEmpty": false, ",omitempty,": false, ",,string": false, ",,": false,
		",case:strict": false, ",format:'a,string'": false, ",'string'": false, ",x": false,
	} {
		for _, field := range []reflect.Type{reflect.TypeFor[string](), reflect.TypeFor[[]struct{ A int }]()} {
			if err := checkCustom(tagged(tag, field)); (err == nil) != want {
				t.Errorf("the tag %q on a %v: %v; want it accepted: %v", tag, field, err, want)
			}
		}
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
