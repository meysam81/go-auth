package jwtx

import (
	"cmp"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxLifetime = 24 * time.Hour
	maxLeeway   = time.Minute
)

// Config of one token family; every field but Leeway is required.
type Config struct {
	// Family makes the header typ "<family>+jwt", so a token of one family is
	// refused by the verifier of another: 1 to 32 of a-z, 0-9, '.', '-'.
	Family string
	// Issuer is the iss claim, always written and always compared.
	Issuer string
	// Audience is the aud claim, always written and always required.
	Audience string
	// Lifetime is whole seconds, 1s to 24h. A verifier refuses a token whose
	// exp - iat is above it.
	Lifetime time.Duration
	// Keys signs and verifies.
	Keys *KeySet
	// Leeway is 0 to 60s; zero is no leeway. It covers the clock difference
	// between the issuer and a verifier, and extends the life of every token.
	Leeway time.Duration
}

// settings is a checked Config.
type settings struct {
	typ, issuer, audience string
	lifetime, leeway      time.Duration
	// keys is a copy, so a caller that overwrites its KeySet changes nothing here.
	keys KeySet
}

func newSettings(cfg Config, custom reflect.Type) (settings, error) {
	var zero settings
	if !validFamily(cfg.Family) {
		return zero, errFamily
	}
	for _, f := range []struct{ name, value string }{{"issuer", cfg.Issuer}, {"audience", cfg.Audience}} {
		if f.value == "" || !utf8.ValidString(f.value) {
			return zero, fmt.Errorf("jwtx: the %s is required and is valid UTF-8", f.name)
		}
	}
	if cfg.Lifetime < time.Second || cfg.Lifetime > maxLifetime || cfg.Lifetime%time.Second != 0 {
		return zero, fmt.Errorf("jwtx: the lifetime is whole seconds from 1s to %v, not %v", maxLifetime, cfg.Lifetime)
	}
	if cfg.Leeway < 0 || cfg.Leeway > maxLeeway {
		return zero, fmt.Errorf("jwtx: the leeway is 0 to %v, not %v", maxLeeway, cfg.Leeway)
	}
	set := cfg.Keys.load()
	if set == nil {
		return zero, errors.New("jwtx: a key set is required")
	}
	if set.family != "" && set.family != cfg.Family {
		return zero, fmt.Errorf("jwtx: the ring keys were made for the family %q, not %q", set.family, cfg.Family)
	}
	if err := checkCustom(custom); err != nil {
		return zero, err
	}
	return settings{
		typ:    cfg.Family + "+jwt",
		issuer: cfg.Issuer, audience: cfg.Audience,
		lifetime: cfg.Lifetime, leeway: cfg.Leeway,
		keys: *cfg.Keys,
	}, nil
}

// reserved reports whether encoding/json could take name for a claim of this
// package: it matches names without regard to case, under Unicode folding.
func reserved(name string) bool {
	return slices.ContainsFunc([]string{
		"iss", "aud", "sub", "jti", "sid", "iat", "exp", "nbf", "auth_time", "amr", "gav",
	}, func(claim string) bool { return strings.EqualFold(claim, name) })
}

// checkCustom refuses a type that is not a struct, has a field encoding/json
// would read from, or write to, a reserved claim, or has a json tag that
// versions of Go read differently.
func checkCustom(t reflect.Type) error {
	if t.Kind() != reflect.Struct {
		return fmt.Errorf("jwtx: the custom claims are a struct, not %v", t)
	}
	return checkFields(t, true, map[visit]bool{})
}

// visit is a type that was looked at, as the claims or as the type of a value
// in one. Only the names of claims can be reserved.
type visit struct {
	reflect.Type
	claims bool
}

func checkFields(t reflect.Type, claims bool, seen map[visit]bool) error {
	if seen[visit{t, claims}] {
		return nil
	}
	seen[visit{t, claims}] = true
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		inner := embedded(&f)
		if tag == "-" || inner == nil && !f.IsExported() {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if !plainName(name) || !plainOptions(options) {
			return fmt.Errorf("jwtx: the json tag %q of the field %s of %v is not a name of letters, digits, '_', '-' and '.' with the options omitempty, omitzero and string", tag, f.Name, t)
		}
		if inner != nil && name == "" {
			if err := checkFields(inner, claims, seen); err != nil {
				return err
			}
			continue
		}
		// An embedded struct with a name is written under it, exported or not.
		if claims && reserved(cmp.Or(name, f.Name)) {
			return fmt.Errorf("jwtx: the field %s of %v is named like a reserved claim", f.Name, t)
		}
		if err := checkValue(f.Type, seen); err != nil {
			return err
		}
	}
	return nil
}

// checkValue checks the tags of every struct in the value of a claim. What an
// interface holds is not known here.
func checkValue(t reflect.Type, seen map[visit]bool) error {
	if ownJSON(t) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		return checkFields(t, false, seen)
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		if seen[visit{t, false}] {
			return nil
		}
		seen[visit{t, false}] = true
		return checkValue(t.Elem(), seen)
	default:
		return nil
	}
}

// ownJSON reports whether t both writes and reads its own JSON, so that
// encoding/json never reads a tag in it.
func ownJSON(t reflect.Type) bool {
	p := reflect.PointerTo(t)
	writes := t.Implements(reflect.TypeFor[json.Marshaler]()) || t.Implements(reflect.TypeFor[encoding.TextMarshaler]())
	reads := slices.ContainsFunc([]reflect.Type{t, p}, func(r reflect.Type) bool {
		return r.Implements(reflect.TypeFor[json.Unmarshaler]()) || r.Implements(reflect.TypeFor[encoding.TextUnmarshaler]())
	})
	return writes && reads
}

// embedded returns the struct that Go embeds in the field, nil for any other
// field. encoding/json writes its fields into the outer object.
func embedded(f *reflect.StructField) reflect.Type {
	t := f.Type
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if !f.Anonymous || t.Kind() != reflect.Struct {
		return nil
	}
	return t
}

// plainName reports whether every version of encoding/json takes the name in a
// json tag as it is. An empty one is the name of the field.
func plainName(name string) bool {
	return !strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.'
	})
}

// plainOptions reports whether every version of encoding/json reads the options
// of a json tag alike. Go 1.27 knows more of them, "embed" among them, which
// writes the members of a field into the payload, and ends one at the first
// character that no identifier holds, where earlier versions end it at a comma.
func plainOptions(options string) bool {
	if options == "" {
		return true
	}
	for option := range strings.SplitSeq(options, ",") {
		if option != "omitempty" && option != "omitzero" && option != "string" {
			return false
		}
	}
	return true
}
