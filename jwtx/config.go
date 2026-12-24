package jwtx

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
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
// would read from, or write to, a reserved claim, or has one that versions of Go
// write in different places.
func checkCustom(t reflect.Type) error {
	if t.Kind() != reflect.Struct {
		return fmt.Errorf("jwtx: the custom claims are a struct, not %v", t)
	}
	return checkFields(t, map[reflect.Type]bool{})
}

func checkFields(t reflect.Type, seen map[reflect.Type]bool) error {
	if seen[t] {
		return nil
	}
	seen[t] = true
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		inner := embedded(&f)
		if tag == "-" || inner == nil && !f.IsExported() {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if inner == nil && !validName(name) && embeds(options) {
			return fmt.Errorf("jwtx: the field %s of %v has the option \"embed\" and no name, which versions of Go write differently", f.Name, t)
		}
		if inner != nil && !validName(name) {
			if err := checkFields(inner, seen); err != nil {
				return err
			}
			// A name that some version of Go cuts from a malformed tag is
			// checked below.
			if name == "" {
				continue
			}
		}
		// An embedded struct with a name is written under it, exported or not.
		if slices.ContainsFunc(names(&f, name), reserved) {
			return fmt.Errorf("jwtx: the field %s of %v is named like a reserved claim", f.Name, t)
		}
	}
	return nil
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

// embeds reports whether the options of a json tag hold "embed" as encoding/json
// of Go 1.27 reads them: an option ends at the first character that no
// identifier holds, not at a comma, and what is left up to the next comma is
// skipped. Only the quoted value of "format" may hold a comma, and an option may
// follow it without one. Earlier versions of Go do not know the option, and
// write such a field under its own name.
func embeds(options string) bool {
	for options != "" {
		rest := strings.TrimLeftFunc(options, inIdentifier)
		option := options[:len(options)-len(rest)]
		if option == "embed" {
			return true
		}
		if option == "format" {
			if after, ok := skipQuoted(rest); ok {
				options = after
				continue
			}
		}
		_, options, _ = strings.Cut(rest, ",")
	}
	return false
}

// requote turns the inside of a single-quoted string into that of a Go one.
var requote = strings.NewReplacer(`\\`, `\\`, `\'`, `'`, `\"`, `\"`, `"`, `\"`)

// skipQuoted returns what follows the value :'...', and false when s does not
// start with one that is closed, not empty and a valid Go string.
func skipQuoted(s string) (string, bool) {
	s, ok := strings.CutPrefix(s, ":'")
	if !ok {
		return "", false
	}
	escaped := false
	for i, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case r == '\'':
			value, err := strconv.Unquote(`"` + requote.Replace(s[:i]) + `"`)
			return s[i+1:], err == nil && value != ""
		}
	}
	return "", false
}

func inIdentifier(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) }

// names is every name encoding/json may give a field whose tag says name. What
// it does with a malformed one depends on the version of Go: it takes the name
// of the field, or the letters, digits and underscores the tag starts with.
func names(f *reflect.StructField, name string) []string {
	if validName(name) {
		return []string{name}
	}
	rest := strings.TrimLeftFunc(name, inIdentifier)
	return []string{f.Name, name[:len(name)-len(rest)]}
}

// validName reports whether every version of encoding/json takes the name in a
// struct tag as it is.
func validName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return !strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", r) && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}
