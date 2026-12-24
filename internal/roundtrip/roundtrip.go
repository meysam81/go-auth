package roundtrip

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// Bytes returns n bytes from crypto/rand. The suites draw every id and handle
// from it, so a harness whose stores share one database without truncation
// between subtests still sees unique keys.
func Bytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("crypto/rand: %v", err)
	}
	return b
}

// ID returns prefix followed by 16 random bytes in hex.
func ID(t testing.TB, prefix string) string {
	t.Helper()
	return prefix + hex.EncodeToString(Bytes(t, 16))
}

var timeType = reflect.TypeFor[time.Time]()

// firstInstant is the instant every filled one counts from: far from the wall
// clock, at an odd microsecond, with a remainder a store may drop.
var firstInstant = time.Date(2100, 1, 1, 0, 0, 0, 123_457_789, time.UTC)

// Fill sets every exported field of the struct v points to, nested structs,
// slices and pointers included, to a non-zero value. No two strings, integers,
// byte slices or instants it writes are equal; signed integers are negative,
// slices hold two elements, and instants are in UTC with a remainder below the
// microsecond.
//
// It fails the test for a field it cannot fill: a kind it does not know, a
// struct with no exported field, a value that wrapped to zero. A new field of a
// new kind therefore forces the suites to learn it. A field that takes one of a
// few valid values is the caller's to replace.
func Fill(t testing.TB, v any) {
	t.Helper()
	p := reflect.ValueOf(v)
	if p.Kind() != reflect.Pointer || p.IsNil() || p.Elem().Kind() != reflect.Struct {
		t.Fatalf("roundtrip: Fill needs a non-nil pointer to a struct, got %T", v)
	}
	(&filler{t: t}).value("", p.Elem())
}

type filler struct {
	t testing.TB
	n int // the values written so far; each value is made from its own number
}

func (f *filler) value(path string, v reflect.Value) {
	f.t.Helper()
	switch {
	case v.Type() == timeType:
		f.n++
		at := firstInstant.Add(time.Duration(f.n) * (time.Hour + 2*time.Microsecond))
		v.Set(reflect.ValueOf(at))
	case v.Kind() == reflect.Struct:
		f.fields(path, v)
	case v.Kind() == reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		f.value(path, v.Elem())
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
		f.n++
		v.SetBytes([]byte{0xff, byte(f.n >> 8), byte(f.n)}) // never valid UTF-8
	case v.Kind() == reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			f.value(element(path, i), v.Index(i))
		}
	default:
		f.n++
		f.leaf(path, v)
	}
	if v.IsZero() {
		f.t.Fatalf("roundtrip: field %s of type %s is zero after Fill set it, so a store that drops it would pass", path, v.Type())
	}
}

func (f *filler) fields(path string, s reflect.Value) {
	f.t.Helper()
	filled := false
	for i := range s.NumField() {
		if sf := s.Type().Field(i); visible(&sf) {
			f.value(join(path, sf.Name), s.Field(i))
			filled = true
		}
	}
	if !filled {
		f.t.Fatalf("roundtrip: field %q of type %s has no exported field: nothing is filled, so nothing would be compared", path, s.Type())
	}
}

func (f *filler) leaf(path string, v reflect.Value) {
	f.t.Helper()
	switch {
	case v.Kind() == reflect.String:
		v.SetString(path + "-" + strconv.Itoa(f.n))
	case v.Kind() == reflect.Bool:
		v.SetBool(true)
	case v.CanUint():
		v.SetUint(uint64(f.n))
	case v.CanInt():
		v.SetInt(-int64(f.n)) // negative, so a store that truncates or clamps a signed column is caught
	case v.Kind() == reflect.Array && v.Type().Elem().Kind() == reflect.Uint8:
		for i := range v.Len() {
			v.Index(i).SetUint(uint64(byte(f.n + i)))
		}
	default:
		f.t.Fatalf("roundtrip: field %s has unsupported type %s; teach Fill and Diff the kind", path, v.Type())
	}
}

// visible reports whether a caller of the package can read the field: an
// exported one, or an embedded struct, whose exported fields are promoted.
func visible(sf *reflect.StructField) bool {
	return sf.IsExported() || sf.Anonymous && sf.Type.Kind() == reflect.Struct
}

func join(path, field string) string {
	if path == "" {
		return field
	}
	return path + "." + field
}

func element(path string, i int) string { return path + "[" + strconv.Itoa(i) + "]" }

// Diff returns the path of the first exported field in which got and want, two
// values of one type, differ, such as Proofs[1].ID, and "" when they match. Two
// instants match when they are less than a microsecond apart, the precision a
// store must keep, in whatever location; a nil slice matches an empty one,
// which a store may return for it.
func Diff(got, want any) string {
	g, w := reflect.ValueOf(got), reflect.ValueOf(want)
	if !g.IsValid() || !w.IsValid() || g.Type() != w.Type() {
		return fmt.Sprintf("(type %T, want %T)", got, want)
	}
	path, same := diff("", g, w)
	switch {
	case same:
		return ""
	case path == "":
		return "(value)"
	}
	return path
}

// diff returns the path of the first difference below path, and whether there
// is none.
func diff(path string, got, want reflect.Value) (string, bool) {
	switch {
	case got.Type() == timeType:
		g, gok := got.Interface().(time.Time)
		w, wok := want.Interface().(time.Time)
		return path, gok && wok && sameInstant(g, w)
	case got.Kind() == reflect.Struct:
		return diffStruct(path, got, want)
	case got.Kind() == reflect.Pointer && !got.IsNil() && !want.IsNil():
		return diff(path, got.Elem(), want.Elem())
	case got.Kind() == reflect.Slice && got.Len() == 0 && want.Len() == 0:
		return "", true
	case got.Kind() == reflect.Slice && got.Len() == want.Len() && got.Type().Elem().Kind() != reflect.Uint8:
		for i := range got.Len() {
			if at, same := diff(element(path, i), got.Index(i), want.Index(i)); !same {
				return at, false
			}
		}
		return "", true
	case reflect.DeepEqual(got.Interface(), want.Interface()):
		return "", true
	}
	return path, false
}

func diffStruct(path string, got, want reflect.Value) (string, bool) {
	for i := range got.NumField() {
		sf := got.Type().Field(i)
		if !visible(&sf) {
			continue
		}
		if at, same := diff(join(path, sf.Name), got.Field(i), want.Field(i)); !same {
			return at, false
		}
	}
	return "", true
}

// sameInstant reports whether a and b are the same instant to the
// microsecond: a store may drop what lies below it, in either direction.
func sameInstant(a, b time.Time) bool {
	d := a.Sub(b)
	return d > -time.Microsecond && d < time.Microsecond
}
