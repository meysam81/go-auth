package keyring_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// reaches follows every pointer and field and calls no method, as a structural
// dumper does.
func reaches(v reflect.Value, secret []byte) bool {
	k := v.Kind()
	if k == reflect.Pointer || k == reflect.Interface {
		return !v.IsNil() && reaches(v.Elem(), secret)
	}
	if k == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return bytes.Equal(v.Bytes(), secret)
	}
	var inside []reflect.Value
	if k == reflect.Struct {
		for i := range v.NumField() {
			inside = append(inside, v.Field(i))
		}
	}
	if k == reflect.Slice {
		for i := range v.Len() {
			inside = append(inside, v.Index(i))
		}
	}
	return slices.ContainsFunc(inside, func(e reflect.Value) bool { return reaches(e, secret) })
}

// Attack: a test failure or a debug dump walks the ring by reflection and writes
// the master secrets to a log (CWE-532).
func TestRing_StructuralDumpReachesNoSecret(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	if reaches(reflect.ValueOf(r), secretBytes(0)) {
		t.Error("reflection reaches a master secret")
	}
	if !reaches(reflect.ValueOf(struct{ p *[][]byte }{&[][]byte{secretBytes(0)}}), secretBytes(0)) {
		t.Error("the walker does not find a planted secret")
	}
}
