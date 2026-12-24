package roundtrip

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A store may return nil for an empty slice, never empty for a non-empty one.
func TestDiff_NilAndEmptySlices(t *testing.T) {
	t.Parallel()
	type rec struct{ B []byte }
	for _, tc := range []struct {
		name string
		a, b rec
		want string
	}{
		{"nil and empty", rec{nil}, rec{[]byte{}}, ""},
		{"empty and nil", rec{[]byte{}}, rec{nil}, ""},
		{"empty and non-empty", rec{[]byte{}}, rec{[]byte{1}}, "B"},
		{"nil and non-empty", rec{nil}, rec{[]byte{1}}, "B"},
		{"non-empty and nil", rec{[]byte{1}}, rec{nil}, "B"},
	} {
		if got := Diff(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: Diff = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A store keeps the microsecond and may truncate or round below it.
func TestDiff_TimesToTheMicrosecond(t *testing.T) {
	t.Parallel()
	type rec struct{ At time.Time }
	at := time.Date(2026, 1, 2, 3, 4, 5, 123_456_789, time.UTC)
	for _, tc := range []struct {
		name string
		got  time.Time
		want string
	}{
		{"truncated to the microsecond", at.Truncate(time.Microsecond), ""},
		{"rounded to the microsecond", at.Round(time.Microsecond), ""},
		{"999 ns earlier", at.Add(-999 * time.Nanosecond), ""},
		{"999 ns later", at.Add(999 * time.Nanosecond), ""},
		{"one microsecond earlier", at.Add(-time.Microsecond), "At"},
		{"in another location", at.In(time.FixedZone("+14", 14*3600)), ""},
		{"truncated to the millisecond", at.Truncate(time.Millisecond), "At"},
		{"truncated to the second", at.Truncate(time.Second), "At"},
		{"one microsecond later", at.Add(time.Microsecond), "At"},
	} {
		if got := Diff(rec{tc.got}, rec{at}); got != tc.want {
			t.Errorf("%s: Diff = %q, want %q", tc.name, got, tc.want)
		}
	}
}

type fillProbe struct {
	S  string
	B  []byte
	N  int
	U  uint32
	F  bool
	A  [16]byte
	TS []string
	P  *bool
	T  time.Time
}

func TestFill_SetsEveryFieldDistinct(t *testing.T) {
	t.Parallel()
	var p fillProbe
	Fill(t, &p)
	if p.S == "" || len(p.B) == 0 || p.N >= 0 || p.U == 0 || !p.F || p.A == [16]byte{} ||
		len(p.TS) != 2 || p.TS[0] == p.TS[1] || p.P == nil || !*p.P {
		t.Fatalf("a field was left zero: %+v", p)
	}
	if p.T.Year() != 2100 || p.T.Location() != time.UTC || p.T.Nanosecond()%1000 == 0 || p.T.Nanosecond()/1000%2 != 1 {
		t.Fatalf("instant = %v, want one of 2100 in UTC, at an odd microsecond with a remainder below it", p.T)
	}
	for i := range p.A {
		if p.A[i] != p.A[0]+byte(i) {
			t.Fatalf("array = %v, want each byte one more than the last", p.A)
		}
	}
	if -p.N == int(p.U) {
		t.Fatalf("values are not distinct: %+v", p)
	}
}

type namedString string

type fillNamed struct {
	namedString // embedded, unexported and no struct: nothing of it is promoted
	Tags        []namedString
	private     inner
}

func TestFill_NamedStringSlice(t *testing.T) {
	t.Parallel()
	var p fillNamed
	Fill(t, &p)
	if len(p.Tags) != 2 || p.Tags[0] == "" || p.Tags[0] == p.Tags[1] || p.namedString != "" || p.private.Name != "" {
		t.Fatalf("named string slice not filled, or an unexported field was: %+v", p)
	}
	other := p
	other.namedString, other.private.Name = "x", "x"
	if field := Diff(p, other); field != "" {
		t.Fatalf("Diff compared the unexported field %s", field)
	}
}

type inner struct {
	Name string
	N    int64
	U    uint16
	B    []byte
	At   time.Time
	OK   *bool
}

type promoted struct{ Deep string }

type nested struct {
	promoted
	Token  inner
	Proofs []inner
	Next   *inner
	Tags   []string
	Last   time.Time
}

// leaves returns every exported leaf of v by path, a byte slice being one leaf.
func leaves(path string, v reflect.Value, into map[string]reflect.Value) {
	switch {
	case v.Type() == timeType, v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
		into[path] = v
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			leaves(strings.TrimPrefix(path+"."+v.Type().Field(i).Name, "."), v.Field(i), into)
		}
	case v.Kind() == reflect.Pointer:
		leaves(path, v.Elem(), into)
	case v.Kind() == reflect.Slice:
		for i := range v.Len() {
			leaves(fmt.Sprintf("%s[%d]", path, i), v.Index(i), into)
		}
	default:
		into[path] = v
	}
}

// filledNested returns a filled record and its settable leaves.
func filledNested(t *testing.T) (*nested, map[string]reflect.Value) {
	t.Helper()
	n, at := &nested{}, make(map[string]reflect.Value)
	Fill(t, n)
	leaves("", reflect.ValueOf(n).Elem(), at)
	return n, at
}

func TestFill_NestedStructsAndSlices(t *testing.T) {
	t.Parallel()
	n, at := filledNested(t)
	if len(n.Proofs) != 2 || len(n.Tags) != 2 {
		t.Fatalf("slices hold %d and %d elements, want 2", len(n.Proofs), len(n.Tags))
	}
	if want := 1 + 4*6 + 2 + 1; len(at) != want {
		t.Fatalf("%d leaves, want %d", len(at), want)
	}
	seen := make(map[string]string)
	for path, v := range at {
		if v.IsZero() {
			t.Errorf("%s was left zero", path)
		}
		value := fmt.Sprint(v.Interface())
		switch {
		case v.Kind() == reflect.Bool:
			continue // two values cannot all differ
		case v.CanInt():
			value = fmt.Sprint(-v.Int()) // a signed and an unsigned integer differ in more than the sign
		}
		if other, dup := seen[value]; dup {
			t.Errorf("%s and %s hold the same value %s", path, other, value)
		}
		seen[value] = path
	}
}

// fatalTB records the message of a Fatalf and ends the goroutine, as
// *testing.T does.
type fatalTB struct {
	testing.TB
	message string
}

func (*fatalTB) Helper() {}

func (f *fatalTB) Fatalf(format string, args ...any) {
	f.message = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// fatalOf returns the message Fill(v) failed with, "" when it did not fail.
func fatalOf(v any) string {
	tb := &fatalTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Fill(tb, v)
	}()
	<-done
	return tb.message
}

func requireFatal(t *testing.T, why string, v any, parts ...string) {
	t.Helper()
	got := fatalOf(v)
	if got == "" {
		t.Errorf("%s: Fill did not fail", why)
	}
	for _, part := range parts {
		if !strings.Contains(got, part) {
			t.Errorf("%s: Fill failed with %q, want it to name %q", why, got, part)
		}
	}
}

func TestFill_UnknownKindFails(t *testing.T) {
	t.Parallel()
	requireFatal(t, "a map", &struct{ M map[string]int }{}, "field M ", "map[string]int")
	requireFatal(t, "an interface", &struct{ I any }{}, "field I ", "interface {}")
	requireFatal(t, "a func", &struct{ F func() }{}, "field F ", "func()")
	requireFatal(t, "a channel", &struct{ C chan int }{}, "field C ", "chan int")
	requireFatal(t, "a float", &struct{ X float64 }{}, "field X ", "float64")
	requireFatal(t, "an array that holds no bytes", &struct{ A [2]string }{}, "field A ", "[2]string")
	requireFatal(t, "a nested one", &struct{ In []struct{ M map[string]int } }{}, "field In[0].M ")
}

// Nothing of such a struct can be filled, so a store that drops it would pass.
func TestFill_OpaqueStructFails(t *testing.T) {
	t.Parallel()
	type opaque struct{ hidden int }
	if (opaque{}).hidden != 0 {
		t.Fatal("unreachable")
	}
	requireFatal(t, "a field", &struct{ O opaque }{}, `"O"`, "opaque")
	requireFatal(t, "a pointer", &struct{ O *opaque }{}, `"O"`)
	requireFatal(t, "a slice", &struct{ O []opaque }{}, `"O[0]"`)
	requireFatal(t, "the record itself", &opaque{}, "opaque")
	requireFatal(t, "an empty struct", &struct{ E struct{} }{}, `"E"`)
}

func TestFill_NeedsAStructPointer(t *testing.T) {
	t.Parallel()
	n := 1
	for why, v := range map[string]any{
		"nil": nil, "a struct value": inner{}, "a nil pointer": (*inner)(nil), "a pointer to an int": &n,
	} {
		requireFatal(t, why, v, "non-nil pointer to a struct")
	}
}

// The 256th value is zero in one byte: a store that drops it would pass.
func TestFill_WrappedZeroFails(t *testing.T) {
	t.Parallel()
	// The record itself is the first value.
	record := func(before int, last reflect.Type) any {
		fields := make([]reflect.StructField, 0, before+1)
		for i := range before {
			fields = append(fields, reflect.StructField{Name: fmt.Sprintf("F%d", i), Type: reflect.TypeFor[string]()})
		}
		fields = append(fields, reflect.StructField{Name: "Last", Type: last})
		return reflect.New(reflect.StructOf(fields)).Interface()
	}
	for _, last := range []reflect.Type{reflect.TypeFor[uint8](), reflect.TypeFor[int8](), reflect.TypeFor[[1]byte]()} {
		if got := fatalOf(record(253, last)); got != "" {
			t.Errorf("the 255th value, a %s: Fill failed with %q", last, got)
		}
		requireFatal(t, "the 256th value, a "+last.String(), record(254, last), "field Last ", "zero")
	}
}

func TestDiff_NestedFields(t *testing.T) {
	t.Parallel()
	base := func() *nested { n, _ := filledNested(t); return n }
	for _, tc := range []struct {
		name string
		edit func(n *nested)
		want string
	}{
		{"nothing", func(*nested) {}, ""},
		{"a nested struct", func(n *nested) { n.Token.At = n.Token.At.Add(time.Second) }, "Token.At"},
		{"the second element", func(n *nested) { n.Proofs[1].Name = "other" }, "Proofs[1].Name"},
		{"a promoted field", func(n *nested) { n.Deep = "other" }, "promoted.Deep"},
		{"a string of a slice", func(n *nested) { n.Tags[1] = "other" }, "Tags[1]"},
		{"a nested instant 999 ns later", func(n *nested) { n.Proofs[1].At = n.Proofs[1].At.Add(999) }, ""},
		{"a nested instant a microsecond later", func(n *nested) { n.Proofs[1].At = n.Proofs[1].At.Add(1000) }, "Proofs[1].At"},
	} {
		got := base()
		tc.edit(got)
		if path := Diff(got, base()); path != tc.want {
			t.Errorf("%s: Diff = %q, want %q", tc.name, path, tc.want)
		}
	}
	a, b := base(), base()
	a.Token.B, b.Token.B, a.Proofs, b.Proofs = nil, []byte{}, nil, []inner{}
	if path := Diff(a, b); path != "" {
		t.Errorf("a nested nil and empty slice: Diff = %q, want none", path)
	}
}

func TestDiff_SliceLengths(t *testing.T) {
	t.Parallel()
	type rec struct{ L []inner }
	one, two := inner{Name: "one"}, inner{Name: "two"}
	for _, tc := range []struct {
		name string
		got  []inner
		want string
	}{
		{"the same", []inner{one, two}, ""},
		{"shorter", []inner{one}, "L"},
		{"longer", []inner{one, two, two}, "L"},
		{"empty", nil, "L"},
		{"reordered", []inner{two, one}, "L[0].Name"},
	} {
		if path := Diff(rec{tc.got}, rec{[]inner{one, two}}); path != tc.want {
			t.Errorf("%s: Diff = %q, want %q", tc.name, path, tc.want)
		}
	}
}

func TestDiff_Pointers(t *testing.T) {
	t.Parallel()
	type rec struct{ P *inner }
	one, same, other := &inner{Name: "one"}, &inner{Name: "one"}, &inner{Name: "other"}
	for _, tc := range []struct {
		name      string
		got, want *inner
		path      string
	}{
		{"nil and nil", nil, nil, ""},
		{"nil and set", nil, one, "P"},
		{"set and nil", one, nil, "P"},
		{"equal pointees", one, same, ""},
		{"unequal pointees", one, other, "P.Name"},
	} {
		if path := Diff(rec{tc.got}, rec{tc.want}); path != tc.path {
			t.Errorf("%s: Diff = %q, want %q", tc.name, path, tc.path)
		}
	}
}

// Two values that are no struct, or not of one type, never match by accident.
func TestDiff_OtherValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ got, want any }{
		{1, 2}, {1, int64(1)}, {nil, inner{}}, {inner{}, nil}, {nil, nil}, {inner{}, &inner{}}, {time.Unix(1, 0), time.Unix(2, 0)},
	} {
		if Diff(tc.got, tc.want) == "" {
			t.Errorf("Diff(%#v, %#v) found no difference", tc.got, tc.want)
		}
	}
	if path := Diff(1, 1); path != "" {
		t.Errorf("Diff(1, 1) = %q, want none", path)
	}
}

// The attack: a field added later that no comparison looks at.
func TestDiff_EveryFilledFieldIsSeen(t *testing.T) {
	t.Parallel()
	want, at := filledNested(t)
	for path := range at {
		got, copied := filledNested(t)
		copied[path].SetZero()
		if field := Diff(got, want); field != path {
			t.Errorf("%s set to zero: Diff = %q", path, field)
		}
	}
}
