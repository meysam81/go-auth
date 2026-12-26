package sqlkit_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

func TestQuery_NumbersEveryMark(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ marks, numbered string }{
		{"SELECT 1", "SELECT 1"},
		{"?", "$1"},
		{"a = ? AND b = ? OR c > ?", "a = $1 AND b = $2 OR c > $3"},
		{"(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", "($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"},
		{"f(??)", "f($1$2)"},
	} {
		q := sqlkit.Q(tc.marks)
		if got := q.Text(false); got != tc.marks {
			t.Errorf("Text(false) = %q, want the input %q", got, tc.marks)
		}
		if got := q.Text(true); got != tc.numbered {
			t.Errorf("Text(true) of %q = %q, want %q", tc.marks, got, tc.numbered)
		}
	}
}

func TestIn_Table(t *testing.T) {
	t.Parallel()
	const text = "UPDATE t SET a = ? WHERE k IN (...) AND b = ?"
	for _, tc := range []struct {
		n               int
		marks, numbered string
	}{
		{1, "UPDATE t SET a = ? WHERE k IN (?) AND b = ?", "UPDATE t SET a = $1 WHERE k IN ($2) AND b = $3"},
		{2, "UPDATE t SET a = ? WHERE k IN (?, ?) AND b = ?", "UPDATE t SET a = $1 WHERE k IN ($2, $3) AND b = $4"},
		{
			9, "UPDATE t SET a = ? WHERE k IN (?, ?, ?, ?, ?, ?, ?, ?, ?) AND b = ?",
			"UPDATE t SET a = $1 WHERE k IN ($2, $3, $4, $5, $6, $7, $8, $9, $10) AND b = $11",
		},
	} {
		q := sqlkit.In(text, tc.n)
		if got := q.Text(false); got != tc.marks {
			t.Errorf("Text(false) for %d values = %q, want %q", tc.n, got, tc.marks)
		}
		if got := q.Text(true); got != tc.numbered {
			t.Errorf("Text(true) for %d values = %q, want %q", tc.n, got, tc.numbered)
		}
	}
	if got := sqlkit.In("(...)", 1).Text(true); got != "($1)" {
		t.Errorf("a list alone = %q", got)
	}
}

func TestIn_RefusesATextItCannotFill(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		text string
		n    int
	}{
		"no list":        {"k IN (?)", 1},
		"two lists":      {"k IN (...) OR j IN (...)", 1},
		"no value":       {"k IN (...)", 0},
		"negative":       {"k IN (...)", -1},
		"a quote":        {"k IN (...) AND c = '?'", 1},
		"an empty text":  {"", 1},
		"a list of dots": {"k IN (....)", 1},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: In returned, want a panic", name)
				}
			}()
			sqlkit.In(tc.text, tc.n)
		}()
	}
}

func TestQ_RefusesATextItCannotNumber(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"SELECT '?'", `SELECT "?"`, "SELECT 1 -- ?", "SELECT /* ? */ 1"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Q(%q) returned, want a panic", text)
				}
			}()
			sqlkit.Q(text)
		}()
	}
}

var zeroTime time.Time

// A zero now passes every comparison with an expiry, and so does one whose
// microseconds wrapped around into the far past (CWE-613, CWE-190).
func TestInstant_Table(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 1, 2, 3, 4, 5, 123_456_000, time.UTC)
	last := time.Unix(math.MaxInt64/1_000_000, math.MaxInt64%1_000_000*1000)
	first := time.UnixMicro(math.MinInt64)
	for _, tc := range []struct {
		name string
		in   time.Time
		want int64
		ok   bool
	}{
		{"zero", zeroTime, 0, false},
		{"zero in another zone", zeroTime.In(time.FixedZone("", 3600)), 0, false},
		{"1 ns after zero", zeroTime.Add(1), 0, false},
		{"999 ns after zero", zeroTime.Add(999), 0, false},
		{"1 µs after zero", zeroTime.Add(time.Microsecond), -62135596800000000 + 1, true},
		{"1 ns before zero", zeroTime.Add(-1), -62135596800000000 - 1, true},
		{"the epoch", time.Unix(0, 0), 0, true},
		{"a whole microsecond", base, 1767323045123456, true},
		{"a remainder of 999 ns", base.Add(999), 1767323045123456, true},
		{"1 ns before", base.Add(-1), 1767323045123455, true},
		{"a remainder before 1970", time.Unix(-2, 999), -2_000_000, true},
		{"1 ns before 1970", time.Unix(0, -1), -1, true},
		{"another zone", base.In(time.FixedZone("", -12*3600)), 1767323045123456, true},
		{"the last that fits", last, math.MaxInt64, true},
		{"with its remainder", last.Add(999), math.MaxInt64, true},
		{"the first after it", last.Add(time.Microsecond), 0, false},
		{"the first that fits", first, math.MinInt64, true},
		{"the last before it", first.Add(-1), 0, false},
		{"the end of time", time.Unix(math.MaxInt64, 0), 0, false},
	} {
		got, err := sqlkit.Instant(tc.in)
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("%s: Instant = (%d, %v), want (%d, accepted %v)", tc.name, got, err, tc.want, tc.ok)
		}
	}
}

func TestInstant_NeverLater(t *testing.T) {
	t.Parallel()
	random := func() time.Time {
		return time.Unix(rand.Int64N(8_000_000_000)-4_000_000_000, rand.Int64N(1_000_000_000))
	}
	for range 10_000 {
		a, b := random(), random()
		va, errA := sqlkit.Instant(a)
		vb, errB := sqlkit.Instant(b)
		if errA != nil || errB != nil {
			t.Fatalf("Instant: %v, %v", errA, errB)
		}
		if back := sqlkit.Time(va); back.After(a) || a.Sub(back) >= time.Microsecond || back.Location() != time.UTC {
			t.Fatalf("%v came back as %v, want less than 1 µs earlier, never later, in UTC", a, back)
		}
		if a.Before(b) && va > vb || b.Before(a) && vb > va {
			t.Fatalf("%v and %v changed their order: %d, %d", a, b, va, vb)
		}
	}
}

func TestOptionalInstant_ZeroIsNull(t *testing.T) {
	t.Parallel()
	for _, zero := range []time.Time{{}, zeroTime.Add(999)} {
		if v, err := sqlkit.OptionalInstant(zero); err != nil || v.Valid || v.Int64 != 0 {
			t.Errorf("OptionalInstant(%v) = (%v, %v), want NULL", zero, v, err)
		}
	}
	if got := sqlkit.OptionalTime(sql.Null[sqlkit.Integer]{V: 7}); !got.IsZero() {
		t.Errorf("OptionalTime(NULL) = %v, want the zero time", got)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.FixedZone("", 3600))
	v, err := sqlkit.OptionalInstant(at)
	if err != nil || !v.Valid {
		t.Fatalf("OptionalInstant = (%v, %v), want a value", v, err)
	}
	if got := sqlkit.OptionalTime(sql.Null[sqlkit.Integer]{V: sqlkit.Integer(v.Int64), Valid: v.Valid}); !got.Equal(at) || got.Location() != time.UTC {
		t.Errorf("%v came back as %v, want the same instant in UTC", at, got)
	}
	if v, err := sqlkit.OptionalInstant(time.Unix(math.MaxInt64, 0)); err == nil || v.Valid {
		t.Errorf("OptionalInstant of an instant that does not fit = (%v, %v), want an error and NULL", v, err)
	}
}

func TestCheckSubject_Table(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in   string
		want string // "" when accepted
	}{
		"1 byte":                        {"a", ""},
		"255 bytes":                     {strings.Repeat("a", 255), ""},
		"127 characters of two bytes":   {strings.Repeat("é", 127), ""},
		"empty":                         {"", "empty subject"},
		"256 bytes":                     {strings.Repeat("a", 256), "longer than 255 bytes"},
		"128 characters of two bytes":   {strings.Repeat("é", 128), "longer than 255 bytes"},
		"not UTF-8":                     {"marker\xff", "not valid UTF-8"},
		"a NUL first":                   {"\x00marker", "NUL byte"},
		"a NUL in the middle":           {"mar\x00ker", "NUL byte"},
		"a NUL last":                    {"marker\x00", "NUL byte"},
		"a character cut in the middle": {"marker\xc3", "not valid UTF-8"},
	} {
		err := sqlkit.CheckSubject(tc.in)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v, want it accepted", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "mar") {
			t.Errorf("%s: %v, want %q without the subject", name, err, tc.want)
		}
	}
}

// Read as true, a flag nobody wrote would count towards a second factor.
func TestReadBool_Table(t *testing.T) {
	t.Parallel()
	for _, b := range []bool{false, true} {
		if got, err := sqlkit.ReadBool(sqlkit.Integer(sqlkit.Bool(b))); err != nil || got != b {
			t.Errorf("ReadBool(Bool(%v)) = (%v, %v)", b, got, err)
		}
	}
	if sqlkit.Bool(false) != 0 || sqlkit.Bool(true) != 1 {
		t.Errorf("Bool = %d, %d, want 0, 1", sqlkit.Bool(false), sqlkit.Bool(true))
	}
	for _, v := range []sqlkit.Integer{-1, 2, math.MinInt64, math.MaxInt64} {
		if got, err := sqlkit.ReadBool(v); err == nil || got {
			t.Errorf("ReadBool(%d) = (%v, %v), want false and an error", v, got, err)
		}
	}
}

type affected struct {
	n   int64
	err error
}

func (a affected) LastInsertId() (int64, error) { return 0, errors.New("not supported") }
func (a affected) RowsAffected() (int64, error) { return a.n, a.err }

func TestOneRow_Table(t *testing.T) {
	t.Parallel()
	broken := errors.New("broken")
	for _, tc := range []struct {
		in   affected
		want bool
		ok   bool
	}{
		{affected{n: 0}, false, true},
		{affected{n: 1}, true, true},
		{affected{n: 2}, false, false},
		{affected{n: -1}, false, false},
		{affected{n: 1, err: broken}, false, false},
	} {
		got, err := sqlkit.OneRow(tc.in)
		if got != tc.want || (err == nil) != tc.ok || errors.Is(err, broken) != (tc.in.err != nil) {
			t.Errorf("OneRow(%+v) = (%v, %v), want (%v, ok %v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

// scripted is a database that gives one answer to every statement and notes the last.
type scripted struct {
	driver.Conn
	affected affected
	rows     []driver.Value // of one column each
	err      error          // of every statement

	text string
	args []driver.NamedValue
}

func (s *scripted) Connect(context.Context) (driver.Conn, error) { return s, nil }
func (*scripted) Driver() driver.Driver                          { return nil }
func (*scripted) Close() error                                   { return nil }

func (s *scripted) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	s.text, s.args = query, args
	if s.err != nil {
		return nil, s.err
	}
	return s.affected, nil
}

func (s *scripted) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	s.text, s.args = query, args
	if s.err != nil {
		return nil, s.err
	}
	return &scriptedRows{left: s.rows}, nil
}

type scriptedRows struct{ left []driver.Value }

func (*scriptedRows) Columns() []string { return []string{"c"} }
func (*scriptedRows) Close() error      { return nil }

func (r *scriptedRows) Next(into []driver.Value) error {
	if len(r.left) == 0 {
		return io.EOF
	}
	into[0], r.left = r.left[0], r.left[1:]
	return nil
}

func (s *scripted) open(t *testing.T) *sql.DB {
	t.Helper()
	db := sql.OpenDB(s)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

// Only a statement that ran and matched no row answers the sentinel. Given for a
// failure, "not found" and "duplicate" would be answers nobody checked (CWE-755).
func TestChangeOne_Table(t *testing.T) {
	t.Parallel()
	none, broken := errors.New("none"), errors.New("broken")
	for name, tc := range map[string]struct {
		in            scripted
		changed, none bool // neither: a fault
	}{
		"one row":            {in: scripted{affected: affected{n: 1}}, changed: true},
		"no row":             {in: scripted{affected: affected{n: 0}}, none: true},
		"two rows":           {in: scripted{affected: affected{n: 2}}},
		"the statement":      {in: scripted{err: broken}},
		"the count of rows":  {in: scripted{affected: affected{err: broken}}},
		"a count beside one": {in: scripted{affected: affected{n: 1, err: broken}}},
	} {
		s := tc.in
		err := sqlkit.ChangeOne(t.Context(), s.open(t), none, "UPDATE t SET a = ?", int64(7))
		fails := s.err != nil || s.affected.err != nil
		if (err == nil) != tc.changed || errors.Is(err, none) != tc.none || errors.Is(err, broken) != fails {
			t.Errorf("%s: %v, want changed %v, none %v, the failure %v", name, err, tc.changed, tc.none, fails)
		}
		if s.text != "UPDATE t SET a = ?" || len(s.args) != 1 || s.args[0].Value != int64(7) {
			t.Errorf("%s: ran %q with %v", name, s.text, s.args)
		}
	}
}

// A read that failed is not a row that is missing.
func TestScanOne_Table(t *testing.T) {
	t.Parallel()
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		in    scripted
		want  int64
		found bool
		fault bool
	}{
		"a row":                   {in: scripted{rows: []driver.Value{int64(7)}}, want: 7, found: true},
		"no row":                  {},
		"the statement":           {in: scripted{err: broken}, fault: true},
		"a value of another type": {in: scripted{rows: []driver.Value{"seven"}}, fault: true},
		"NULL":                    {in: scripted{rows: []driver.Value{nil}}, fault: true},
	} {
		s := tc.in
		var got int64
		found, err := sqlkit.ScanOne(s.open(t).QueryRowContext(t.Context(), "SELECT c FROM t"), &got)
		if found != tc.found || (err != nil) != tc.fault || got != tc.want || errors.Is(err, sql.ErrNoRows) || errors.Is(err, broken) != (s.err != nil) {
			t.Errorf("%s: ScanOne = (%v, %v) with %d, want (%v, fault %v) with %d", name, found, err, got, tc.found, tc.fault, tc.want)
		}
	}
}

// Wrapped around, the highest step or generation would be the lowest (CWE-190).
func TestNumber_Table(t *testing.T) {
	t.Parallel()
	for _, v := range []uint64{0, 1, math.MaxInt64 - 1, math.MaxInt64} {
		stored, err := sqlkit.Number(v)
		if err != nil {
			t.Errorf("Number(%d): %v", v, err)
			continue
		}
		var back uint64
		s := scripted{rows: []driver.Value{stored}}
		if found, err := sqlkit.ScanOne(s.open(t).QueryRowContext(t.Context(), "SELECT c FROM t"), &back); !found || err != nil || back != v {
			t.Errorf("%d came back as %d, (%v, %v)", v, back, found, err)
		}
	}
	for _, v := range []uint64{math.MaxInt64 + 1, math.MaxUint64} {
		if got, err := sqlkit.Number(v); err == nil || got != 0 {
			t.Errorf("Number(%d) = (%d, %v), want 0 and an error", v, got, err)
		}
	}
	for _, v := range []int64{-1, math.MinInt64} {
		var back uint64
		s := scripted{rows: []driver.Value{v}}
		if found, err := sqlkit.ScanOne(s.open(t).QueryRowContext(t.Context(), "SELECT c FROM t"), &back); found || err == nil || back != 0 {
			t.Errorf("a stored %d reads %d, (%v, %v), want a fault", v, back, found, err)
		}
	}
}

// word is a string type of its own, as a sign-in method is.
type word string

func TestStrings_Table(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   []word
		want string
	}{
		{nil, `[]`},
		{[]word{}, `[]`},
		{[]word{""}, `[""]`},
		{[]word{"pwd", "otp", "pwd"}, `["pwd","otp","pwd"]`},
		{[]word{"a\"\x00"}, `["a\"\u0000"]`},
	} {
		got, err := sqlkit.Strings("a word", tc.in)
		if err != nil || got != tc.want {
			t.Errorf("Strings(%q) = (%s, %v), want %s", tc.in, got, err, tc.want)
		}
		back, err := sqlkit.ReadStrings[word](got)
		if err != nil || !slices.Equal(back, tc.in) || len(tc.in) == 0 && back != nil {
			t.Errorf("%q came back as %q, %v", tc.in, back, err)
		}
	}
	got, err := sqlkit.Strings("a word", []word{"pwd", "marker\xff"})
	if got != "" || err == nil || err.Error() != "a word is not valid UTF-8" {
		t.Errorf("Strings of a text that is not UTF-8 = (%q, %v), want a refusal without the text", got, err)
	}
}

// Read loosely, a damaged list would be an empty one, or hold an empty text that
// nobody wrote (CWE-20).
func TestReadStrings_Faults(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		``, ` `, `null`, `"pwd"`, `1`, `true`, `{}`, `{"0":"pwd"}`, `[1]`, `[null]`, `["pwd",null]`, `[["pwd"]]`, `[{}]`,
		`["pwd"`, `["pwd",]`, `["pwd"] []`, `["pwd"]x`, "[\"a\x00\"]",
	} {
		if got, err := sqlkit.ReadStrings[word](text); err == nil || got != nil {
			t.Errorf("ReadStrings(%q) = (%q, %v), want nil and an error", text, got, err)
		}
	}
}

// encoding/json puts U+FFFD in the place of what it cannot decode and answers no error, so
// two stored texts would read as one that nobody wrote (CWE-20, CWE-176).
func TestReadStrings_RefusesSubstitutedText(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"an invalid byte":               "[\"a\xff\"]",
		"a truncated rune":              "[\"\xe2\x82\"]",
		"a surrogate in raw bytes":      "[\"\xed\xa0\x80\"]",
		"a first half":                  `["\ud800"]`,
		"a first half before text":      `["\udbffa"]`,
		"a first half before an escape": `["\ud800\n"]`,
		"a second half":                 `["\udc00"]`,
		"the last second half":          `["\uDFFF"]`,
		"two first halves":              `["\ud800\ud800"]`,
		"two first halves and a second": `["\ud800\ud83d\ude00"]`,
		"the halves in the wrong order": `["\ude00\ud83d"]`,
		"a half after a whole pair":     `["\ud83d\ude00\ude00"]`,
		"a half behind a backslash":     `["\\\ud800"]`,
		"the halves in two elements":    `["\ud83d","\ude00"]`,
	} {
		if got, err := sqlkit.ReadStrings[word](text); err == nil || got != nil {
			t.Errorf("%s: ReadStrings(%q) = (%q, %v), want nil and an error", name, text, got, err)
		} else if strings.Contains(err.Error(), "ud8") {
			t.Errorf("%s: the error repeats the text: %v", name, err)
		}
	}
	for text, want := range map[string]string{
		"[\"\ufffd\"]":           "\ufffd",
		`["\ufffd"]`:             "\ufffd",
		`["\ud83d\ude00"]`:       "\U0001f600",
		`["\uD83D\uDE00\u0041"]`: "\U0001f600A",
		`["\ud7ff\ue000"]`:       "\ud7ff\ue000",
		`["\\ud800"]`:            `\ud800`,
		`["\"\\\ud83d\ude00"]`:   `"\` + "\U0001f600",
	} {
		if got, err := sqlkit.ReadStrings[word](text); err != nil || !slices.Equal(got, []word{word(want)}) {
			t.Errorf("ReadStrings(%q) = (%q, %v), want %q", text, got, err, want)
		}
	}
}

// A table that is not STRICT holds any class of value in any column, and database/sql
// reads the bytes of "7" as the number (CWE-704).
func TestInteger_TakesAnIntegerAlone(t *testing.T) {
	t.Parallel()
	for _, v := range []int64{math.MinInt64, -1, 0, 1, math.MaxInt64} {
		var n sqlkit.Integer
		if err := n.Scan(v); err != nil || int64(n) != v {
			t.Errorf("Scan(%d) = (%d, %v)", v, n, err)
		}
	}
	for _, stored := range []any{nil, []byte("7"), "7", 7.0, true, time.Unix(7, 0), int32(7), uint64(7)} {
		n := sqlkit.Integer(3)
		err := n.Scan(stored)
		if err == nil || n != 3 {
			t.Errorf("Scan(%T) = (%d, %v), want an error and nothing written", stored, n, err)
		} else if strings.Contains(err.Error(), "7") {
			t.Errorf("Scan(%T): the error repeats the value: %v", stored, err)
		}
	}
	read := func(stored driver.Value, into any) error {
		s := scripted{rows: []driver.Value{stored}}
		_, err := sqlkit.ScanOne(s.open(t).QueryRowContext(t.Context(), "SELECT c FROM t"), into)
		return err
	}
	var plain uint64
	if err := read([]byte("7"), &plain); err != nil || plain != 7 {
		t.Errorf("bytes scanned into a uint64 = (%d, %v): the gap that Integer closes is gone", plain, err)
	}
	var n sqlkit.Integer
	var optional sql.Null[sqlkit.Integer]
	for _, into := range []any{&n, &optional} {
		if err := read([]byte("7"), into); err == nil {
			t.Errorf("bytes scanned into a %T: no error", into)
		}
		if err := read(int64(7), into); err != nil {
			t.Errorf("a number scanned into a %T: %v", into, err)
		}
	}
	if n != 7 || !optional.Valid || optional.V != 7 {
		t.Errorf("7 reads %d and %+v", n, optional)
	}
	if err := read(nil, &optional); err != nil || optional.Valid {
		t.Errorf("NULL reads %+v, %v", optional, err)
	}
	if err := read(nil, &n); err == nil {
		t.Error("NULL was read as a number")
	}
}

func TestReadNumber_Table(t *testing.T) {
	t.Parallel()
	for _, v := range []uint64{0, 1, math.MaxInt64 - 1, math.MaxInt64} {
		stored, err := sqlkit.Number(v)
		if err != nil {
			t.Fatalf("Number(%d): %v", v, err)
		}
		if back, err := sqlkit.ReadNumber(sqlkit.Integer(stored)); err != nil || back != v {
			t.Errorf("%d came back as (%d, %v)", v, back, err)
		}
	}
	for _, v := range []sqlkit.Integer{-1, math.MinInt64} {
		if back, err := sqlkit.ReadNumber(v); err == nil || back != 0 {
			t.Errorf("ReadNumber(%d) = (%d, %v), want 0 and an error", v, back, err)
		} else if strings.Contains(err.Error(), "-") {
			t.Errorf("ReadNumber(%d): the error repeats the value: %v", v, err)
		}
	}
}

// A counter that is cut to the width of its field is another counter (CWE-681).
func TestReadAs_RefusesWhatDoesNotFit(t *testing.T) {
	t.Parallel()
	for _, n := range []sqlkit.Integer{0, 1, math.MaxUint16} {
		if v, err := sqlkit.ReadAs[uint16](n); err != nil || sqlkit.Integer(v) != n {
			t.Errorf("ReadAs[uint16](%d) = (%d, %v)", n, v, err)
		}
	}
	for _, n := range []sqlkit.Integer{math.MinInt64, -1, math.MaxUint16 + 1, math.MaxInt64} {
		if v, err := sqlkit.ReadAs[uint16](n); err == nil || v != 0 {
			t.Errorf("ReadAs[uint16](%d) = (%d, %v), want 0 and an error", n, v, err)
		}
	}
	for _, n := range []sqlkit.Integer{math.MinInt, -1, math.MaxInt} {
		if v, err := sqlkit.ReadAs[int](n); err != nil || sqlkit.Integer(v) != n {
			t.Errorf("ReadAs[int](%d) = (%d, %v)", n, v, err)
		}
	}
}
