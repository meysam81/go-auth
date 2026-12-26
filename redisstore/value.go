package redisstore

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
)

const (
	longestID      = 255               // bytes of a subject, a family id or a flow id
	longestCount   = 256               // bytes of the key of a count
	margin         = time.Minute       // what a key outlives its record by
	largestInstant = 1 << 53           // a script compares doubles, exact up to here
	largestNumber  = uint64(1<<63 - 1) // the most HINCRBY counts to
)

var zeroMicros = time.Time{}.UnixMicro()

// instant encodes t as decimal microseconds, rounded towards the past. It refuses
// the zero time, against which every expired record is live, and an instant whose
// microseconds a script cannot compare exactly.
func instant(t time.Time) (string, error) {
	v := t.UnixMicro()
	switch {
	case v == zeroMicros:
		return "", errors.New("zero instant")
	case v > largestInstant || v < -largestInstant || time.UnixMicro(v).Unix() != t.Unix():
		return "", errors.New("instant out of range")
	}
	return strconv.FormatInt(v, 10), nil
}

// lifetime returns the milliseconds a key lives whose record expires at expires:
// what is left at now, rounded up, and the margin. A family has it from Create once;
// a token that joins later takes what its family has left.
func lifetime(expires, now time.Time) int64 {
	left := max(expires.UnixMicro()-now.UnixMicro(), 0)
	return (left+999)/1000 + margin.Milliseconds()
}

// checkID refuses, under what, an id that is empty, longer than longest bytes, not
// UTF-8 or that holds a NUL byte.
func checkID(what, id string, longest int) error {
	switch {
	case id == "":
		return errors.New("empty " + what)
	case len(id) > longest:
		return fmt.Errorf("%s longer than %d bytes", what, longest)
	case !utf8.ValidString(id):
		return errors.New(what + " is not valid UTF-8")
	case strings.ContainsRune(id, 0):
		return errors.New(what + " holds a NUL byte")
	}
	return nil
}

// number encodes v, and refuses one the server cannot count up.
func number(v uint64) (string, error) {
	if v > largestNumber {
		return "", errors.New("number above 2^63-1")
	}
	return strconv.FormatUint(v, 10), nil
}

// encoder turns the arguments of one call into those of a script. It keeps the
// first refusal, so a method checks once, before it sends anything.
type encoder struct{ err error }

func (e *encoder) keep(what string, err error) {
	if err != nil && e.err == nil {
		e.err = fmt.Errorf("%s: %w", what, err)
	}
}

func (e *encoder) instant(what string, t time.Time) string {
	v, err := instant(t)
	e.keep(what, err)
	return v
}

func (e *encoder) number(what string, v uint64) string {
	n, err := number(v)
	e.keep(what, err)
	return n
}

func (e *encoder) id(what, id string) {
	if err := checkID(what, id, longestID); err != nil && e.err == nil {
		e.err = err
	}
}

func (e *encoder) key(key string) {
	if err := checkID("key", key, longestCount); err != nil && e.err == nil {
		e.err = err
	}
}

func (e *encoder) digest(what string, d []byte) string {
	if len(d) == 0 {
		e.keep(what, errors.New("empty digest"))
	}
	return digestText(d)
}

func (e *encoder) methods(list []amr.Method) string {
	for _, m := range list {
		if !utf8.ValidString(string(m)) {
			e.keep("methods", errors.New("a method is not valid UTF-8"))
		}
	}
	if len(list) == 0 {
		return "[]"
	}
	b, err := json.Marshal(list)
	e.keep("methods", err)
	return string(b)
}

// proof is an amr.Proof as it is stored.
type proof struct {
	Kind uint8  `json:"k"`
	ID   string `json:"id"`
}

func (e *encoder) proofs(list []amr.Proof) string {
	out := make([]proof, len(list))
	for i, p := range list {
		if !knownInput(p.Kind) {
			e.keep("proofs", fmt.Errorf("unknown input kind %d", p.Kind))
		}
		out[i] = proof{Kind: uint8(p.Kind), ID: base64.RawURLEncoding.EncodeToString(p.ID)}
	}
	b, err := json.Marshal(out)
	e.keep("proofs", err)
	return string(b)
}

func knownInput(k amr.InputKind) bool { return k <= amr.OtherInput }

// decoder reads the reply of a script. It keeps the first value that does not
// decode: such a record is a fault of the store and never an answer.
type decoder struct{ err error }

func (d *decoder) fail(what string) {
	if d.err == nil {
		d.err = errors.New("malformed record: " + what)
	}
}

// text returns a value that must be there.
func (d *decoder) text(what string, v any) string {
	s, ok := v.(string)
	if !ok {
		d.fail(what)
	}
	return s
}

// optional returns a value that may be absent: "" then.
func (d *decoder) optional(what string, v any) string {
	if v == nil {
		return ""
	}
	return d.text(what, v)
}

func (d *decoder) number(what string, v any) uint64 {
	n, err := strconv.ParseUint(d.text(what, v), 10, 63)
	if err != nil {
		d.fail(what)
		return 0
	}
	return n
}

func (d *decoder) version(what string, v any) uint16 {
	n := d.number(what, v)
	if n > math.MaxUint16 {
		d.fail(what)
		return 0
	}
	return uint16(n)
}

func (d *decoder) instant(what string, v any) time.Time {
	n, err := strconv.ParseInt(d.text(what, v), 10, 64)
	if err != nil {
		d.fail(what)
		return time.Time{}
	}
	return time.UnixMicro(n).UTC()
}

func (d *decoder) optionalInstant(what string, v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	return d.instant(what, v)
}

func (d *decoder) boolean(what string, v any) bool {
	switch d.text(what, v) {
	case "1":
		return true
	case "0":
	default:
		d.fail(what)
	}
	return false
}

func (d *decoder) digest(what string, v any) []byte {
	b, err := base64.RawURLEncoding.DecodeString(d.text(what, v))
	if err != nil || len(b) == 0 {
		d.fail(what)
		return nil
	}
	return b
}

func (d *decoder) methods(v any) []amr.Method {
	var out []amr.Method
	if err := json.Unmarshal([]byte(d.text("methods", v)), &out); err != nil || out == nil {
		d.fail("methods")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (d *decoder) proofs(v any) []amr.Proof {
	var stored []proof
	if err := json.Unmarshal([]byte(d.text("proofs", v)), &stored); err != nil || stored == nil {
		d.fail("proofs")
	}
	var out []amr.Proof
	for _, p := range stored {
		id, err := base64.RawURLEncoding.DecodeString(p.ID)
		if err != nil || !knownInput(amr.InputKind(p.Kind)) {
			d.fail("proofs")
			return nil
		}
		out = append(out, amr.Proof{Kind: amr.InputKind(p.Kind), ID: id})
	}
	return out
}

// list and integer read a reply whose shape the script fixes.

func (d *decoder) list(v any, length int) []any {
	l, ok := v.([]any)
	if !ok || len(l) < length {
		d.fail("the reply is no list of its length")
		return make([]any, length)
	}
	return l
}

func (d *decoder) integer(v any) int64 {
	n, ok := v.(int64)
	if !ok {
		d.fail("the reply is no integer")
	}
	return n
}
