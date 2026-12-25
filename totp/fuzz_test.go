package totp_test

import (
	"bytes"
	"encoding/base32"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// The cleaner returns six ASCII digits or nothing, and says the same of its own
// answer and of the input with one more space.
func FuzzCode(f *testing.F) {
	for _, seed := range []string{
		"", "123456", "123 456", " 1 2 3 4 5 6 ", "12345", "1234567", "12345a", "+123456", "123\u00a0456", "123\u200b456",
		"\uff11\uff12\uff13\uff14\uff15\uff16", "123\x00456", "123\xff456", "123456" + strings.Repeat(" ", 58), "123456" + strings.Repeat(" ", 59),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		digits, ok := totp.Clean(s)
		if !ok {
			if digits != "" {
				t.Fatalf("%+q was refused with the answer %q", s, digits)
			}
			return
		}
		if len(s) > 64 {
			t.Fatalf("%d bytes were accepted", len(s))
		}
		if len(digits) != 6 || strings.Trim(digits, "0123456789") != "" {
			t.Fatalf("%+q was cleaned to %q", s, digits)
		}
		if again, ok := totp.Clean(digits); !ok || again != digits {
			t.Fatalf("cleaning %q again gives %q, %v", digits, again, ok)
		}
		if len(s) < 64 {
			if spaced, ok := totp.Clean(" " + s); !ok || spaced != digits {
				t.Fatalf("a space before %+q changes %q to %q, %v", s, digits, spaced, ok)
			}
		}
	})
}

// secretOf is the rule for an imported secret, written a second time: bits are
// collected one character after another.
func secretOf(s string) (key []byte, ok bool) {
	body := strings.TrimRight(s, "=")
	full := (len(body) + 7) / 8 * 8
	if len(s) > 104 || len(s) != len(body) && len(s) != full {
		return nil, false
	}
	switch len(body) % 8 {
	case 1, 3, 6:
		return nil, false
	}
	bits := make([]bool, 0, 5*len(body))
	for i := range len(body) {
		value := strings.IndexByte("ABCDEFGHIJKLM"+"NOPQRSTUVWXYZ"+"234567", body[i])
		if value < 0 {
			value = strings.IndexByte("abcdefghijklm"+"nopqrstuvwxyz", body[i])
		}
		if value < 0 {
			return nil, false
		}
		for shift := 4; shift >= 0; shift-- {
			bits = append(bits, value>>shift&1 == 1)
		}
	}
	for len(bits) >= 8 {
		var b byte
		for _, bit := range bits[:8] {
			b <<= 1
			if bit {
				b |= 1
			}
		}
		key, bits = append(key, b), bits[8:]
	}
	return key, len(key) >= 16 && len(key) <= 64
}

func FuzzImportSecret(f *testing.F) {
	for _, n := range []int{0, 1, 15, 16, 17, 20, 32, 63, 64, 65} {
		key := labelKey("fuzz")
		for len(key) < n {
			key = append(key, labelKey(string(key))...)
		}
		padded := base32.StdEncoding.EncodeToString(key[:n])
		unpadded := strings.TrimRight(padded, "=")
		for _, seed := range []string{padded, unpadded, strings.ToLower(unpadded), unpadded + "=", padded + "========", unpadded + "\n", unpadded + "A", " " + unpadded} {
			f.Add(seed)
		}
	}
	m := newManager(f, config(f))
	f.Fuzz(func(t *testing.T, s string) {
		st := totptest.NewMemoryStore()
		_, err := m.Import(t.Context(), st, subject, keyring.NewSecret(s), 0, now)
		key, ok := secretOf(s)
		if (err == nil) != ok {
			t.Fatalf("%+q: Import error = %v, want acceptance %v", s, err, ok)
		}
		if !ok {
			wantPlain(t, "a refused secret", err)
			return
		}
		if raw, err := totp.DecodeSecret(s); err != nil || !bytes.Equal(raw, key) {
			t.Fatalf("%+q decodes to %x (%v), want %x", s, raw, err, key)
		}
		if _, err := m.Verify(t.Context(), st, subject, codeAt(t, keyring.NewSecret(inBase32(key)), now), now); err != nil {
			t.Fatalf("%+q: Verify: %v", s, err)
		}
	})
}

// Whatever an issuer or an account holds, the app reads it back as it is, and it
// adds no parameter (CWE-74).
func FuzzEnrolURI(f *testing.F) {
	for _, seed := range [][2]string{
		{"Example", "ann@example.com"}, {"A & B", "a+b=c"}, {"é", "/../?#%"}, {"%3A", "%"}, {" ", "\x00\xff"}, {"a:b", "x"}, {"x", ":"},
		{strings.Repeat("i", 65), "x"}, {"x", strings.Repeat("a", 257)}, {"x&" + "sec" + "ret=y", "x"},
	} {
		f.Add(seed[0], seed[1])
	}
	cfg := config(f)
	f.Fuzz(func(t *testing.T, issuer, account string) {
		c := cfg
		c.Issuer = issuer
		m, err := totp.New(c)
		if ok := issuer != "" && len(issuer) <= 64 && !strings.Contains(issuer, ":"); (err == nil) != ok {
			t.Fatalf("the issuer %+q: New error = %v, want acceptance %v", issuer, err, ok)
		}
		if err != nil {
			return
		}
		e, err := m.Enrol(t.Context(), totptest.NewMemoryStore(), subject, account, now)
		if ok := account != "" && len(account) <= 256 && !strings.Contains(account, ":"); (err == nil) != ok {
			t.Fatalf("the account %+q: Enrol error = %v, want acceptance %v", account, err, ok)
		}
		if err != nil {
			return
		}
		u, err := url.Parse(e.URI.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "otpauth" || u.Host != "totp" || u.Fragment != "" || u.Path != "/"+issuer+":"+account {
			t.Fatalf("scheme %q, host %q, label %+q for %+q and %+q", u.Scheme, u.Host, u.Path, issuer, account)
		}
		if len(q) != 5 || strings.Count(u.RawQuery, "&") != 4 || q.Get("issuer") != issuer || q.Get("secret") != e.Secret.Reveal() ||
			q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
			t.Fatalf("the parameters for the issuer %+q are not the five of the format", issuer)
		}
	})
}

// recordEdits each break one rule for a stored record.
var recordEdits = []func(r *totp.Record){
	func(r *totp.Record) { r.Subject += "x" },
	func(r *totp.Record) { r.ID = "" },
	func(r *totp.Record) { r.ID += "x" },
	func(r *totp.Record) { r.Secret = nil },
	func(r *totp.Record) { r.Secret = append(keyring.Sealed(nil), r.Secret[:max(0, len(r.Secret)-1)]...) },
	func(r *totp.Record) { r.State = totp.StateUnset },
	func(r *totp.Record) { r.State += 3 },
	func(r *totp.Record) { r.CreatedAt = time.Time{} },
	func(r *totp.Record) { r.ConfirmedAt, r.ExpiresAt = time.Time{}, time.Time{} },
}

// A fact comes back exactly when the store answered with a record that keeps
// every rule and with writes that took effect (CWE-636).
func FuzzVerify_StoreAnswersNeverGrant(f *testing.F) {
	f.Add(uint16(0), 0, 1, true, true, false)
	f.Add(uint16(0), 0, 1, true, true, true)
	f.Add(uint16(0), maxFailures, maxFailures, true, true, false)
	f.Add(uint16(0), -1, 0, true, false, true)
	f.Add(uint16(0), 0, maxFailures+1, true, true, false)
	f.Add(uint16(0), 0, 1, false, true, false)
	for i := range recordEdits {
		f.Add(uint16(1<<i), 0, 1, true, true, i%2 == 0)
	}
	cfg := config(f)
	m := newManager(f, cfg)
	f.Fuzz(func(t *testing.T, edits uint16, failures, count int, counted, accepted, confirm bool) {
		s := &scene{m: m, st: newProbe(), log: &recorder{}, cfg: cfg}
		call, prepare := m.Verify, s.enrolled
		if confirm {
			call = m.Confirm
			prepare = func(tb testing.TB, who string, at time.Time) keyring.Secret { return s.enroll(tb, who, at).Secret }
		}
		code := codeAt(t, prepare(t, subject, now), now)
		edits %= 1 << len(recordEdits)
		s.st.record = func(_ string, r *totp.Record) {
			r.Failures = failures
			for i, edit := range recordEdits {
				if edits>>i&1 == 1 {
					edit(r)
				}
			}
		}
		s.st.count = func(int, bool) (int, bool) { return count, counted }
		s.st.accept = func(string, bool) bool { return accepted }
		got, err := call(t.Context(), s.st, subject, code, now)
		good := edits == 0 && failures >= 0 && failures < maxFailures && counted && count >= 1 && count <= maxFailures && accepted
		if (err == nil) != good {
			t.Fatalf("edits %b, %d failures, counted %v as %d, accepted %v: error = %v, want a fact %v", edits, failures, counted, count, accepted, err, good)
		}
		if err != nil {
			wantZero(t, "a refusal", got)
		}
	})
}

// entry is what the oracle knows of one record.
type entry struct {
	id        string
	secret    keyring.Secret
	pending   bool
	expires   time.Time
	last      uint64
	failures  int
	disabled  bool
	acceptedN map[uint64]bool
}

// oracle is a second, simple model of the package: plain maps and rules in the
// order the contract states them.
type oracle struct {
	pending, current map[string]*entry
	at               time.Time
	failCall         int // the store call of the next operation that fails, -1 for none
	logFails         bool
}

// answers of the oracle.
const (
	fine    = "a success"
	invalid = "ErrInvalidCode"
	locked  = "ErrLocked"
	faulty  = "a fault"
)

func (o *oracle) match(t *testing.T, secret keyring.Secret, code string) (step uint64, ok bool) {
	t.Helper()
	for _, offset := range []time.Duration{-period, 0, period} {
		if at := o.at.Add(offset); codeAt(t, secret, at) == code {
			step, ok = stepOf(at), true
		}
	}
	return step, ok
}

func (o *oracle) enter(t *testing.T, who, code string, confirm bool) string {
	t.Helper()
	slot := o.current
	if confirm {
		slot = o.pending
	}
	if len(code) != 6 {
		return invalid
	}
	if o.failCall == 0 {
		return faulty
	}
	e := slot[who]
	if e == nil || confirm && !e.expires.After(o.at) {
		return invalid
	}
	if e.disabled || e.failures == maxFailures {
		return locked
	}
	if o.failCall == 1 {
		return faulty
	}
	e.failures++
	e.disabled = !confirm && e.failures == maxFailures
	step, ok := o.match(t, e.secret, code)
	switch {
	case !ok && e.failures == maxFailures:
		return locked
	case !ok:
		return invalid
	case o.failCall == 2:
		return faulty
	case !confirm && step <= e.last:
		return invalid
	}
	if e.acceptedN[step] {
		t.Fatalf("step %d of %s was accepted twice", step, e.id)
	}
	e.acceptedN[step] = true
	e.last, e.failures, e.disabled = step, 0, false
	if confirm {
		e.pending = false
		o.current[who] = e
		delete(o.pending, who)
	}
	return fine
}

func classify(err error) string {
	switch {
	case errors.Is(err, totp.ErrInvalidCode):
		return invalid
	case errors.Is(err, totp.ErrLocked):
		return locked
	case err == nil, errors.Is(err, audit.ErrNotRecorded) && !errors.Is(err, errStore):
		return fine
	}
	return faulty
}

// same checks the stored records of who against the oracle.
func (o *oracle) same(t *testing.T, st *totptest.MemoryStore, who string) {
	t.Helper()
	current, err := st.Current(t.Context(), who)
	e := o.current[who]
	if errors.Is(err, store.ErrNotFound) != (e == nil) {
		t.Fatalf("Current of %s: %v, the oracle holds %+v", who, err, e)
	}
	if e != nil {
		if current.ID != e.id || current.LastStep != e.last || current.Failures != e.failures || (current.State == totp.Disabled) != e.disabled {
			t.Fatalf("Current of %s = %+v, the oracle holds %+v", who, current, e)
		}
	}
	pending, err := st.Pending(t.Context(), who, time.Unix(0, 0))
	e = o.pending[who]
	if errors.Is(err, store.ErrNotFound) != (e == nil) {
		t.Fatalf("Pending of %s: %v, the oracle holds %+v", who, err, e)
	}
	if e != nil && (pending.ID != e.id || pending.Failures != e.failures) {
		t.Fatalf("Pending of %s = %+v, the oracle holds %+v", who, pending, e)
	}
}

func FuzzManager_AgainstModel(f *testing.F) {
	for _, seed := range [][]byte{
		{0, 0, 1, 1, 8, 9, 3, 1, 5, 0, 3, 2, 5, 0},                          // enrolled, confirmed, verified, replayed
		{0, 0, 1, 1, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 8, 9, 3, 1, 0, 0, 1, 1},  // guessed at until disabled, enrolled again
		{0, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 1, 1, 0, 1, 1, 1},              // a pending record spent
		{0, 0, 1, 1, 7, 0, 10, 0, 7, 0, 8, 9, 3, 1, 6, 0, 3, 1},             // resealed around a promotion, removed
		{0, 0, 1, 1, 8, 9, 9, 3, 3, 1, 9, 16, 3, 1, 9, 1, 0, 0, 8, 0, 3, 1}, // a failing store and log, the clock back
		{0, 0, 8, 15, 1, 1, 0, 0, 1, 1, 0, 0, 11, 0, 11, 1, 5, 128, 0, 128}, // an expired enrolment, malformed codes
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, ops []byte) {
		s := newScene(t)
		k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
		managers := make([]*totp.Manager, 0, 2)
		both := ringOf(t, k1, k2)
		for _, ring := range []*keyring.Ring{both, ringOf(t, k2, k1)} {
			cfg := s.cfg
			cfg.Ring = ring
			managers = append(managers, newManager(t, cfg))
		}
		o := &oracle{pending: map[string]*entry{}, current: map[string]*entry{}, at: now, failCall: -1}
		used := map[string]string{} // the last accepted code of a subject
		m := managers[0]
		for ops = ops[:min(len(ops), 128)]; len(ops) >= 2; ops = ops[2:] {
			op, arg := ops[0]%12, ops[1]
			who := []string{"account-a", "account-b"}[arg>>7]
			arg &= 0x7f
			switch op {
			case 8: // the clock moves by -7 to 7 steps, or past an expiry
				if arg %= 16; arg == 15 {
					o.at = o.at.Add(ttl)
				} else {
					o.at = o.at.Add(time.Duration(int(arg)-7) * period)
				}
				continue
			case 9:
				o.failCall, o.logFails = int(arg%4)-1, arg&16 != 0
				continue
			case 10:
				m = managers[1]
				continue
			}

			s.forget()
			s.st.fails = func(n int, _ string) error {
				if n == o.failCall {
					return errStore
				}
				return nil
			}
			s.log.fails = nil
			if o.logFails {
				s.log.fails = always(errors.New("the log is down"))
			}
			offset := time.Duration(int(arg%3)-1) * period
			confirm := op == 1 || op == 2 || op == 11 && arg%2 == 1
			slot := o.current
			if confirm {
				slot = o.pending
			}
			code := "000000"
			if e := slot[who]; e != nil {
				code = codeAt(t, e.secret, o.at.Add(offset))
				if op == 2 || op == 4 {
					code = wrongCode(t, e.secret, o.at)
				}
			}
			switch {
			case op == 5 && used[who] != "":
				code = used[who]
			case op == 11:
				code = "12345"
			}

			var got totp.Verified
			var err error
			want := fine
			switch op {
			case 0:
				var e totp.Enrolment
				if e, err = m.Enrol(t.Context(), s.st, who, account, o.at); err != nil {
					wantZero(t, "Enrol", e)
				}
				if o.failCall == 0 {
					want = faulty
					break
				}
				r := s.pendingOf(t, who)
				if err != nil { // the secret whose event was lost is known to nobody but the test
					raw, openErr := both.Open("totp.secret", keyring.Frame([]byte(who), []byte(r.ID), []byte{1}), r.Secret)
					if openErr != nil {
						t.Fatal(openErr)
					}
					e.Secret = keyring.NewSecret(inBase32(raw))
				}
				o.pending[who] = &entry{id: r.ID, secret: e.Secret, pending: true, expires: r.ExpiresAt, acceptedN: map[uint64]bool{}}
			case 6:
				err = m.Remove(t.Context(), s.st, who, o.at)
				if o.failCall == 0 {
					want = faulty
				} else {
					delete(o.pending, who)
					delete(o.current, who)
				}
			case 7:
				err = m.Reseal(t.Context(), s.st, who, o.at)
				if o.failCall >= 0 && o.failCall < len(s.st.made()) {
					want = faulty
				}
			default:
				call := m.Verify
				if confirm {
					call = m.Confirm
				}
				got, err = call(t.Context(), s.st, who, code, o.at)
				want = o.enter(t, who, code, confirm)
				if want == fine {
					used[who] = code
				}
			}
			if class := classify(err); class != want {
				t.Fatalf("operation %d for %s: %s (%v), the oracle says %s", op, who, class, err, want)
			}
			if err != nil {
				wantZero(t, "an error", got)
			}
			if logged := len(s.log.logged()) > 0; o.logFails && logged != errors.Is(err, audit.ErrNotRecorded) {
				t.Fatalf("operation %d: an event was lost: %v, error = %v", op, logged, err)
			}
			o.failCall, o.logFails = -1, false
			for _, each := range []string{"account-a", "account-b"} {
				o.same(t, s.st.MemoryStore, each)
			}
		}
	})
}
