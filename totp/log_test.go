package totp_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/totp"
)

// errLog wraps a sentinel, so a caller that joined it would match one it must
// not.
func errLog(wraps error) error { return fmt.Errorf("the log is down: %w", wraps) }

func always(err error) func(int) error { return func(int) error { return err } }

func TestLog_ExactEvents(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes() {
		s := newScene(t)
		code := o.prepare(t, s)
		s.log.during = func(e audit.Event) {
			if got := s.st.trace(); got != o.calls {
				t.Errorf("%s: %s was logged after the store calls %q, want after %q", o.name, e.Kind(), got, o.calls)
			}
		}
		got, err := o.run(t, s, code)
		s.wantEvents(t, o.name, o.events...)
		switch {
		case o.want == nil:
			if err != nil {
				t.Errorf("%s: %v", o.name, err)
			}
			continue
		case errors.Is(o.want, errStore):
			wantPlain(t, o.name, err)
			if !errors.Is(err, errStore) {
				t.Errorf("%s: error = %v, want the store's", o.name, err)
			}
		default:
			wantRefused(t, o.name, err, o.want)
		}
		wantZero(t, o.name, got)
	}
	granted := map[string][]audit.Event{
		"Enrol":   {audit.TOTPEnrolled{Subject: subject}},
		"Confirm": {audit.TOTPConfirmed{Subject: subject}},
		"Verify":  {audit.TOTPVerified{Subject: subject}},
		"Remove":  {audit.TOTPRemoved{Subject: subject}},
	}
	for _, c := range ceremonies() { // Reseal and Import log nothing
		s := newScene(t)
		run := c.prepare(t, s)
		s.forget()
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		s.wantEvents(t, c.name, granted[c.name]...)
	}
}

type ctxKey struct{}

// The attack: guess and hang up, so that nobody hears of it (CWE-778).
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	check := func(what string, s *scene, want []audit.Event) {
		t.Helper()
		s.wantEvents(t, what, want...)
		for _, ctx := range s.log.ctxs {
			if ctx.Err() != nil || ctx.Done() != nil || ctx.Value(ctxKey{}) != "request-1" {
				t.Errorf("%s: the logger's context is canceled or lost the request's values", what)
			}
		}
	}
	for _, o := range outcomes() {
		if o.calls == "" || errors.Is(o.want, errStore) {
			continue
		}
		for i := range len(o.calls) {
			if i > 0 && o.calls[i-1] != ' ' {
				continue
			}
			s := newScene(t)
			code := o.prepare(t, s)
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request-1"))
			method, _, _ := cutWord(o.calls[i:])
			s.st.after = func(_ int, m string) {
				if m == method {
					cancel()
				}
			}
			call := s.m.Verify
			if o.confirm {
				call = s.m.Confirm
			}
			_, err := call(ctx, s.st, subject, code, now)
			if ctx.Err() == nil || (err == nil) != (o.want == nil) {
				t.Errorf("%s, canceled inside %s: error = %v, want %v", o.name, method, err, o.want)
			}
			check(o.name+", canceled inside "+method, s, o.events)
		}
	}
	s := newScene(t)
	s.enrolled(t, subject, now)
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request-1"))
	s.st.after = func(int, string) { cancel() }
	if err := s.m.Remove(ctx, s.st, subject, now); err != nil {
		t.Error(err)
	}
	check("a removal", s, []audit.Event{audit.TOTPRemoved{Subject: subject}})
}

func cutWord(s string) (word, rest string, more bool) {
	if i := slices.Index([]byte(s), ' '); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// wantUnrecorded checks an error that says only that an event was lost.
func wantUnrecorded(tb testing.TB, what string, err error) {
	tb.Helper()
	if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrLocked) {
		tb.Fatalf("%s: error = %v, want audit.ErrNotRecorded alone", what, err)
	}
}

// Access that was taken away stays away, whatever becomes of its event.
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	down := always(errLog(totp.ErrInvalidCode))
	s := newScene(t)
	s.enrolled(t, subject, now)
	s.enroll(t, subject, now)
	s.log.fails = down
	wantUnrecorded(t, "Remove", s.m.Remove(t.Context(), s.st, subject, now))
	if _, err := s.st.MemoryStore.Current(t.Context(), subject); err == nil {
		t.Error("the current record is back")
	}
	if _, err := s.st.MemoryStore.Pending(t.Context(), subject, now); err == nil {
		t.Error("the pending record is back")
	}

	s = newScene(t)
	secret := s.enrolled(t, subject, now)
	s.failed(t, subject, false, maxFailures-1)
	s.log.fails = down
	if _, err := s.m.Verify(t.Context(), s.st, subject, wrongCode(t, secret, now), now); !errors.Is(err, totp.ErrLocked) {
		t.Errorf("the last wrong code: %v", err)
	}
	if r := s.currentOf(t, subject); r.State != totp.Disabled {
		t.Errorf("the record is in state %d, want Disabled", r.State)
	}

	s = newScene(t)
	code := codeAt(t, s.enrolled(t, subject, now), now)
	s.log.fails = down
	if _, err := s.m.Verify(t.Context(), s.st, subject, code, now); err == nil {
		t.Error("a code whose event was lost gave no error")
	}
	s.log.fails = nil
	_, err := s.m.Verify(t.Context(), s.st, subject, code, now)
	wantRefused(t, "the code again", err, totp.ErrInvalidCode)
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	for _, c := range ceremonies()[:3] {
		for _, wraps := range []error{totp.ErrInvalidCode, totp.ErrLocked} {
			s := newScene(t)
			run := c.prepare(t, s)
			s.forget()
			s.log.fails = always(errLog(wraps))
			got, err := run()
			wantUnrecorded(t, c.name, err)
			wantZero(t, c.name, got)
		}
	}
}

// An outage of the log changes no answer.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes() {
		if len(o.events) == 0 || o.want == nil {
			continue
		}
		other := totp.ErrLocked
		if errors.Is(o.want, totp.ErrLocked) {
			other = totp.ErrInvalidCode
		}
		own := errors.New("the log's own error")
		down := errors.Join(own, errLog(other))
		for failing := -1; failing < len(o.events); failing++ { // -1 fails them all
			s := newScene(t)
			code := o.prepare(t, s)
			s.log.fails = func(n int) error {
				if failing == -1 || n == failing {
					return down
				}
				return nil
			}
			got, err := o.run(t, s, code)
			if !errors.Is(err, o.want) || !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, own) || errors.Is(err, other) {
				t.Errorf("%s, event %d lost: error = %v, want %v and audit.ErrNotRecorded alone", o.name, failing, err, o.want)
			}
			wantZero(t, o.name, got)
			s.wantEvents(t, o.name+": the events attempted", o.events...)
		}
	}
}

func TestLogFailureReturnsNoSecretAndNoFact(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.log.fails = always(errors.New("the log is down"))
	e, err := s.m.Enrol(t.Context(), s.st, subject, account, now)
	wantUnrecorded(t, "Enrol", err)
	if !e.Secret.IsZero() || !e.URI.IsZero() || e.ID != "" {
		t.Error("Enrol returned a secret whose event was lost")
	}
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantUnrecorded(t, "Verify", err)
	wantZero(t, "Verify", got)
}

// Undoing a confirmed enrolment would leave no factor, or bring back a secret
// that was replaced.
func TestConfirmLogFailureLeavesEnrolment(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	s.log.fails = always(errors.New("the log is down"))
	got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
	wantUnrecorded(t, "Confirm", err)
	wantZero(t, "Confirm", got)
	s.log.fails = nil
	if r := s.currentOf(t, subject); r.ID != e.ID || r.State != totp.Enabled {
		t.Errorf("record = %+v, want the new enrolment enabled", r)
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, now.Add(period)), now); err != nil {
		t.Errorf("the next code: %v", err)
	}
}

// pointer is how %#v prints a pointer inside a value: (*errors.joinError)(0xc000012345).
var pointer = regexp.MustCompile(`(\(\*[\w.]+\))\(0x[0-9a-f]+\)`)

// printed is err under the verbs a log uses, without the addresses: one address
// in four holds six decimal digits in a row, which read as a code.
func printed(err error) string {
	return pointer.ReplaceAllString(fmt.Sprintf("%v %+v %#v", err, err, err), "$1(pointer)")
}

// The search takes no address for a code, and still finds a code next to one.
func TestPrinted_DropsOnlyAddresses(t *testing.T) {
	t.Parallel()
	const code = "000000"
	forbidden := []string{code}
	const address = "&totp.failure{unrecorded:(*errors.joinError)(0xc000000000)}"
	if holding(address, forbidden) == "" {
		t.Error("the address no longer holds the code: this test proves nothing")
	}
	if text := printed(errors.New(address)); holding(text, forbidden) != "" {
		t.Errorf("an address is taken for a code: %s", text)
	}
	if text := printed(fmt.Errorf("refused: %w", errors.New("down"))); strings.Contains(text, "0x") || !strings.Contains(text, "(pointer)") {
		t.Errorf("the address of a wrapped error is still printed: %s", text)
	}
	for _, given := range []string{
		code, "refused " + code, address + code, "(*errors.joinError)(0xc000012345)" + code, "0x" + code, "0xc000012345 " + code, "(0x" + code + ")",
	} {
		for _, err := range []error{errors.New(given), fmt.Errorf("%s: %w", given, errors.New("down"))} {
			if text := printed(err); holding(text, forbidden) != code {
				t.Errorf("the search misses the code in %s", text)
			}
		}
	}
}

// The attack: read secrets and codes in the logs (CWE-532).
func TestErrorsAndEvents_HoldNoSecret(t *testing.T) {
	t.Parallel()
	const who = "somebody-in-particular"
	seen := 0
	check := func(what string, s *scene, err error, forbidden []string) {
		t.Helper()
		if err != nil {
			seen++
			if found := holding(printed(err), append(forbidden, who, account)); found != "" {
				t.Errorf("%s: the error holds %q", what, found)
			}
		}
		for _, e := range s.log.logged() {
			if found := holding(fmt.Sprintf("%+v", e), append(forbidden, account)); found != "" {
				t.Errorf("%s: an event holds %q", what, found)
			}
		}
	}
	faults := map[string]func(*probeStore){
		"none":           func(*probeStore) {},
		"down":           func(st *probeStore) { st.fails = func(int, string) error { return errStore } },
		"count fails":    func(st *probeStore) { st.fails = failAt("CountAttempt") },
		"write fails":    func(st *probeStore) { st.accept = func(string, bool) bool { return false } },
		"another record": func(st *probeStore) { st.record = func(_ string, r *totp.Record) { r.ID += "x" } },
		"another owner":  func(st *probeStore) { st.record = func(_ string, r *totp.Record) { r.Subject += "x" } },
	}
	for fault, set := range faults {
		for _, logger := range []func(int) error{nil, always(errors.New("the log is down"))} {
			s := newScene(t)
			current := s.enrolled(t, who, now)
			pending := s.enroll(t, who, now)
			forbidden := append(spellings(current), spellings(pending.Secret)...)
			forbidden = append(forbidden, pending.URI.Reveal())
			for _, r := range []totp.Record{s.currentOf(t, who), s.pendingOf(t, who)} {
				forbidden = append(forbidden, string(r.Secret), hex.EncodeToString(r.Secret), base64.StdEncoding.EncodeToString(r.Secret))
			}
			codes := []string{codeAt(t, current, now), wrongCode(t, current, now), codeAt(t, pending.Secret, now), wrongCode(t, pending.Secret, now), "987 65"}
			forbidden = append(forbidden, codes...)
			set(s.st)
			s.log.fails = logger
			for _, code := range codes {
				_, err := s.m.Verify(t.Context(), s.st, who, code, now)
				check("Verify, "+fault, s, err, forbidden)
				_, err = s.m.Confirm(t.Context(), s.st, who, code, now)
				check("Confirm, "+fault, s, err, forbidden)
			}
			_, err := s.m.Enrol(t.Context(), s.st, who, account, now)
			check("Enrol, "+fault, s, err, forbidden)
			_, err = s.m.Enrol(t.Context(), s.st, who, account+":", now)
			check("Enrol of a bad account, "+fault, s, err, forbidden)
			check("Reseal, "+fault, s, s.m.Reseal(t.Context(), s.st, who, now), forbidden)
			_, err = s.m.Import(t.Context(), s.st, who, current, 0, now)
			check("Import, "+fault, s, err, forbidden)
			check("Remove, "+fault, s, s.m.Remove(t.Context(), s.st, who, now), forbidden)
		}
	}
	if seen < 100 {
		t.Errorf("only %d errors were looked at", seen)
	}
}
