package recovery_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// refusal is a code that is refused, by Check and by Spend.
type refusal struct {
	name   string
	reason audit.Reason
	calls  bool // it reaches the store
	code   func(tb testing.TB) string
}

var refusals = []refusal{
	{"a malformed code", audit.ReasonMalformed, false, func(testing.TB) string { return "none" }},
	{"a wrong code", audit.ReasonUnknown, true, wrongCode},
}

// owed is a call of the manager and what it owes: the ceremonies, and Check and
// Spend of a refused code.
type owed struct {
	ceremony
	refused bool
}

func outcomes(tb testing.TB) []owed {
	tb.Helper()
	var all []owed
	for _, c := range ceremonies() {
		all = append(all, owed{c, false})
	}
	for _, r := range refusals {
		for _, c := range ceremonies()[1:3] {
			bad, run := r.code(tb), c.run
			c.name += " of " + r.name
			c.events = []audit.Event{audit.RecoveryRefused{Subject: subject, Reason: r.reason}}
			c.run = func(ctx context.Context, s *scene, _ string) (any, error) { return run(ctx, s, bad) }
			if !r.calls {
				c.calls = ""
			}
			all = append(all, owed{c, true})
		}
	}
	return all
}

func TestLog_ExactEvents(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes(t) {
		s, code := readyScene(t)
		s.log.during = func(e audit.Event) {
			if got := s.st.trace(); got != o.calls {
				t.Errorf("%s: %s was logged after the store calls %q, want after %q", o.name, e.Kind(), got, o.calls)
			}
		}
		got, err := o.run(t.Context(), s, code)
		if o.refused {
			wantRefused(t, o.name, err)
			wantZero(t, o.name, got)
		} else if err != nil {
			t.Errorf("%s: %v", o.name, err)
		}
		if trace := s.st.trace(); trace != o.calls {
			t.Errorf("%s: store calls %q, want %q", o.name, trace, o.calls)
		}
		s.wantEvents(t, o.name, o.events...)
	}
}

type ctxKey struct{}

// The attack: guess and hang up, so that nobody hears of it (CWE-778).
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes(t) {
		s, code := readyScene(t)
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request-1"))
		s.st.after = func(string) { cancel() }
		if o.calls == "" {
			cancel()
		}
		if _, err := o.run(ctx, s, code); (err != nil) != o.refused || errors.Is(err, context.Canceled) {
			t.Errorf("%s, canceled: error = %v", o.name, err)
		}
		if ctx.Err() == nil {
			t.Errorf("%s: the request was not canceled", o.name)
		}
		s.wantEvents(t, o.name+", canceled", o.events...)
		for _, logged := range s.log.ctxs {
			if logged.Err() != nil || logged.Done() != nil || logged.Value(ctxKey{}) != "request-1" {
				t.Errorf("%s: the logger's context is canceled or lost the request's values", o.name)
			}
		}
		cancel()
	}
}

// errLog wraps a sentinel, so a caller that joined it would match one it must not.
func errLog(wraps error) error { return fmt.Errorf("the log is down: %w", wraps) }

// What was taken away stays away, whatever becomes of its event.
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	s, _ := readyScene(t)
	s.log.down = errLog(recovery.ErrInvalidCode)
	wantUnrecorded(t, "Remove", s.m.Remove(t.Context(), s.st, subject, now))
	if _, err := s.st.MemoryStore.Status(t.Context(), subject); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the sheet is back: %v", err)
	}

	s, code := readyScene(t)
	s.log.down = errLog(recovery.ErrInvalidCode)
	_, err := s.m.Spend(t.Context(), s.st, subject, code, now)
	wantUnrecorded(t, "Spend", err)
	s.log.down = nil
	s.refused(t, "the code again", subject, code, audit.ReasonUnknown)

	s, code = readyScene(t)
	s.log.down = errLog(recovery.ErrInvalidCode)
	_, err = s.m.Generate(t.Context(), s.st, subject, now)
	wantUnrecorded(t, "Generate", err)
	s.log.down = nil
	s.refused(t, "a code of the sheet before", subject, code, audit.ReasonUnknown)
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	for _, c := range []ceremony{ceremonies()[0], ceremonies()[2]} {
		s, code := readyScene(t)
		s.log.down = errLog(recovery.ErrInvalidCode)
		got, err := c.run(t.Context(), s, code)
		wantUnrecorded(t, c.name, err)
		wantZero(t, c.name, got)
	}
	s, _ := readyScene(t)
	s.log.down = errLog(errStore)
	if _, err := s.m.Generate(t.Context(), s.st, subject, now); err == nil {
		t.Fatal("codes whose event was lost gave no error")
	}
	s.log.down = nil
	for _, code := range s.generated(t, subject).Codes {
		s.spend(t, "a sheet generated again", subject, code.Reveal())
	}
}

// An outage of the log changes no answer.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes(t) {
		if !o.refused {
			continue
		}
		s, code := readyScene(t)
		s.log.down = errLog(store.ErrNotFound)
		got, err := o.run(t.Context(), s, code)
		if !errors.Is(err, recovery.ErrInvalidCode) || !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, s.log.down) || errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: error = %v, want ErrInvalidCode and audit.ErrNotRecorded alone", o.name, err)
		}
		wantZero(t, o.name, got)
		s.wantEvents(t, o.name+": the events attempted", o.events...)
	}
}

func TestLogFailureReturnsNoCodeAndNoFact(t *testing.T) {
	t.Parallel()
	s, code := readyScene(t)
	s.log.down = errors.New("the log is down")
	fact, err := s.m.Spend(t.Context(), s.st, subject, code, now)
	wantUnrecorded(t, "Spend", err)
	if fact.Subject != "" || fact.Method != "" || fact.Proof.ID != nil {
		t.Errorf("Spend returned a fact whose event was lost: %+v", fact)
	}
	g, err := s.m.Generate(t.Context(), s.st, subject, now)
	wantUnrecorded(t, "Generate", err)
	if g.SheetID != "" || g.Codes != nil {
		t.Error("Generate returned codes whose event was lost")
	}
}

// The attack: read codes and digests in the logs (CWE-532).
func TestErrorsAndEvents_HoldNoCode(t *testing.T) {
	t.Parallel()
	const who = "somebody-in-particular"
	seen := 0
	for fault, set := range map[string]func(*scene){
		"none":         func(*scene) {},
		"store down":   func(s *scene) { s.st.fails = errStore },
		"store sticky": func(s *scene) { s.st.fails = fmt.Errorf("down: %w", recovery.ErrInvalidCode) },
		"not found":    func(s *scene) { s.st.fails = store.ErrNotFound },
		"no id":        func(s *scene) { s.st.status = func(recovery.Status) recovery.Status { return recovery.Status{} } },
		"log down":     func(s *scene) { s.log.down = errors.New("the log is down") },
	} {
		s := newScene(t)
		g := s.generated(t, who)
		var forbidden []string
		for _, code := range g.Codes {
			forbidden = append(forbidden, spellings(t, code)...)
		}
		wrong := wrongCode(t)
		typed := "see " + g.Codes[1].Reveal() // malformed, with a code in it
		forbidden = append(forbidden, spellings(t, keyring.NewSecret(wrong))...)
		forbidden = append(forbidden, typed)
		digests := s.st.made()[0].digests
		set(s)
		errs := make([]error, 0, 8)
		for _, code := range []string{g.Codes[0].Reveal(), wrong, typed} {
			_, err := s.m.Spend(t.Context(), s.st, who, code, now)
			errs = append(errs, err, s.m.Check(t.Context(), s.st, who, code, now))
		}
		_, err := s.m.Generate(t.Context(), s.st, who, now)
		errs = append(errs, err, s.m.Remove(t.Context(), s.st, who, now))
		calls := s.st.made()
		for i := range calls {
			digests = append(digests, calls[i].digests...)
		}
		for _, d := range digests {
			forbidden = append(forbidden, string(d), hex.EncodeToString(d), base64.StdEncoding.EncodeToString(d), base64.RawURLEncoding.EncodeToString(d))
		}
		for _, err := range errs {
			if err == nil {
				continue
			}
			seen++
			if holding(fmt.Sprintf("%v %+v %#v", err, err, err), append(forbidden, who)) != "" {
				t.Errorf("%s: an error holds a code, a digest or the subject", fault)
			}
		}
		for _, e := range s.log.logged() {
			if holding(fmt.Sprintf("%+v", e), forbidden) != "" {
				t.Errorf("%s: an event holds a code or a digest", fault)
			}
		}
	}
	if seen < 30 {
		t.Errorf("only %d errors were looked at", seen)
	}
}
