package recovery_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
)

// The attack: a caller that forgot the instant writes one that reads as never
// (CWE-613).
func TestZeroNow_RefusedBeforeStorage(t *testing.T) {
	t.Parallel()
	log := &recorder{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	for name, zero := range map[string]time.Time{
		"the zero time":                 {},
		"the zero time in another zone": time.Time{}.In(time.FixedZone("+05", 5*3600)),
		"999 ns after it":               time.Time{}.Add(999),
	} {
		for _, method := range methods {
			got, err := method.call(t, m, untouchable{}, subject, zero)
			wantPlain(t, method.name+" at "+name, err)
			wantZero(t, method.name+" at "+name, got)
		}
	}
	if events := log.logged(); len(events) != 0 {
		t.Errorf("events were logged: %+v", events)
	}
	s := newScene(t)
	if _, err := s.m.Generate(t.Context(), s.st, subject, time.Time{}.Add(time.Microsecond)); err != nil {
		t.Errorf("a microsecond after the zero time: %v", err)
	}
}

// Two instances disagree about the time. A sheet has no expiry, and a code is
// spent once whichever clock asks second.
func TestSpend_ClocksDisagree(t *testing.T) {
	t.Parallel()
	const year = 365 * 24 * time.Hour
	for _, ahead := range []time.Duration{time.Hour, 10 * year, -time.Hour, -10 * year} {
		s := newScene(t)
		g, err := s.m.Generate(t.Context(), s.st, subject, now.Add(ahead))
		if err != nil {
			t.Fatal(err)
		}
		for i, clocks := range [][2]time.Time{{now, now.Add(ahead)}, {now.Add(ahead), now}} {
			code := g.Codes[i].Reveal()
			if err := s.m.Check(t.Context(), s.st, subject, code, clocks[0]); err != nil {
				t.Errorf("a sheet from a clock %v ahead: Check: %v", ahead, err)
			}
			got, err := s.m.Spend(t.Context(), s.st, subject, code, clocks[0])
			if err != nil || !got.At.Equal(clocks[0].Truncate(time.Microsecond)) {
				t.Errorf("a sheet from a clock %v ahead: Spend = (%+v, %v)", ahead, got, err)
			}
			_, err = s.m.Spend(t.Context(), s.st, subject, code, clocks[1])
			wantRefused(t, "the code again, by the other clock", err)
		}
	}
}

func TestNow_TruncatedToMicrosecond(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	at := now.Truncate(time.Microsecond)
	if at.Equal(now) {
		t.Fatal("the test's instant has no remainder")
	}
	g := s.generated(t, subject)
	if err := s.m.Check(t.Context(), s.st, subject, g.Codes[0].Reveal(), now); err != nil {
		t.Fatal(err)
	}
	fact := s.spend(t, "a code", subject, g.Codes[0].Reveal())
	if err := s.m.Remove(t.Context(), s.st, subject, now); err != nil {
		t.Fatal(err)
	}
	calls := s.st.made()
	if len(calls) != 4 || !calls[0].sheet.CreatedAt.Equal(at) || !fact.At.Equal(at) {
		t.Errorf("store calls %q, the sheet is of %v and the fact of %v, want %v", s.st.trace(), calls[0].sheet.CreatedAt, fact.At, at)
	}
	for i := range calls {
		if !calls[i].now.Equal(at) {
			t.Errorf("%s got %v, want %v", calls[i].method, calls[i].now, at)
		}
	}
	s.refused(t, "after Remove", subject, g.Codes[1].Reveal(), audit.ReasonUnknown)
}
