package recovery_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/recovery"
)

// meet returns a hook that holds the calls of a store until n of them have come,
// so that a race is forced and not hoped for, and a function that each caller runs
// when it is done. The test fails when a caller is done and the others still wait
// for it, and when nobody comes within a minute.
func meet(t *testing.T, n int32) (hook func(method string), done func()) {
	t.Helper()
	var come atomic.Int32
	var met sync.Once
	all := make(chan struct{})
	hook = func(string) {
		if come.Add(1) == n {
			met.Do(func() { close(all) })
		}
		select {
		case <-all:
		case <-time.After(time.Minute):
			t.Errorf("%d of %d calls met: the race was not run", come.Load(), n)
		}
	}
	return hook, func() {
		met.Do(func() {
			t.Error("a caller was done before its call met the others: the race was not run")
			close(all)
		})
	}
}

// The attack: one code sent in many requests at once (CWE-367).
func TestConcurrentSpendOneWinner(t *testing.T) {
	t.Parallel()
	const callers = 32
	s, code := readyScene(t)
	hook, done := meet(t, callers)
	s.st.before = hook
	facts, errs := make([]recovery.Verified, callers), make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { defer done(); facts[i], errs[i] = s.m.Spend(t.Context(), s.st, subject, code, now) })
	}
	wg.Wait()
	won := 0
	for i, err := range errs {
		if err == nil {
			won++
			if facts[i].Remaining != count-1 {
				t.Errorf("the fact says that %d codes remain, want %d", facts[i].Remaining, count-1)
			}
			continue
		}
		wantRefused(t, "a caller that lost", err)
		wantZero(t, "a caller that lost", facts[i])
	}
	if won != 1 || s.held(t, subject).Remaining != count-1 {
		t.Errorf("%d of %d callers spent one code, %d are left", won, callers, s.held(t, subject).Remaining)
	}
	used, refused := 0, 0
	for _, e := range s.log.logged() {
		switch e.(type) {
		case audit.RecoveryUsed:
			used++
		case audit.RecoveryRefused:
			refused++
		}
	}
	if used != 1 || refused != callers-1 {
		t.Errorf("%d uses and %d refusals were logged", used, refused)
	}
}

func TestConcurrentReplaceLeavesOneSheet(t *testing.T) {
	t.Parallel()
	const callers = 16
	s := newScene(t)
	hook, done := meet(t, callers)
	s.st.before = hook
	sheets, errs := make([]recovery.Generated, callers), make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { defer done(); sheets[i], errs[i] = s.m.Generate(t.Context(), s.st, subject, now) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	s.st.before = nil
	held := s.held(t, subject)
	if held.Remaining != count {
		t.Errorf("%d codes are left, want %d", held.Remaining, count)
	}
	won := 0
	for _, g := range sheets {
		if g.SheetID == held.SheetID {
			won++
		}
		for _, code := range g.Codes {
			err := s.m.Check(t.Context(), s.st, subject, code.Reveal(), now)
			if g.SheetID != held.SheetID {
				wantRefused(t, "a code of a sheet that lost", err)
			} else if err != nil {
				t.Errorf("a code of the sheet that is held: %v", err)
			}
		}
	}
	if won != 1 {
		t.Errorf("%d callers got the sheet that is held, want 1", won)
	}
}

// The attack: a spend that overlaps a new sheet is taken for a proof of the new
// one, and the session outlives the replacement (CWE-613).
func TestConcurrentGenerateAndSpend_FactNamesItsOwnSheet(t *testing.T) {
	t.Parallel()
	for range 50 {
		s := newScene(t)
		old := s.generated(t, subject)
		hook, done := meet(t, 2)
		s.st.before = hook
		var fact recovery.Verified
		var fresh recovery.Generated
		var spent, generated error
		var wg sync.WaitGroup
		wg.Go(func() { defer done(); fact, spent = s.m.Spend(t.Context(), s.st, subject, old.Codes[0].Reveal(), now) })
		wg.Go(func() { defer done(); fresh, generated = s.m.Generate(t.Context(), s.st, subject, now) })
		wg.Wait()
		if generated != nil {
			t.Fatal(generated)
		}
		if spent != nil {
			wantRefused(t, "a code of the old sheet", spent)
		} else if string(fact.Proof.ID) != old.SheetID {
			t.Errorf("the fact names the sheet %q, want the old one", fact.Proof.ID)
		}
		held := s.held(t, subject)
		if held.SheetID != fresh.SheetID || held.Remaining != count {
			t.Errorf("the subject holds %+v, want the new sheet, whole", held)
		}
		if recovery.FingerprintInputs(held).Contains(fact.Proof.ID) {
			t.Error("the fact backs a session after the replacement")
		}
	}
}

// One manager serves every request.
func TestManager_ConcurrentUse(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	var wg sync.WaitGroup
	for i := range 16 {
		who := subject + string(rune('a'+i))
		wg.Go(func() {
			g, err := s.m.Generate(t.Context(), s.st, who, now)
			if err != nil {
				t.Error(err)
				return
			}
			for _, code := range g.Codes {
				if err := s.m.Check(t.Context(), s.st, who, code.Reveal(), now); err != nil {
					t.Error(err)
				}
				if _, err := s.m.Spend(t.Context(), s.st, who, code.Reveal(), now); err != nil {
					t.Error(err)
				}
			}
			if err := s.m.Remove(t.Context(), s.st, who, now); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(s.log.logged()); n != 16*(count+2) {
		t.Errorf("%d events, want %d", n, 16*(count+2))
	}
}
