package recovery_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/recovery"
)

func TestSpend_FactIsExact(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	got := s.spend(t, "a code", subject, g.Codes[3].Reveal())
	if got.Subject != subject || got.Method != written || got.Remaining != count-1 || !got.At.Equal(now.Truncate(time.Microsecond)) {
		t.Errorf("the fact is %+v", got)
	}
	if got.Proof.Kind != amr.RecoveryInput || string(got.Proof.ID) != g.SheetID {
		t.Errorf("the proof is %+v, want the bytes of the sheet id", got.Proof)
	}
	// The sheet is the one the store answered with, not one the manager remembers.
	s.st.status = func(st recovery.Status) recovery.Status { st.SheetID = "another"; st.Remaining = 3; return st }
	got = s.spend(t, "a code", subject, g.Codes[4].Reveal())
	if string(got.Proof.ID) != "another" || got.Remaining != 3 {
		t.Errorf("the fact is %+v, want what the store answered", got)
	}
}

// typings are the ways in which people type one code. The second character of a
// group is left alone, so each differs from the code as shown.
func typings(shown string) map[string]string {
	canonical := strings.ReplaceAll(shown, "-", "")
	return map[string]string{
		"as shown":           shown,
		"without hyphens":    canonical,
		"in lower case":      strings.ToLower(shown),
		"with spaces":        " " + strings.ReplaceAll(shown, "-", " ") + "\n",
		"with letters":       strings.NewReplacer("0", "O", "1", "l").Replace(shown),
		"with small letters": strings.NewReplacer("0", "o", "1", "i").Replace(strings.ToLower(shown)),
		"a zero-width space": canonical[:8] + "\u200b" + canonical[8:],
		"in full width":      fullWidth(shown),
	}
}

// The attack: use one code twice, spelled another way (replay, CWE-294).
func TestCodeSpentOnce(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	shown := g.Codes[0].Reveal()
	s.spend(t, "a code", subject, shown)
	for name, typed := range typings(shown) {
		s.refused(t, "a spent code, "+name, subject, typed, audit.ReasonUnknown)
	}
	if left := s.held(t, subject).Remaining; left != count-1 {
		t.Errorf("%d codes left, want %d", left, count-1)
	}
}

func TestSpend_AcceptsWhatNormaliseAccepts(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	names := make([]string, 0, count)
	for name := range typings(wrongCode(t)) {
		names = append(names, name)
	}
	for i, code := range s.generated(t, subject).Codes {
		name := names[i%len(names)]
		typed := typings(code.Reveal())[name]
		if err := s.m.Check(t.Context(), s.st, subject, typed, now); err != nil {
			t.Errorf("%s: Check: %v", name, err)
		}
		if got := s.spend(t, name, subject, typed); got.Remaining != count-1-i {
			t.Errorf("%s: %d codes left", name, got.Remaining)
		}
	}
}

func TestCheckSpendsNothing(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	code := s.generated(t, subject).Codes[0].Reveal()
	s.forget()
	for range 100 {
		if err := s.m.Check(t.Context(), s.st, subject, code, now); err != nil {
			t.Fatal(err)
		}
	}
	s.wantEvents(t, "100 calls of Check")
	if left := s.held(t, subject).Remaining; left != count {
		t.Errorf("%d codes left after Check, want %d", left, count)
	}
	s.spend(t, "a code that was checked", subject, code)
	s.refused(t, "the code again", subject, code, audit.ReasonUnknown)
}

// The attack: a second request spends the code between the check of the first and
// its spend (CWE-367). Check promises nothing.
func TestCheckThenSpend_SpentBetweenIsRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	code := s.generated(t, subject).Codes[0].Reveal()
	if err := s.m.Check(t.Context(), s.st, subject, code, now); err != nil {
		t.Fatal(err)
	}
	s.spend(t, "the other request", subject, code)
	got, err := s.m.Spend(t.Context(), s.st, subject, code, now)
	wantRefused(t, "the request that checked", err)
	wantZero(t, "the request that checked", got)
}

func TestLastCodeStillMints(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	var last recovery.Verified
	for i, code := range g.Codes {
		last = s.spend(t, "one code after another", subject, code.Reveal())
		if last.Remaining != count-1-i {
			t.Errorf("code %d left %d", i, last.Remaining)
		}
	}
	in := recovery.FingerprintInputs(s.held(t, subject))
	if !in.Any() || !in.Contains(last.Proof.ID) {
		t.Fatal("a sheet with no code left is not held")
	}
	methods := []amr.Method{amr.PWD, last.Method}
	proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, last.Proof}
	if !policy().Backed(methods, proofs, stateWith(in)) {
		t.Error("a password and the last code are not backed")
	}
	if !policy().Satisfies(methods, amr.MultiFactor) {
		t.Error("a password and a code are not two factors under a policy that says so")
	}
}

// The attack: name another subject and use a code of one's own (CWE-639).
func TestCodeOfAnotherSubjectRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	mine, theirs := s.generated(t, subject), s.generated(t, other)
	s.refused(t, "a code of another subject", other, mine.Codes[0].Reveal(), audit.ReasonUnknown)
	s.refused(t, "a code of another subject", subject, theirs.Codes[0].Reveal(), audit.ReasonUnknown)
	s.spend(t, "the owner's code", subject, mine.Codes[0].Reveal())
}

// The attack: whoever can write to the database copies the digests of a sheet they
// hold to another subject (CWE-639).
func TestDigestCopiedToAnotherSubjectRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	g := s.generated(t, subject)
	sheet := s.st.made()[0].sheet
	sheet.Subject = other
	if err := s.st.MemoryStore.Replace(t.Context(), sheet, now); err != nil {
		t.Fatal(err)
	}
	for _, code := range g.Codes {
		s.refused(t, "a code whose digest was copied", other, code.Reveal(), audit.ReasonUnknown)
	}
	if left := s.held(t, other).Remaining; left != count {
		t.Errorf("%d of the copied codes are left, want %d", left, count)
	}
	s.spend(t, "the owner's code", subject, g.Codes[0].Reveal())
}

// The attack: tell an account without a sheet, or a spent code, by the answer
// (CWE-204).
func TestRefusals_AreOneAnswer(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.cfg.Ring = ringOf(t, keyOf(t, "k2"), keyOf(t, "k1"))
	s.m = newManager(t, s.cfg)
	replaced := s.generated(t, subject)
	held, theirs := s.generated(t, subject), s.generated(t, other)
	s.spend(t, "a code", subject, held.Codes[0].Reveal())
	for name, tc := range map[string]struct{ subject, code string }{
		"a wrong code":               {subject, wrongCode(t)},
		"a spent code":               {subject, held.Codes[0].Reveal()},
		"a code of another subject":  {subject, theirs.Codes[0].Reveal()},
		"a code of a replaced sheet": {subject, replaced.Codes[0].Reveal()},
		"a subject without a sheet":  {"account-3", held.Codes[1].Reveal()},
	} {
		s.refused(t, name, tc.subject, tc.code, audit.ReasonUnknown)
		calls := s.st.made()
		if len(calls) != 2 || calls[0].method != "Find" || calls[1].method != "Spend" || len(calls[0].digests) != 2 || len(calls[1].digests) != 2 {
			t.Errorf("%s: store calls %q, want one Find and one Spend, each with a digest for each key", name, s.st.trace())
		}
		if err := s.m.Check(t.Context(), s.st, tc.subject, tc.code, now); err == nil || err.Error() != recovery.ErrInvalidCode.Error() {
			t.Errorf("%s: error = %q", name, err)
		}
	}
	if err := s.m.Check(t.Context(), s.st, subject, "", now); err == nil || err.Error() != recovery.ErrInvalidCode.Error() {
		t.Errorf("a malformed code: error = %q", err)
	}
}

func TestSpend_MalformedNeverReachesTheStore(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	code := s.generated(t, subject).Codes[0].Reveal()
	inputs := refusedInputs()
	inputs["257 bytes"] = code + strings.Repeat(" ", 257-len(code))
	for name, typed := range inputs {
		s.refused(t, name, subject, typed, audit.ReasonMalformed)
		if trace := s.st.trace(); trace != "" {
			t.Errorf("%s: store calls %q, want none", name, trace)
		}
	}
	s.spend(t, "the code itself", subject, code)
}

// What a call of the store gets: this subject, a digest for each key and the
// instant, in one call.
func TestCheckAndSpend_OneStoreCall(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.cfg.Ring = ringOf(t, keyOf(t, "k2"), keyOf(t, "k1"))
	s.m = newManager(t, s.cfg)
	code := s.generated(t, subject).Codes[0].Reveal()
	stored := s.st.made()[0].digests[0]
	for _, method := range []string{"Find", "Spend"} {
		s.forget()
		var err error
		if method == "Find" {
			err = s.m.Check(t.Context(), s.st, subject, code, now)
		} else {
			_, err = s.m.Spend(t.Context(), s.st, subject, code, now)
		}
		if err != nil || s.st.trace() != method {
			t.Fatalf("store calls %q, want one %s (%v)", s.st.trace(), method, err)
		}
		c := s.st.made()[0]
		ids := make([]string, 0, len(c.digests))
		for _, d := range c.digests {
			id, _ := d.KeyID()
			ids = append(ids, id)
		}
		if c.subject != subject || !c.now.Equal(now.Truncate(time.Microsecond)) || !slices.Equal(ids, []string{"k2", "k1"}) || !c.digests[0].Equal(stored) {
			t.Errorf("%s got the subject %q, the keys %v and the instant %v", method, c.subject, ids, c.now)
		}
	}
}

func TestErrInvalidCode_Text(t *testing.T) {
	t.Parallel()
	if got := fmt.Sprint(recovery.ErrInvalidCode); got != "recovery: invalid code" {
		t.Errorf("the text is %q", got)
	}
}
