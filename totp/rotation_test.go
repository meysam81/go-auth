package totp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// rotation holds a Manager for each step of a key change, over one store: k1
// alone, k2 known, k2 active, k1 gone.
type rotation struct {
	*scene
	old, phase1, phase2, after *totp.Manager
}

func newRotation(tb testing.TB) *rotation {
	tb.Helper()
	k1, k2 := keyOf(tb, "k1"), keyOf(tb, "k2")
	r := &rotation{scene: newScene(tb)}
	manager := func(keys ...keyring.Key) *totp.Manager {
		cfg := r.cfg
		cfg.Ring = ringOf(tb, keys...)
		return newManager(tb, cfg)
	}
	r.old, r.phase1, r.phase2, r.after = manager(k1), manager(k1, k2), manager(k2, k1), manager(k2)
	r.m = r.old
	return r
}

func keyID(tb testing.TB, r totp.Record) string {
	tb.Helper()
	id, ok := r.Secret.KeyID()
	if !ok {
		tb.Fatal("the stored secret is not a sealed value")
	}
	return id
}

func TestVerify_KeyPromotionInFlight(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	secret := r.enrolled(t, subject, now)
	if id := keyID(t, r.currentOf(t, subject)); id != "k1" {
		t.Fatalf("the secret is sealed under %s, want k1", id)
	}
	// Instances of two steps serve the same subject: a code passes once in all.
	for i, order := range [][2]*totp.Manager{{r.phase1, r.phase2}, {r.phase2, r.phase1}} {
		at := now.Add(time.Duration(i) * period)
		code := codeAt(t, secret, at)
		if _, err := order[0].Verify(t.Context(), r.st, subject, code, at); err != nil {
			t.Errorf("order %d: %v", i, err)
		}
		_, err := order[1].Verify(t.Context(), r.st, subject, code, at)
		wantRefused(t, "the code on the other instance", err, totp.ErrInvalidCode)
	}

	r.m = r.phase2
	secret = r.enrolled(t, subject, now)
	if id := keyID(t, r.currentOf(t, subject)); id != "k2" {
		t.Fatalf("the secret is sealed under %s, want k2", id)
	}
	if _, err := r.phase1.Verify(t.Context(), r.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("a secret enrolled under the new key, on an instance that only knows it: %v", err)
	}
}

func TestConfirm_KeyPromotionInFlight(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	r.m = r.phase1
	e := r.enroll(t, subject, now)
	if _, err := r.phase2.Confirm(t.Context(), r.st, subject, codeAt(t, e.Secret, now), now); err != nil {
		t.Fatal(err)
	}
	if id := keyID(t, r.currentOf(t, subject)); id != "k2" {
		t.Errorf("the confirmed secret is sealed under %s, want k2", id)
	}
}

// A key taken out too early is a mistake of the operator. It must not use up the
// owner's attempts or look like a wrong code, and it can be undone.
func TestVerify_DroppedKeyIsAFault(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	secret := r.enrolled(t, subject, now)
	for range 2 * maxFailures {
		got, err := r.after.Verify(t.Context(), r.st, subject, codeAt(t, secret, now), now)
		wantPlain(t, "a secret whose key is gone", err)
		wantZero(t, "a secret whose key is gone", got)
		if errors.Is(err, keyring.ErrOpen) {
			t.Errorf("error %v matches keyring.ErrOpen, want one that matches no sentinel", err)
		}
	}
	r.wantEvents(t, "a secret whose key is gone")
	if held := r.currentOf(t, subject); held.State != totp.Enabled || held.Failures != 0 {
		t.Errorf("the record is in state %d with %d failures", held.State, held.Failures)
	}
	if _, err := r.phase2.Verify(t.Context(), r.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("with the key back: %v", err)
	}
}

func TestReseal_RotatesBothSlots(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	secret := r.enrolled(t, subject, now)
	r.failed(t, subject, false, 2)
	pending := r.enroll(t, subject, now)
	const locked = "account-locked"
	r.enrolled(t, locked, now)
	r.disable(t, locked)
	before := []totp.Record{r.currentOf(t, subject), r.pendingOf(t, subject), r.currentOf(t, locked)}
	r.forget()
	for _, who := range []string{subject, locked} {
		if err := r.phase2.Reseal(t.Context(), r.st, who, now); err != nil {
			t.Fatal(err)
		}
	}
	r.wantEvents(t, "Reseal")
	for i, got := range []totp.Record{r.currentOf(t, subject), r.pendingOf(t, subject), r.currentOf(t, locked)} {
		if id := keyID(t, got); id != "k2" {
			t.Errorf("record %d is sealed under %s, want k2", i, id)
		}
		got.Secret, before[i].Secret = nil, nil
		if want := before[i]; got.Subject != want.Subject || got.ID != want.ID || got.State != want.State || got.LastStep != want.LastStep || got.Failures != want.Failures || !got.CreatedAt.Equal(want.CreatedAt) || !got.ConfirmedAt.Equal(want.ConfirmedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Errorf("record %d = %+v, want %+v", i, got, want)
		}
	}
	if _, err := r.after.Verify(t.Context(), r.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("the current secret without the old key: %v", err)
	}
	if _, err := r.after.Confirm(t.Context(), r.st, subject, codeAt(t, pending.Secret, now), now); err != nil {
		t.Errorf("the pending secret without the old key: %v", err)
	}
	_, err := r.after.Verify(t.Context(), r.st, locked, "123456", now)
	wantRefused(t, "the disabled secret", err, totp.ErrLocked)
}

// An operator who is told nil drops the old key. A secret that an instance
// enrolled under it a moment ago must therefore not end in nil.
func TestResealKeepsAConcurrentEnrolment(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	r.enrolled(t, subject, now)
	var enrolled totp.Enrolment
	r.st.before = func(_ int, method string) {
		if method != "Reseal" {
			return
		}
		inner := r.st.MemoryStore
		var err error
		if enrolled, err = r.old.Enrol(t.Context(), inner, subject, account, now); err != nil {
			t.Error(err)
		}
		if _, err = r.old.Confirm(t.Context(), inner, subject, codeAt(t, enrolled.Secret, now), now); err != nil {
			t.Error(err)
		}
	}
	err := r.phase2.Reseal(t.Context(), r.st, subject, now)
	wantPlain(t, "an enrolment during Reseal", err)
	if !strings.Contains(err.Error(), "again") {
		t.Errorf("error %q does not ask to run it again", err)
	}
	r.st.before = nil
	if held := r.currentOf(t, subject); held.ID != enrolled.ID || keyID(t, held) != "k1" {
		t.Errorf("the record is %q under %s, want the new enrolment untouched", held.ID, keyID(t, held))
	}
	if err := r.phase2.Reseal(t.Context(), r.st, subject, now); err != nil {
		t.Errorf("the second run: %v", err)
	}
	next := now.Add(period)
	if _, err := r.after.Verify(t.Context(), r.st, subject, codeAt(t, enrolled.Secret, next), next); err != nil {
		t.Errorf("the new secret without the old key: %v", err)
	}
}

// The same with an instance that still seals under the old key and confirms while
// Reseal is between the two secrets: the pending one is read first, or both reads
// miss the secret that moved.
func TestReseal_ConfirmBetweenTheSlotsLeavesNoOldKey(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	e := r.enroll(t, subject, now)
	reads := 0
	r.st.before = func(_ int, method string) {
		if method != "Pending" && method != "Current" {
			return
		}
		reads++
		if reads != 2 {
			return
		}
		if _, err := r.phase1.Confirm(t.Context(), r.st.MemoryStore, subject, codeAt(t, e.Secret, now), now); err != nil {
			t.Error(err)
		}
	}
	err := r.phase2.Reseal(t.Context(), r.st, subject, now)
	if reads < 2 {
		t.Fatalf("Reseal read %d records, want both slots", reads)
	}
	if id := keyID(t, r.currentOf(t, subject)); err == nil && id != "k2" {
		t.Errorf("Reseal answered nil and the current secret is under %s", id)
	}
}

// A disabled record is the current one: its secret stays sealed for state byte
// 2, so the next rotation still opens it.
func TestReseal_DisabledKeepsTheCurrentStateByte(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	secret := r.enrolled(t, subject, now)
	r.disable(t, subject)
	if err := r.phase2.Reseal(t.Context(), r.st, subject, now); err != nil {
		t.Fatal(err)
	}
	if err := r.after.Reseal(t.Context(), r.st, subject, now); err != nil {
		t.Errorf("a disabled secret that was resealed no longer opens: %v", err)
	}
	held := r.currentOf(t, subject)
	if ok, err := r.st.AdvanceStep(t.Context(), subject, held.ID, stepOf(now)-1, now); !ok || err != nil {
		t.Fatalf("AdvanceStep = (%v, %v)", ok, err)
	}
	if _, err := r.after.Verify(t.Context(), r.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("the secret, enabled again by an attempt counted earlier: %v", err)
	}
}

func TestReseal_NothingEnrolledIsNil(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	if err := s.m.Reseal(t.Context(), s.st, subject, now); err != nil {
		t.Errorf("nothing enrolled: %v", err)
	}
	s.enroll(t, subject, now.Add(-ttl))
	s.forget()
	if err := s.m.Reseal(t.Context(), s.st, subject, now); err != nil {
		t.Errorf("an expired enrolment only: %v", err)
	}
	if trace := s.st.trace(); strings.Contains(trace, "Reseal") {
		t.Errorf("store calls %q, want no write", trace)
	}
}

func TestReseal_UnopenableSecretIsAnError(t *testing.T) {
	t.Parallel()
	for _, broken := range []string{"current", "pending"} {
		r := newRotation(t)
		managers := map[string]*totp.Manager{"current": r.phase2, "pending": r.phase2}
		managers[broken] = r.old
		r.m = managers["current"]
		r.enrolled(t, subject, now)
		r.m = managers["pending"]
		r.enroll(t, subject, now)
		before := map[string]totp.Record{"current": r.currentOf(t, subject), "pending": r.pendingOf(t, subject)}
		r.forget()

		err := r.after.Reseal(t.Context(), r.st, subject, now)
		wantPlain(t, "a "+broken+" secret whose key is gone", err)
		if !strings.Contains(err.Error(), broken) {
			t.Errorf("error %q does not say which record failed", err)
		}
		for slot, held := range map[string]totp.Record{"current": r.currentOf(t, subject), "pending": r.pendingOf(t, subject)} {
			if changed := string(held.Secret) != string(before[slot].Secret); changed == (slot == broken) {
				t.Errorf("with a broken %s secret: the %s one was rewritten: %v", broken, slot, changed)
			}
		}
	}
}
