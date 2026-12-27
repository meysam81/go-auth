package totp_test

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

func (s *scene) importSecret(tb testing.TB, secret string, lastStep uint64) (totp.Record, error) {
	tb.Helper()
	return s.m.Import(tb.Context(), s.st, subject, keyring.NewSecret(secret), lastStep, now)
}

func TestImport_RecordIsExact(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	key := random(t, 20)
	got, err := s.importSecret(t, inBase32(key), 42)
	if err != nil {
		t.Fatal(err)
	}
	if trace := s.st.trace(); trace != "Insert" {
		t.Fatalf("store calls %q, want one Insert", trace)
	}
	c := s.st.made()[0]
	at, r := now.Truncate(time.Microsecond), c.record
	if r.Subject != subject || r.State != totp.Enabled || r.LastStep != 42 || r.Failures != 0 || !r.CreatedAt.Equal(at) || !r.ConfirmedAt.Equal(at) || !r.ExpiresAt.IsZero() || !c.now.Equal(at) {
		t.Errorf("record = %+v at %v, want an enabled one of %s with step 42, made and confirmed at %v", r, c.now, subject, at)
	}
	s.opensAs(t, &r, totp.Enabled, keyring.NewSecret(inBase32(key)))
	if got.Subject != r.Subject || got.ID != r.ID || !bytes.Equal(got.Secret, r.Secret) || got.State != r.State || got.LastStep != r.LastStep || !got.CreatedAt.Equal(r.CreatedAt) || !got.ConfirmedAt.Equal(r.ConfirmedAt) || !got.ExpiresAt.IsZero() || got.Failures != 0 {
		t.Errorf("Import returned %+v, stored %+v", got, r)
	}
	s.st = newProbe()
	again, err := s.importSecret(t, inBase32(key), 42)
	if err != nil || again.ID == got.ID || len(again.ID) != 22 {
		t.Errorf("a second import has the id %q (%v), want a new one of 22 characters", again.ID, err)
	}
}

func TestImportedSecretOf32BytesVerifies(t *testing.T) {
	t.Parallel()
	for _, size := range []int{16, 20, 32, 64} {
		key := random(t, size)
		unpadded, padded := inBase32(key), base32.StdEncoding.EncodeToString(key)
		mixed := strings.ToLower(unpadded[:len(unpadded)/2]) + unpadded[len(unpadded)/2:]
		for name, spelling := range map[string]string{"unpadded": unpadded, "padded": padded, "lower case": strings.ToLower(unpadded), "mixed case": mixed, "lower case, padded": strings.ToLower(padded)} {
			s := newScene(t)
			if _, err := s.importSecret(t, spelling, 0); err != nil {
				t.Errorf("%d bytes, %s: Import: %v", size, name, err)
				continue
			}
			if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, keyring.NewSecret(unpadded), now), now); err != nil {
				t.Errorf("%d bytes, %s: Verify: %v", size, name, err)
			}
		}
	}
}

// A last step far ahead refuses the owner's codes for as long as it is ahead.
func TestImportRefusesFutureStep(t *testing.T) {
	t.Parallel()
	secret := inBase32(random(t, 20))
	step := stepOf(now)
	for _, last := range []uint64{0, step - 1, step, step + 1} {
		if _, err := newScene(t).importSecret(t, secret, last); err != nil {
			t.Errorf("last step %d with now in step %d: %v", last, step, err)
		}
	}
	s := newScene(t)
	for _, last := range []uint64{step + 2, step + 1000, math.MaxUint64 - 1, math.MaxUint64} {
		got, err := s.importSecret(t, secret, last)
		wantPlain(t, "a last step in the future", err)
		wantZero(t, "a last step in the future", got)
	}
	for _, last := range []uint64{0, 1, math.MaxUint64} {
		got, err := s.m.Import(t.Context(), s.st, subject, keyring.NewSecret(secret), last, time.Unix(-1, 0))
		wantPlain(t, "any last step before the epoch", err)
		wantZero(t, "any last step before the epoch", got)
	}
	if trace := s.st.trace(); trace != "" {
		t.Errorf("store calls %q, want none", trace)
	}
}

// The attack: use a code a second time, once in each system (CWE-294).
func TestImport_LastStepIsSpent(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := inBase32(random(t, 20))
	if _, err := s.importSecret(t, secret, stepOf(now)); err != nil {
		t.Fatal(err)
	}
	_, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, keyring.NewSecret(secret), now), now)
	wantRefused(t, "the code of the last step", err, totp.ErrInvalidCode)
	s.wantEvents(t, "the code of the last step", refusedAs("replayed"))
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, keyring.NewSecret(secret), now.Add(period)), now); err != nil {
		t.Errorf("the code of the next step: %v", err)
	}
}

// The attack: run the conversion again and bring back a secret that the owner
// has replaced since.
func TestImportNeverOverwrites(t *testing.T) {
	t.Parallel()
	for name, disabled := range map[string]bool{"an enabled record": false, "a disabled record": true} {
		s := newScene(t)
		s.enrolled(t, subject, now)
		if disabled {
			s.disable(t, subject)
		}
		held := s.currentOf(t, subject)
		got, err := s.importSecret(t, inBase32(random(t, 20)), 0)
		wantPlain(t, name, err)
		wantZero(t, name, got)
		if !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("%s: error = %v, want store.ErrDuplicate", name, err)
		}
		if r := s.currentOf(t, subject); r.ID != held.ID || r.State != held.State || !bytes.Equal(r.Secret, held.Secret) {
			t.Errorf("%s changed", name)
		}
	}
	s := newScene(t)
	e := s.enroll(t, subject, now)
	if _, err := s.importSecret(t, inBase32(random(t, 20)), 0); err != nil {
		t.Errorf("beside a pending record: %v", err)
	}
	if r := s.pendingOf(t, subject); r.ID != e.ID {
		t.Error("the pending record changed")
	}
}

func TestImport_RefusesBadSecret(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	good := inBase32(random(t, 20)) // 32 characters
	of := func(n int) string { return inBase32(random(t, 65))[:n] }
	padded16 := base32.StdEncoding.EncodeToString(random(t, 16)) // 26 characters and 6 of padding
	bad := map[string]string{
		"nothing at all":            "",
		"padding only":              "========",
		"15 bytes":                  inBase32(random(t, 15)),
		"65 bytes":                  inBase32(random(t, 65)),
		"padding in the middle":     good[:8] + "=" + good[9:],
		"padding on a full block":   good + "========",
		"one = on a full block":     good + "=",
		"one = too few":             padded16[:31],
		"one = too many":            padded16 + "=",
		"a block of = too many":     padded16 + "========",
		"a letter that folds to S":  "\u017f" + good[2:],
		"a letter that folds to I":  "\u0131" + good[2:],
		"a full-width letter":       "\uff21" + good[3:],
		"33 characters, 1 modulo 8": of(33),
		"35 characters, 3 modulo 8": of(35),
		"38 characters, 6 modulo 8": of(38),
		"105 characters":            strings.Repeat("A", 105),
		"8 MiB":                     strings.Repeat("A", 8<<20),
		"64 bytes and 3 of padding": inBase32(random(t, 64)) + "===",
	}
	for _, c := range []string{"0", "1", "8", "9", " ", "-", "\n", "\r", "\x00", "@", "[", "`", "{", "\xff"} {
		bad["with "+c+" at the start"] = c + good[1:]
		bad["with "+c+" inside"] = good[:15] + c + good[16:]
		bad["with "+c+" at the end"] = good[:31] + c
		bad["with "+c+" appended"] = good + c
	}
	for name, secret := range bad {
		got, err := s.importSecret(t, secret, 0)
		wantPlain(t, name, err)
		wantZero(t, name, got)
		for i := 0; i+6 <= len(secret) && i < 64; i++ {
			if strings.Contains(err.Error(), secret[i:i+6]) {
				t.Errorf("%s: the error repeats a part of the secret", name)
				break
			}
		}
	}
	if trace := s.st.trace(); trace != "" {
		t.Errorf("store calls %q, want none", trace)
	}
}

// The attack: a source value of megabytes (CWE-770).
func TestImport_HugeSecretIsNotCopied(t *testing.T) { //nolint:paralleltest // it reads the allocations of the whole process
	huge := strings.Repeat("A", 8<<20)
	if grown := allocated(func() {
		if _, err := totp.DecodeSecret(huge); err == nil {
			t.Error("8 MiB were accepted")
		}
	}); grown >= 1<<20 {
		t.Errorf("refusing 8 MiB allocated %d bytes, want less than 1 MiB", grown)
	}
}

func TestImport_TrailingBitsAreIgnored(t *testing.T) {
	t.Parallel()
	key := random(t, 16)
	key[15] &^= 0x07 // the last character is then one whose spare bits are zero
	exact := inBase32(key)
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZ"+"234567", exact[25])
	spare := exact[:25] + ("ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "234567")[last|3:][:1]
	if len(exact) != 26 || spare == exact {
		t.Fatalf("%d characters, want 26 with the last one changed", len(exact))
	}
	raw, err := totp.DecodeSecret(spare)
	if err != nil || !bytes.Equal(raw, key) {
		t.Fatalf("spare bits changed the key: %v", err)
	}
	s := newScene(t)
	if _, err := s.importSecret(t, spare, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, keyring.NewSecret(exact), now), now); err != nil {
		t.Error(err)
	}
}

// The answer that the subject has a record is one answer, with what the store said as
// text. Beside a sentinel of another meaning it is no answer: an error that carries both
// is an outage (CWE-755).
func TestImport_HeldAlreadyMatchesNothingElse(t *testing.T) {
	t.Parallel()
	for beside, held := range map[error]bool{store.ErrNotFound: true, totp.ErrInvalidCode: false, totp.ErrLocked: false, audit.ErrNotRecorded: false} {
		s := newScene(t)
		s.st.fails = func(int, string) error {
			return fmt.Errorf("unique index: %w", errors.Join(store.ErrDuplicate, beside))
		}
		got, err := s.importSecret(t, inBase32(random(t, 20)), 0)
		wantPlain(t, "Import", err)
		wantZero(t, "Import", got)
		if errors.Is(err, store.ErrDuplicate) != held || errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), "unique index") {
			t.Errorf("beside %v: error = %v, want what the store said, and store.ErrDuplicate: %v", beside, err, held)
		}
	}
}

// An import moves an enrolment that exists. totp_confirmed would claim a proof
// that nobody gave.
func TestImportLogsNothing(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.log.fails = func(int) error { return errors.New("the log is down") }
	secret := inBase32(random(t, 20))
	if _, err := s.importSecret(t, secret, 0); err != nil {
		t.Errorf("Import with a failing logger: %v", err)
	}
	if _, err := s.importSecret(t, secret, 0); !errors.Is(err, store.ErrDuplicate) {
		t.Errorf("a second Import: %v, want store.ErrDuplicate", err)
	}
	if _, err := s.importSecret(t, "1", 0); err == nil {
		t.Error("a bad secret was imported")
	}
	s.wantEvents(t, "three imports")
}
