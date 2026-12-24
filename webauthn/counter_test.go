package webauthn_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// counting returns a trial whose stored credential has the counter stored and the
// backup eligibility be, and whose assertions claim the same eligibility.
func counting(t *testing.T, kind string, be bool, stored uint32) *trial {
	t.Helper()
	r := newTrial(t, kind, &webauthntest.AuthenticatorConfig{
		UserVerified: true, Discoverable: true, BackupEligible: be, BackupState: be, SignCount: stored,
	})
	r.h.clock.Advance(time.Minute)
	return r
}

// asserting runs a ceremony whose assertion signs received.
func (r *trial) asserting(t *testing.T, received uint32, tampers ...webauthntest.Tamper) error {
	t.Helper()
	r.a.SetSignCount(received)
	return r.run(t, tampers...)
}

// WebAuthn Level 3 section 7.2 step 22. The attack on availability: a synced
// passkey is copied between devices by design, so its counter carries no evidence,
// and a mark would lock its owner out.
func TestAssert_SyncedCounterRegressionNotMarked(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := counting(t, kind, true, 10)
			for _, tc := range []struct{ received, stored uint32 }{{10, 10}, {9, 10}, {1, 10}, {0, 10}, {11, 11}, {10, 11}} {
				r.h.clock.Advance(time.Minute)
				if err := r.asserting(t, tc.received); err != nil {
					t.Fatalf("received %d: %v", tc.received, err)
				}
				c := r.h.only(t, alice)
				if c.SignCount != tc.stored || !c.CloneSuspectedAt.IsZero() || !c.LastUsedAt.Equal(r.h.clock.Now()) {
					t.Errorf("received %d: SignCount %d, CloneSuspectedAt %v, LastUsedAt %v; want %d, zero, %v",
						tc.received, c.SignCount, c.CloneSuspectedAt, c.LastUsedAt, tc.stored, r.h.clock.Now())
				}
			}
		})
	}
}

func TestAssert_DeviceBoundCounterRegressionMarked(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, tc := range []struct {
			stored, received uint32
			marked           bool
		}{
			{10, 11, false}, {10, 10, true}, {10, 9, true}, {10, 0, true}, {10, math.MaxUint32, false},
			{0, 0, false}, {0, 1, false}, {1, 1, true}, {1, 0, true},
			{math.MaxUint32, math.MaxUint32, true}, {math.MaxUint32, math.MaxUint32 - 1, true}, {math.MaxUint32, 0, true},
			{math.MaxUint32 - 1, math.MaxUint32, false},
		} {
			t.Run(fmt.Sprintf("%s/stored %d received %d", name(kind), tc.stored, tc.received), func(t *testing.T) {
				t.Parallel()
				r := counting(t, kind, false, tc.stored)
				err := r.asserting(t, tc.received)
				c := r.h.only(t, alice)
				if tc.marked {
					requireCloneSuspected(t, err, alice, c.ID, true)
					if !c.CloneSuspectedAt.Equal(r.h.clock.Now()) || c.SignCount != tc.stored || !c.LastUsedAt.IsZero() {
						t.Errorf("CloneSuspectedAt %v, SignCount %d, LastUsedAt %v; want %v, %d, zero",
							c.CloneSuspectedAt, c.SignCount, c.LastUsedAt, r.h.clock.Now(), tc.stored)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !c.CloneSuspectedAt.IsZero() || c.SignCount != tc.received {
					t.Errorf("CloneSuspectedAt %v, SignCount %d; want zero, %d", c.CloneSuspectedAt, c.SignCount, tc.received)
				}
				r.h.log.requireEvents(t, verifiedEvent(kind, c.ID, true, false))
			})
		}
	}
}

// What is not acted on is still a signal an operator can read.
func TestAssert_BackupEligibleRegressionIsLogged(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, tc := range []struct {
			be               bool
			stored, received uint32
			regressed        bool
		}{
			{true, 10, 10, true}, {true, 10, 9, true}, {true, 10, 1, true}, {true, 10, 0, true},
			{true, 10, 11, false}, {true, 0, 0, false}, {true, 0, 5, false},
			{false, 10, 11, false}, {false, 0, 0, false}, {false, 0, 5, false},
		} {
			t.Run(fmt.Sprintf("%s/BE %v stored %d received %d", name(kind), tc.be, tc.stored, tc.received), func(t *testing.T) {
				t.Parallel()
				r := counting(t, kind, tc.be, tc.stored)
				if err := r.asserting(t, tc.received); err != nil {
					t.Fatal(err)
				}
				r.h.log.requireEvents(t, verifiedEvent(kind, r.a.CredentialID(), true, tc.regressed))
			})
		}
	}
}

// The attack: the backup eligibility of an imported credential was never recorded,
// so the clone of a device-bound key sets BE to be exempt from the counter, and
// leaves the real key refused. With a counter it is judged as bound to its device,
// whatever the assertion or the row says, and an assertion that sets BE records its
// counter and nothing that would change that judgment.
func TestAssert_ImportedWithCounterIsDeviceBound(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, storedBE := range []bool{false, true} {
			for _, tc := range []struct {
				stored, received uint32
				marked           bool
			}{{10, 10, true}, {10, 5, true}, {10, 0, true}, {10, 11, false}, {1, 2, false}, {0, 0, false}, {0, 7, false}} {
				t.Run(fmt.Sprintf("%s/row says BE %v/stored %d received %d", name(kind), storedBE, tc.stored, tc.received), func(t *testing.T) {
					t.Parallel()
					r := counting(t, kind, true, tc.stored) // the assertion claims BE
					r.h.rewrite(t, alice, func(c *webauthn.Credential) {
						c.Version, c.BackupEligible, c.BackupState = webauthn.ImportedVersion, storedBE, false
					})
					before := r.h.only(t, alice)
					err := r.asserting(t, tc.received)
					c := r.h.only(t, alice)
					if tc.marked {
						requireCloneSuspected(t, err, alice, c.ID, true)
						if c.CloneSuspectedAt.IsZero() || c.Version != before.Version || c.BackupEligible != storedBE || c.SignCount != tc.stored {
							t.Errorf("CloneSuspectedAt %v, Version %d, BE %v, SignCount %d; want a mark and the rest unchanged",
								c.CloneSuspectedAt, c.Version, c.BackupEligible, c.SignCount)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					want := before
					want.SignCount, want.LastUsedAt = tc.received, r.h.clock.Now()
					if tc.stored == 0 { // no counter to protect: adopted
						want.Version, want.BackupEligible, want.BackupState = webauthn.CurrentVersion, true, true
					}
					if !reflect.DeepEqual(c, want) {
						t.Errorf("credential = %+v, want %+v", c, want)
					}
					// What the assertion signed is reported as it is: swk claims less than hwk.
					if v := r.verified; !v.BackupEligible || !v.BackupState || !slices.Equal(v.Methods, []amr.Method{amr.SWK, amr.MFA}) {
						t.Errorf("Verified BE %v, BS %v, Methods %v; want true, true, [swk mfa]", v.BackupEligible, v.BackupState, v.Methods)
					}
				})
			}
		}
	}
}

// importedCounting is counting for a credential imported without its backup flags.
func importedCounting(t *testing.T, kind string, be bool, stored uint32) *trial {
	t.Helper()
	r := counting(t, kind, be, stored)
	r.h.rewrite(t, alice, func(c *webauthn.Credential) {
		c.Version, c.BackupEligible, c.BackupState = webauthn.ImportedVersion, false, false
	})
	return r
}

// A cloned authenticator switching off clone detection (CWE-287). The clone of an
// imported device-bound key signs first, its counter ahead and BE set. It must not
// become exempt from the counter rule, nor leave the real key refused.
func TestAssert_ImportedCloneCannotSwitchOffDetection(t *testing.T) {
	t.Parallel()
	asClone := setFlag(protocol.FlagBackupEligible)
	for _, kind := range assertions {
		t.Run(name(kind)+"/the clone's counter falls behind", func(t *testing.T) {
			t.Parallel()
			r := importedCounting(t, kind, false, 10)
			if err := r.asserting(t, 11, asClone); err != nil {
				t.Fatalf("the clone, ahead: %v", err)
			}
			r.h.clock.Advance(time.Minute)
			requireCloneSuspected(t, r.asserting(t, 11, asClone), alice, r.a.CredentialID(), true)
			if c := r.h.only(t, alice); !c.CloneSuspectedAt.Equal(r.h.clock.Now()) {
				t.Errorf("CloneSuspectedAt = %v, want %v", c.CloneSuspectedAt, r.h.clock.Now())
			}
		})
		t.Run(name(kind)+"/the real key falls behind", func(t *testing.T) {
			t.Parallel()
			r := importedCounting(t, kind, false, 10)
			if err := r.asserting(t, 50, asClone); err != nil {
				t.Fatalf("the clone, ahead: %v", err)
			}
			requireCloneSuspected(t, r.asserting(t, 11), alice, r.a.CredentialID(), true)
		})
		t.Run(name(kind)+"/the real key still signs", func(t *testing.T) {
			t.Parallel()
			r := importedCounting(t, kind, false, 10)
			if err := r.asserting(t, 11, asClone); err != nil {
				t.Fatalf("the clone, ahead: %v", err)
			}
			if err := r.asserting(t, 12); err != nil {
				t.Fatalf("the real key after the clone: %v", err)
			}
			if c := r.h.only(t, alice); c.Version != webauthn.CurrentVersion || c.BackupEligible {
				t.Errorf("Version %d, BE %v; want the real key to be adopted as bound to its device", c.Version, c.BackupEligible)
			}
			requireOnly(t, r.asserting(t, 13, asClone), webauthn.ErrInvalidCredentials)
			requireCloneSuspected(t, r.asserting(t, 3), alice, r.a.CredentialID(), true)
		})
	}
}

// A synced passkey that was imported with a counter pays for that rule: it keeps
// signing in while its counter advances, is never adopted, and is marked when the
// counter stands still.
func TestAssert_ImportedSyncedPasskeyStaysDeviceBound(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := importedCounting(t, kind, true, 10)
			for _, received := range []uint32{11, 12, 13} {
				r.h.clock.Advance(time.Minute)
				if err := r.asserting(t, received); err != nil {
					t.Fatalf("received %d: %v", received, err)
				}
				if c := r.h.only(t, alice); c.Version != webauthn.ImportedVersion || c.BackupEligible || c.BackupState || c.SignCount != received {
					t.Errorf("received %d: Version %d, BE %v, BS %v, SignCount %d; want it still imported, without flags, and the counter recorded",
						received, c.Version, c.BackupEligible, c.BackupState, c.SignCount)
				}
			}
			requireCloneSuspected(t, r.asserting(t, 13), alice, r.a.CredentialID(), true)
		})
	}
}

// Only a claim of backup eligibility holds an imported credential back: a key that
// makes none is adopted as what it was judged to be.
func TestAssert_ImportedWithoutBackupEligibilityIsAdopted(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, storedBE := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/row says BE %v", name(kind), storedBE), func(t *testing.T) {
				t.Parallel()
				r := counting(t, kind, false, 10)
				r.h.rewrite(t, alice, func(c *webauthn.Credential) {
					c.Version, c.BackupEligible = webauthn.ImportedVersion, storedBE
				})
				if err := r.asserting(t, 11); err != nil {
					t.Fatal(err)
				}
				if c := r.h.only(t, alice); c.Version != webauthn.CurrentVersion || c.BackupEligible || c.SignCount != 11 {
					t.Errorf("Version %d, BE %v, SignCount %d; want %d, false, 11", c.Version, c.BackupEligible, c.SignCount, webauthn.CurrentVersion)
				}
			})
		}
	}
}

func TestAssert_MarkedStaysRefused(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, be := range []bool{true, false} {
			for _, received := range []uint32{5, 10, 50} {
				t.Run(fmt.Sprintf("%s/BE %v/received %d", name(kind), be, received), func(t *testing.T) {
					t.Parallel()
					r := counting(t, kind, be, 10)
					marked := r.h.clock.Now()
					if err := r.h.creds.MarkCloneSuspected(t.Context(), alice.ID, r.a.CredentialID(), marked); err != nil {
						t.Fatal(err)
					}
					before := r.h.only(t, alice)
					r.h.clock.Advance(time.Minute)
					creds := &recordOverride{CredentialStore: r.creds}
					r.creds = creds
					requireCloneSuspected(t, r.asserting(t, received), alice, before.ID, false)
					if after := r.h.only(t, alice); after.SignCount != 10 || !after.CloneSuspectedAt.Equal(marked) || !after.LastUsedAt.IsZero() {
						t.Errorf("credential = %+v, want it unchanged, %+v", after, before)
					}
					if n := len(creds.recorded()); n != 0 {
						t.Errorf("RecordAssertion was called %d times", n)
					}
				})
			}
		}
	}
}

// hangUpStore is a CredentialStore whose client goes away inside the method named
// at. Its MarkCloneSuspected heeds its context, as a database driver does.
type hangUpStore struct {
	webauthn.CredentialStore
	at     string
	hangUp func()
	ctx    context.Context // what MarkCloneSuspected was given
}

func (s *hangUpStore) List(ctx context.Context, subject, rp string) ([]webauthn.Credential, error) {
	if s.at == "List" {
		defer s.hangUp()
	}
	return s.CredentialStore.List(ctx, subject, rp)
}

func (s *hangUpStore) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	if s.at == "MarkCloneSuspected" {
		s.hangUp()
	}
	s.ctx = ctx
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.CredentialStore.MarkCloneSuspected(ctx, subject, id, at)
}

// The attack: the holder of a clone hangs up as soon as the response is sent, so
// that the store drops the mark with the request, and the clone signs in again.
func TestAssert_HangUpDoesNotLoseTheMark(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for _, at := range []string{"List", "MarkCloneSuspected"} {
			t.Run(name(kind)+"/during "+at, func(t *testing.T) {
				t.Parallel()
				r := regressing(t, kind)
				ctx, cancel := context.WithCancel(context.WithValue(t.Context(), requestKey{}, "request-7"))
				defer cancel()
				creds := &hangUpStore{CredentialStore: r.creds, at: at, hangUp: cancel}
				r.creds = creds
				r.begin(t)
				r.answer(t)
				err := r.finishIn(ctx, t)
				if ctx.Err() == nil {
					t.Fatal("the request was not canceled")
				}
				requireCloneSuspected(t, err, alice, r.a.CredentialID(), true)
				if c := r.h.only(t, alice); !c.CloneSuspectedAt.Equal(r.h.clock.Now()) {
					t.Errorf("CloneSuspectedAt = %v, want %v", c.CloneSuspectedAt, r.h.clock.Now())
				}
				r.h.log.requireEvents(t, audit.PasskeyCloneSuspected{
					Subject: alice.ID, CredentialRef: audit.CredentialRef(r.a.CredentialID()), New: true,
				})
				if creds.ctx.Value(requestKey{}) != "request-7" {
					t.Error("the store got a context without the request's values")
				}
			})
		}
	}
}

// silentStore is a CredentialStore whose MarkCloneSuspected never answers and
// returns only when its context ends.
type silentStore struct{ webauthn.CredentialStore }

func (silentStore) MarkCloneSuspected(ctx context.Context, _ string, _ []byte, _ time.Time) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(24 * time.Hour):
		return errors.New("nobody ended the call")
	}
}

// A mark that outlives its request must not outlive it for ever (CWE-400): a store
// that does not answer is given ten seconds, and then it is an outage and not a
// refusal.
func TestAssert_MarkIsBoundedInTime(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := regressing(t, kind)
				r.creds = silentStore{r.creds}
				r.begin(t)
				r.answer(t)
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				start := time.Now()
				err := r.finishIn(ctx, t)
				if took := time.Since(start); took != 10*time.Second {
					t.Errorf("the store was given %v, want 10s", took)
				}
				if !errors.Is(err, context.DeadlineExceeded) || isAnySentinel(err) {
					t.Errorf("err = %v, want the store's error and no sentinel", err)
				}
				r.h.log.requireEvents(t)
			})
		})
	}
}

// Two devices that hold one synced passkey sign in at the same moment. Neither may
// be taken for a clone of the other.
func TestAssert_ConcurrentSyncedAssertions(t *testing.T) {
	t.Parallel()
	const n = 16
	for _, stored := range []uint32{0, 10} {
		t.Run(fmt.Sprintf("stored %d", stored), func(t *testing.T) {
			t.Parallel()
			r := counting(t, webauthn.KindPasskey, true, stored)
			type answered struct {
				expect   webauthn.Expect
				response []byte
				counter  uint32
				err      error
			}
			all := make([]answered, n)
			for i := range all {
				if stored != 0 {
					all[i].counter = stored + uint32(i) + 1 //nolint:gosec // G115: below n
				}
				r.a.SetSignCount(all[i].counter)
				r.begin(t)
				r.answer(t)
				all[i].expect, all[i].response = r.expect, r.response
			}
			r.h.log.reset()
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range all {
				wg.Go(func() {
					<-start
					_, all[i].err = r.h.rp.FinishPasskey(t.Context(), r.flows, r.creds, r.handles, all[i].expect, all[i].response)
				})
			}
			close(start)
			wg.Wait()

			highest, winners := stored, 0
			for _, a := range all {
				if a.err == nil {
					highest, winners = max(highest, a.counter), winners+1
					continue
				}
				if stored == 0 {
					t.Errorf("a counter that stays zero: %v", a.err)
				}
				requireOnly(t, a.err, webauthn.ErrInvalidCredentials)
			}
			c := r.h.only(t, alice)
			if winners == 0 || c.SignCount != highest || !c.CloneSuspectedAt.IsZero() {
				t.Errorf("%d winners, SignCount %d, CloneSuspectedAt %v; want at least one, the highest of them, %d, and no mark",
					winners, c.SignCount, c.CloneSuspectedAt, highest)
			}
			for _, e := range r.h.log.all() {
				if refused, ok := e.(audit.WebAuthnRefused); ok && refused.Reason != audit.ReasonReplayed {
					t.Errorf("refused for %s, want %s", refused.Reason, audit.ReasonReplayed)
				}
				if e.Kind() == audit.KindPasskeyCloneSuspected {
					t.Errorf("a clone was suspected: %+v", e)
				}
			}
		})
	}
}
