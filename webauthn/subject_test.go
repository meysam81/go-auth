package webauthn_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// unstorable are the subjects that no store has to hold.
func unstorable() map[string]string {
	return map[string]string{
		"not UTF-8":          "u\xff",
		"a lone surrogate":   "u\xed\xa0\x80",
		"a cut character":    "u\xc3",
		"a NUL byte":         "u\x00v",
		"a NUL byte first":   "\x00u",
		"a NUL byte last":    "u\x00",
		"longer than 255":    strings.Repeat("u", 256),
		"255, and not UTF-8": strings.Repeat("u", 254) + "\xff",
	}
}

// storable are the edges on the other side.
func storable() map[string]string {
	return map[string]string{
		"1 byte": "u", "255 bytes": strings.Repeat("u", 255), "255 bytes of characters": "u" + strings.Repeat("\u00e9", 127),
		"U+FFFD itself": "u\ufffd", "a control character": "u\x01",
	}
}

// noStore is every store of a ceremony; any call fails the test.
type noStore struct {
	untouchable
}

func (s noStore) Put(context.Context, string, store.Flow, time.Time) error {
	s.t.Error("Put was called")
	return nil
}

func (s noStore) Take(context.Context, string, string, time.Time) (store.Flow, error) {
	s.t.Error("Take was called")
	return store.Flow{}, nil
}

// The attack: two subjects become one on the way into a store. A flow is JSON,
// which writes U+FFFD for a byte that is not UTF-8, so a registration begun for
// "u\xff" could be finished for the subject "u\ufffd"; and databases differ in
// what they accept (CWE-20). A subject that not every store has to hold is refused
// before any store is called.
func TestSubject_NotUTF8OrNUL_RefusedBeforeStorage_CWE20(t *testing.T) {
	t.Parallel()
	for title, id := range unstorable() {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			h, st := newHarness(t, nil), noStore{untouchable{t}}
			expect := webauthn.Expect{FlowID: strings.Repeat("A", 43), Purpose: purpose, Subject: id}
			for call, run := range map[string]func() (string, error){
				"BeginRegistration": func() (string, error) {
					b, err := h.rp.BeginRegistration(t.Context(), st, st, st, webauthn.Subject{ID: id, Name: "n"}, passkey)
					return b.FlowID, err
				},
				"BeginSecondFactor": func() (string, error) {
					b, err := h.rp.BeginSecondFactor(t.Context(), st, st, st, id, stepUp)
					return b.FlowID, err
				},
				"FinishRegistration": func() (string, error) {
					c, err := h.rp.FinishRegistration(t.Context(), st, st, expect, []byte("{}"))
					return c.Subject, err
				},
				"FinishSecondFactor": func() (string, error) {
					v, err := h.rp.FinishSecondFactor(t.Context(), st, st, expect, []byte("{}"))
					return v.Subject, err
				},
				"FinishPasskey": func() (string, error) {
					v, err := h.rp.FinishPasskey(t.Context(), st, st, st, expect, []byte("{}"))
					return v.Subject, err
				},
			} {
				got, err := run()
				if err == nil || isAnySentinel(err) || !strings.HasPrefix(err.Error(), "webauthn: subject ID ") {
					t.Errorf("%s: err = %v, want a plain error about the subject", call, err)
				}
				if got != "" {
					t.Errorf("%s: %q beside the error", call, got)
				}
				if err != nil && strings.Contains(err.Error(), id) {
					t.Errorf("%s: %q quotes the subject", call, err)
				}
			}
			h.log.requireEvents(t)
		})
	}
	for title, id := range storable() {
		h := newHarness(t, nil)
		a := passkeyAuthenticator(t)
		c, err := h.attempt(t, a, webauthn.Subject{ID: id, Name: "n"}, passkey, nil)
		if err != nil || c.Subject != id {
			t.Errorf("%s: a registration for %q = %q, %v", title, id, c.Subject, err)
		}
	}
}

// An Expect without a subject names no flow of a registration or a second
// factor, and that is an answer about the flow, which the attempt consumes.
func TestSubject_EmptyExpectIsRefusedByTheFlow(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{webauthn.KindRegistration, webauthn.KindSecondFactor} {
		r := newTrial(t, kind, nil)
		r.begin(t)
		r.answer(t)
		r.expect.Subject = ""
		requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
		r.expect.Subject = alice.ID
		r.requireSpent(t)
	}
}

// A handle store answers with a subject that no store can hold: the row was
// damaged, and nobody signs in on it.
func TestPasskey_UnstorableSubjectFromTheStoreIsAFault(t *testing.T) {
	t.Parallel()
	for title, id := range unstorable() {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindPasskey, nil)
			r.begin(t)
			r.answer(t)
			r.handles = subjectOverride{HandleStore: r.handles, subject: func([]byte) (string, error) { return id, nil }}
			r.creds = untouchable{t}
			requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
			// The event names no subject: what the store answered is none.
			r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: signInPurpose, Reason: audit.ReasonMalformed})
		})
	}
}
