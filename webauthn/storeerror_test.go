package webauthn_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// carrying are the errors a store may answer that carry a sentinel a caller acts
// on: one of the package, the mark of a lost event, or the answer that a credential
// id is held.
func carrying() map[string]error {
	out := make(map[string]error)
	for _, carried := range []error{
		webauthn.ErrInvalidCredentials, webauthn.ErrUnknownCredential, webauthn.ErrCloneSuspected, audit.ErrNotRecorded, store.ErrDuplicate,
		&webauthn.CloneSuspectedError{Subject: bob.ID, New: true},
	} {
		title := fmt.Sprintf("%T %v", carried, carried)
		out[title], out["wrapped "+title] = carried, fmt.Errorf("database: %w", carried)
	}
	return out
}

// storeFault is one method of a store that fails, and the ceremonies that call it.
type storeFault struct {
	method string
	kinds  []string
	begin  bool // the Begin calls it
	fault  func(r *trial, err error)
}

// ready returns a ceremony of kind that is about to make the call.
func (f *storeFault) ready(t *testing.T, kind string) (r *trial, run func(*testing.T) error) {
	t.Helper()
	if f.method == "MarkCloneSuspected" {
		r = regressing(t, kind)
	} else {
		r = newTrial(t, kind, nil)
	}
	if f.begin {
		return r, r.tryBegin
	}
	r.begin(t)
	r.answer(t)
	return r, r.finish
}

func storeFaults() []storeFault {
	list := func(r *trial, err error) {
		r.creds = listOverride{r.creds, func(string, string) ([]webauthn.Credential, error) { return nil, err }}
	}
	registration := []string{webauthn.KindRegistration}
	return []storeFault{
		{"Put", allKinds, true, func(r *trial, err error) { r.flows = putOutage{r.flows, err} }},
		{"Ensure", []string{webauthn.KindRegistration, webauthn.KindSecondFactor}, true, func(r *trial, err error) {
			r.handles = ensureOverride{HandleStore: r.handles, err: err}
		}},
		{"List of a begin", []string{webauthn.KindRegistration, webauthn.KindSecondFactor}, true, list},
		{"Take", allKinds, false, func(r *trial, err error) { r.flows = takeOutage{r.flows, err} }},
		{"Subject", []string{webauthn.KindPasskey}, false, func(r *trial, err error) {
			r.handles = subjectOverride{HandleStore: r.handles, subject: func([]byte) (string, error) { return alice.ID, err }}
		}},
		{"List", assertions, false, list},
		{"RecordAssertion", assertions, false, func(r *trial, err error) {
			r.creds = &recordOverride{CredentialStore: r.creds, record: func(webauthn.AssertionUpdate) (bool, error) { return true, err }}
		}},
		{"MarkCloneSuspected", assertions, false, func(r *trial, err error) { r.creds = markOverride{r.creds, err} }},
		{"Insert", registration, false, func(r *trial, err error) {
			r.creds = insertOverride{r.creds, func(webauthn.Credential) error { return err }}
		}},
	}
}

// The attack: a store built on another one, or on this package, fails with an
// error that carries a sentinel, and an outage reads as a verdict on the person.
// ErrUnknownCredential is the one an application answers by having the browser
// delete the passkey (CWE-755).
func TestStoreError_CarryingASentinelIsNoVerdict_CWE755(t *testing.T) {
	t.Parallel()
	for _, tc := range storeFaults() {
		for _, kind := range tc.kinds {
			t.Run(tc.method+"/"+name(kind), func(t *testing.T) {
				t.Parallel()
				for title, carried := range carrying() {
					if tc.method == "Insert" && errors.Is(carried, store.ErrDuplicate) {
						continue // there it is the answer that the credential id is held
					}
					r, run := tc.ready(t, kind)
					tc.fault(r, carried)
					r.h.log.reset()
					err := run(t)
					if err == nil || isAnySentinel(err) || errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, store.ErrDuplicate) {
						t.Errorf("%s: err = %v, want one that matches no sentinel", title, err)
					}
					if err != nil && !strings.Contains(err.Error(), carried.Error()) {
						t.Errorf("%s: %q does not say what the store said", title, err)
					}
					if _, ok := errors.AsType[*webauthn.CloneSuspectedError](err); ok {
						t.Errorf("%s: the error names a suspicion that nobody had", title)
					}
					// A registration logs its event before it inserts.
					if tc.method != "Insert" {
						r.h.log.requireEvents(t)
					}
				}
			})
		}
	}
}

// What another call of this package found wrong with its store is, inside an
// error of this one's store, an outage and no fault of a record.
func TestStoreError_CarryingAStoreFaultIsNoVerdict(t *testing.T) {
	t.Parallel()
	other := newTrial(t, webauthn.KindSecondFactor, nil)
	other.creds = listOverride{other.creds, func(string, string) ([]webauthn.Credential, error) { return []webauthn.Credential{{}}, nil }}
	fault := other.tryBegin(t)
	if fault == nil {
		t.Fatal("no fault")
	}
	for _, kind := range assertions {
		r := newTrial(t, kind, nil)
		r.begin(t)
		r.answer(t)
		r.creds = listOverride{r.creds, func(string, string) ([]webauthn.Credential, error) { return nil, fmt.Errorf("replica: %w", fault) }}
		if err := r.finish(t); err == nil || isAnySentinel(err) {
			t.Errorf("%s: err = %v, want one that matches no sentinel", name(kind), err)
		}
		r.h.log.requireEvents(t)
	}
}
