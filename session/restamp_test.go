package session_test

import (
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

func TestRestamp_KeepsMethodsProofsAuthTime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint(func(r *session.MintRequest) { r.Attrs = session.Attrs{Version: 1, Data: []byte("kept")} })
	req := w.addSheet(i.Session.Family)
	now := exact.Add(visit)
	got, err := w.restamp(req, now)
	if err != nil {
		t.Fatal(err)
	}
	w.requireCalls("a restamp", rekeyCalls...)
	want := i.Session
	want.Generation, want.IdleAt = 2, now.Add(idle)
	if !reflect.DeepEqual(got.Session, want) {
		t.Errorf("the session after a restamp:\n got %+v\nwant %+v", got.Session, want)
	}
	if s, failed := w.verify(got.Token, now); failed != nil || !reflect.DeepEqual(s, want) {
		t.Errorf("a request afterwards: %+v, %v", s, failed)
	}
	if n := count[audit.SessionReauthenticated](w.log.take()); n != 1 {
		t.Errorf("%d events", n)
	}
	_, err = w.verify(i.Token, now)
	w.requireRefusal("the old token", err, session.ErrInvalidSession, audit.ReasonUnknown, "")
}

// refusedRestamp requires a restamp to be refused with nothing written.
func (w *world) refusedRestamp(why string, req session.RestampRequest, reason audit.Reason, family string) {
	w.Helper()
	w.forget()
	got, err := w.restamp(req, base)
	requireZero(w, why, got)
	w.requireRefusal(why, err, session.ErrRefused, reason, family)
	w.requireNoWrite(why)
}

// The attack: whatever else changed beside the credential this session added,
// by somebody else, or in a request whose revoke was lost, is covered by the new
// stamp.
func TestRestamp_RefusesAnyOtherChange(t *testing.T) {
	t.Parallel()
	sheet := []byte("sheet")
	doubted := []byte("passkey-in-doubt")
	added := func(s *amr.CredentialState) { s.Recovery = amr.Held(sheet) }
	for why, tc := range map[string]struct {
		early func(s *amr.CredentialState) // a change before Before is read, its revoke lost
		write func(s *amr.CredentialState) // the unit that adds the credential
		added []amr.Proof
	}{
		"stale before the write":            {early: holdLink},
		"a removal beside the addition":     {write: func(s *amr.CredentialState) { added(s); s.Passkeys = amr.Held(keyID) }},
		"a suspension set on another id":    {write: func(s *amr.CredentialState) { added(s); s.Passkeys = amr.NoneHeld().Suspend(keyID, doubted) }},
		"a suspension lifted on another id": {write: func(s *amr.CredentialState) { added(s); s.Passkeys = amr.Held(keyID, doubted) }},
		"a second credential, not named":    {write: func(s *amr.CredentialState) { added(s); holdLink(s) }},
		"another id than the one named":     {write: func(s *amr.CredentialState) { s.Recovery = amr.Held([]byte("sheet-2")) }},
		"the id named under another kind":   {added: []amr.Proof{{Kind: amr.FederatedInput, ID: sheet}}},
		"nothing was written":               {write: func(*amr.CredentialState) {}},
		"an id that was held": {
			write: func(*amr.CredentialState) {}, added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
		},
		"an id that was held, beside a new one": {added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}, {Kind: amr.PasskeyInput, ID: keyID}}},
		"a proof of no kind":                    {added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}, {ID: sheet}}},
		"a proof of an undefined kind":          {added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}, {Kind: 200, ID: sheet}}},
		"a proof without an id":                 {added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}, {Kind: amr.RecoveryInput}}},
		"an epoch that was not raised":          {write: func(s *amr.CredentialState) { added(s); s.Epoch-- }},
	} {
		w := newWorld(t)
		w.creds.change(w.subject, func(s *amr.CredentialState) {
			s.Passkeys = amr.Held(keyID).Suspend(doubted)
			holdTOTP(s)
		})
		i := w.mint(twoFactor)
		if tc.early != nil {
			w.creds.change(w.subject, tc.early)
		}
		req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: w.creds.of(w.subject), Added: []amr.Proof{{Kind: amr.RecoveryInput, ID: sheet}}}
		if tc.added != nil {
			req.Added = tc.added
		}
		if tc.write == nil {
			tc.write = added
		}
		w.creds.change(w.subject, tc.write)
		w.refusedRestamp(why, req, audit.ReasonCredentialChanged, i.Session.Family)
	}
}

// The attack: a password is set and removed again right after the acting write,
// and its revoke is late. Every id and suspension is what it was; only the count
// of the epoch tells.
func TestRestamp_RefusesEpochRaisedTwice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req := w.addSheet(i.Session.Family)
	moveEpoch(1)(w)
	w.refusedRestamp("a change that came and went", req, audit.ReasonCredentialChanged, i.Session.Family)
	moveEpoch(-2)(w)
	w.refusedRestamp("an epoch that did not move", req, audit.ReasonCredentialChanged, i.Session.Family)
	moveEpoch(1)(w)
	if _, err := w.restamp(req, base); err != nil {
		t.Errorf("exactly one: %v", err)
	}
}

func TestRestamp_RaisedFloorWritesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
	req := session.RestampRequest{Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}}}
	w.refusedRestamp("a first passkey", req, audit.ReasonFactorRequired, i.Session.Family)
	w.admit.answer = admitWith(session.Admission{})
	w.refusedRestamp("an account that is blocked", req, audit.ReasonNotAdmitted, i.Session.Family)
}

// A passkey the browser created by itself is stored in doubt. It moves the stamp
// and proves nothing.
func TestRestamp_SuspendedAddedProvesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdTOTP)
	i := w.mint(twoFactor)
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.NoneHeld().Suspend(keyID) })
	got, err := w.restamp(session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
	}, base)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Session.Proofs, i.Session.Proofs) || !reflect.DeepEqual(got.Session.Methods, i.Session.Methods) {
		t.Errorf("the session gained a proof: %+v", got.Session)
	}
	if _, err = w.verify(got.Token, base); err != nil {
		t.Errorf("a request afterwards: %v", err)
	}
}

func TestRestamp_UnknownKeyIsInfra(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req := w.addSheet(i.Session.Family)
	foreign := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, newKey(t, "k2", keyring.Active)) }).since()
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = foreign }
	_, err := w.restamp(req, base)
	w.requireStoreFault("Restamp", err)
	_, err = w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
	w.requireStoreFault("ConfirmTicket", err)
}

// both runs what for Restamp and ConfirmTicket, which share their request.
func both(w *world, what func(name string, run func(req session.RestampRequest) error)) {
	what("Restamp", func(req session.RestampRequest) error {
		got, err := w.restamp(req, base)
		requireZero(w, "Restamp", got)
		return err
	})
	what("ConfirmTicket", func(req session.RestampRequest) error {
		got, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, req, base)
		if got != nil {
			w.Error("a ticket was sealed")
		}
		return err
	})
}

func TestRestamp_IncompleteBeforeNoStoreCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	good := w.addSheet(i.Session.Family)
	both(w, func(name string, run func(session.RestampRequest) error) {
		for why, state := range incomplete(good.Before) {
			req := good
			req.Before = state
			requireInfra(t, name+", Before without "+why, run(req))
		}
		req := good
		req.Family = ""
		requireInfra(t, name+", no family", run(req))
		req = good
		req.Subject = ""
		requireInfra(t, name+", no subject", run(req))
	})
	w.requireCalls("incomplete requests")
}

// nothingAdded requires that a request without an added credential is refused
// before anything is read, so the answer says nothing about the family.
func nothingAdded(t *testing.T, name string) {
	t.Helper()
	w := newWorld(t)
	i, ended := w.mint(), w.mint()
	w.endNow(ended.Session.Family)
	good := w.addSheet(i.Session.Family)
	both(w, func(op string, run func(session.RestampRequest) error) {
		if op != name {
			return
		}
		for _, added := range [][]amr.Proof{nil, {}} {
			for _, family := range []string{i.Session.Family, ended.Session.Family, "unknown", "a\x00"} {
				req := good
				req.Family, req.Added = family, added
				err := run(req)
				w.requireCalls("nothing added", log)
				w.requireRefusal("nothing added", err, session.ErrRefused, audit.ReasonCredentialChanged, "")
				w.tape.reset()
			}
		}
		// What makes the call a mistake of the program is judged first.
		empty := good
		empty.Added = nil
		for why, edit := range map[string]func(*session.RestampRequest){
			"no family":  func(r *session.RestampRequest) { r.Family = "" },
			"no subject": func(r *session.RestampRequest) { r.Subject = "" },
			"no Before":  func(r *session.RestampRequest) { r.Before = amr.CredentialState{} },
		} {
			req := empty
			edit(&req)
			requireInfra(t, why, run(req))
		}
		w.requireCalls("an incomplete request")
		w.tape.fail(log, 1, before)
		requireOnly(t, "an event that is lost", run(empty), session.ErrRefused, audit.ErrNotRecorded)
	})
}

func TestRestamp_NothingAddedNoStoreCall(t *testing.T) {
	t.Parallel()
	nothingAdded(t, "Restamp")
}

func TestConfirmTicket_NothingAddedNoStoreCall(t *testing.T) {
	t.Parallel()
	nothingAdded(t, "ConfirmTicket")
}

func TestRestamp_ChangeBetweenReadingsRevokes(t *testing.T) {
	t.Parallel()
	secondReadingFails(t, rekeys[1])
}

func TestRestamp_FailedLogRevokes(t *testing.T) {
	t.Parallel()
	logFailsAfterRekey(t, rekeys[1])
}

func TestRestamp_PastDeadlineRevokes(t *testing.T) {
	t.Parallel()
	deadlineAfterRekey(t, rekeys[1])
}

func TestRestamp_StepsShared(t *testing.T) {
	t.Parallel()
	readerFailsAfterRekey(t, rekeys[1])
	for why, end := range map[string]bool{"a refresh that won": false, "a family that ended": true} {
		w := newWorld(t)
		i := w.mint()
		req := w.addSheet(i.Session.Family)
		w.forget()
		w.tape.on("Rekey", 1, func() {
			if end {
				w.endNow(i.Session.Family)
				return
			}
			k, ok := w.tape.of("Rekey")[0].args[0].(session.Rekey)
			if !ok {
				t.Error("no re-key")
			}
			k.Next.Digest = append(keyring.Digest(nil), k.Next.Digest...)
			k.Next.Digest[len(k.Next.Digest)-1] ^= 1
			if moved, err := w.st.mem.Rekey(w.ctx, k, exact); !moved || err != nil {
				t.Errorf("the competitor: %v, %v", moved, err)
			}
		})
		got, err := w.restamp(req, base)
		requireZero(t, why, got)
		if end {
			w.requireRefusal(why, err, session.ErrRefused, audit.ReasonNotActive, i.Session.Family)
		} else {
			requireOnly(t, why, err, session.ErrRetry)
		}
	}
}

// A proof without an id names no credential. A request whose only addition has no
// id adds nothing, for a kind the subject holds nothing of too, where an empty
// id compares equal to an empty list.
func TestRestamp_ProofWithoutAnIDAddsNothing(t *testing.T) {
	t.Parallel()
	for _, kind := range []amr.InputKind{amr.PasskeyInput, amr.TOTPInput, amr.RecoveryInput, amr.FederatedInput, amr.OtherInput} {
		for _, id := range [][]byte{nil, {}} {
			w := newWorld(t)
			i := w.mint()
			req := session.RestampRequest{
				Family: i.Session.Family, Subject: w.subject, Before: w.creds.of(w.subject),
				Added: []amr.Proof{{Kind: kind, ID: id}},
			}
			moveEpoch(1)(w)
			w.refusedRestamp("a proof without an id and nothing written", req, audit.ReasonCredentialChanged, i.Session.Family)
		}
	}
}

// Such a proof is refused as an empty Added is, whatever raised the epoch.
func TestRestamp_AddedWithoutAnIDRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	before := w.creds.of(w.subject)
	w.creds.change(w.subject, func(*amr.CredentialState) {}) // the epoch only
	got, err := w.restamp(session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: before,
		Added: []amr.Proof{{Kind: amr.RecoveryInput}},
	}, base)
	if err == nil {
		t.Fatalf("restamped to generation %d although no credential was added", got.Session.Generation)
	}
}
