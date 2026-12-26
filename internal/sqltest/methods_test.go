package sqltest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

const rpID = "example.test"

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)

// arg is what the methods of the stores take; each reads what it needs.
type arg struct {
	subject, flow string
	id, handle    []byte
	prev          uint32
	at            time.Time
}

func (a arg) credential() webauthn.Credential {
	return webauthn.Credential{
		Version: webauthn.CurrentVersion, ID: a.id, Subject: a.subject, RPID: rpID, PublicKey: []byte{1, 2, 3},
		Algorithm: -7, Confirmation: webauthn.Unconfirmed, CreatedAt: a.at,
	}
}

func (a arg) update() webauthn.AssertionUpdate {
	return webauthn.AssertionUpdate{
		Subject: a.subject, CredentialID: a.id, PrevSignCount: a.prev, SignCount: a.prev + 1,
		BackupEligible: true, BackupState: true, UVInitialized: true, Version: webauthn.CurrentVersion, At: a.at,
	}
}

// world is what seed stores: one subject with everything, and one with a handle.
type world struct{ held, taken, fresh arg }

// seed writes the nth world, which shares nothing with another.
func seed(t *testing.T, s stores, n byte) world {
	t.Helper()
	w := world{
		held:  arg{subject: fmt.Sprintf("owner-%d", n), flow: fmt.Sprintf("held-%d", n), id: []byte{1, n}, handle: []byte{1, n}, at: t0},
		taken: arg{subject: fmt.Sprintf("other-%d", n), flow: fmt.Sprintf("taken-%d", n), id: []byte{2, n}, handle: []byte{2, n}, at: t0},
		fresh: arg{subject: fmt.Sprintf("fresh-%d", n), flow: fmt.Sprintf("fresh-%d", n), id: []byte{3, n}, handle: []byte{3, n}, at: t0},
	}
	ctx := t.Context()
	for _, a := range []arg{w.held, w.taken} {
		if err := s.flows.Put(ctx, a.flow, store.Flow{Kind: "k", Payload: []byte(a.flow), ExpiresAt: t0.Add(time.Hour)}, t0); err != nil {
			t.Fatal(err)
		}
		seedSession(t, s, a)
		seedChallenge(t, s, a)
		if err := s.creds.Insert(ctx, a.credential()); err != nil {
			t.Fatal(err)
		}
		if err := s.creds.MarkCloneSuspected(ctx, a.subject, a.id, t0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.handles.Ensure(ctx, a.subject, a.handle); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.flows.Take(ctx, w.taken.flow, "k", t0); err != nil {
		t.Fatal(err)
	}
	seedCredentials(t, s, w)
	return w
}

// The statements of the stores, as the contract of the package states them.
const (
	lockSubject = `INSERT INTO goauth_subjects (subject, rev) VALUES (?, 1) ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1 RETURNING purged_at`

	putFlow  = `INSERT INTO goauth_flows (id, kind, payload, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`
	takeFlow = `UPDATE goauth_flows SET used_at = ? WHERE id = ? AND kind = ? AND used_at IS NULL AND expires_at > ? RETURNING kind, payload, expires_at`

	passkeyColumns = `credential_id, subject, rp_id, version, public_key, algorithm, aaguid, transports, sign_count, ` +
		`backup_eligible, backup_state, uv_initialized, confirmation, discoverable, created_at, last_used_at, clone_suspected_at`
	insertPasskey = `INSERT INTO goauth_webauthn_credentials (` + passkeyColumns + `) ` +
		`VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (credential_id) DO NOTHING`
	listPasskeys    = `SELECT ` + passkeyColumns + ` FROM goauth_webauthn_credentials WHERE subject = ? AND rp_id = ?`
	recordAssertion = `UPDATE goauth_webauthn_credentials SET sign_count = ?, backup_eligible = ?, backup_state = ?, version = ?, last_used_at = ?, ` +
		`uv_initialized = CASE WHEN ? = 1 THEN 1 ELSE uv_initialized END WHERE subject = ? AND credential_id = ? AND sign_count = ?`
	markSuspected  = `UPDATE goauth_webauthn_credentials SET clone_suspected_at = ? WHERE subject = ? AND credential_id = ?`
	clearSuspected = `UPDATE goauth_webauthn_credentials SET clone_suspected_at = NULL WHERE subject = ? AND credential_id = ?`
	confirm        = `UPDATE goauth_webauthn_credentials SET confirmation = 1 WHERE subject = ? AND credential_id = ?`
	deletePasskey  = `DELETE FROM goauth_webauthn_credentials WHERE subject = ? AND credential_id = ?`

	insertHandle    = `INSERT INTO goauth_webauthn_handles (subject, handle) VALUES (?, ?) ON CONFLICT DO NOTHING`
	handleOf        = `SELECT handle FROM goauth_webauthn_handles WHERE subject = ?`
	handleHeld      = `SELECT 1 FROM goauth_webauthn_handles WHERE handle = ?`
	subjectOfHandle = `SELECT subject FROM goauth_webauthn_handles WHERE handle = ?`
)

// outcome is one answer of a method: what it is given, what it answers, and what it
// runs to find out.
type outcome struct {
	name string
	arg  func(w world) arg
	err  error // the sentinel, or nil
	zero bool  // the result is the zero value although err is nil
	runs []string
	same bool // the answer is not the zero value, and the tables are as before
}

// method is one exported method of a store that takes a context. A new method that is
// missing here fails TestRefusals_EveryMethodIsListed.
type method struct {
	name             string // Type.Method
	call             func(ctx context.Context, s stores, a arg) (any, error)
	subject, instant bool // what it takes
	durable          bool // refused inside a transaction
	unit             bool // several statements
	writes           bool
	outcomes         []outcome // the first one succeeds

	lock  string                                  // the first statement of a unit, when it is not lockSubject
	ready func(t *testing.T, s stores, a arg) arg // stores what a call with a needs to succeed
}

func (m method) prepared(t *testing.T, s stores, a arg) arg {
	t.Helper()
	if m.ready == nil {
		return a
	}
	return m.ready(t, s, a)
}

func theHeld(w world) arg  { return w.held }
func theTaken(w world) arg { return w.taken }
func theFresh(w world) arg { return w.fresh }

// strangers names a subject's own credential under another subject.
func strangers(w world) arg {
	a := w.held
	a.subject = w.taken.subject
	return a
}

var methods = []method{
	{
		name: "FlowStore.Put", instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.flows.Put(ctx, a.flow, store.Flow{Kind: "k", Payload: []byte{1}, ExpiresAt: t0.Add(time.Hour)}, a.at)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{putFlow}},
			{name: "held", arg: theHeld, err: store.ErrDuplicate, runs: []string{putFlow}},
			{name: "held after use", arg: theTaken, err: store.ErrDuplicate, runs: []string{putFlow}},
		},
	},
	{
		name: "FlowStore.Take", instant: true, durable: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.flows.Take(ctx, a.flow, "k", a.at) },
		outcomes: []outcome{
			{name: "taken", arg: theHeld, runs: []string{takeFlow}},
			{name: "used", arg: theTaken, err: store.ErrNotFound, runs: []string{takeFlow}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{takeFlow}},
		},
	},
	{
		name: "SessionStore.Create", subject: true, instant: true, durable: true, unit: true, writes: true, lock: lockUnpurged.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			err := s.sessions.Create(ctx, a.session(), a.row(a.head(), 1, session.TokenPending), a.at)
			return err == nil, err //nolint:nilnil // what stands beside an error is checked
		},
		ready: func(_ *testing.T, _ stores, a arg) arg { return readyArg(a) },
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockUnpurged.asked(), putFamily.asked(), putTokenRow.asked(), "Commit"}},
			{name: "a held family", arg: theHeld, err: store.ErrDuplicate, runs: []string{"Begin", lockUnpurged.asked(), putFamily.asked(), "Rollback"}},
			{
				name: "a held digest", arg: func(w world) arg { w.fresh.id = w.held.id; return w.fresh }, err: store.ErrDuplicate,
				runs: []string{"Begin", lockUnpurged.asked(), putFamily.asked(), putTokenRow.asked(), "Rollback"},
			},
			{name: "a purged subject", arg: purged, err: session.ErrPurged, runs: []string{"Begin", lockUnpurged.asked(), "Rollback"}},
		},
	},
	{
		name: "SessionStore.Activate", instant: true, durable: true, unit: true, writes: true, lock: lockFamily.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.sessions.Activate(ctx, session.Activation{Family: a.family(), Digest: a.waiting(), Fingerprint: "again"}, a.at)
		},
		ready: readySession,
		outcomes: []outcome{
			{name: "a rotation", arg: theHeld, runs: []string{
				"Begin", lockFamily.asked(), retireCurrent.asked(), promotePending.asked(), clearOlder.asked(), raise.asked(), "Commit",
			}},
			{
				name: "an unknown digest", arg: func(w world) arg { w.held.id = w.fresh.id; return w.held }, zero: true,
				runs: []string{"Begin", lockFamily.asked(), retireCurrent.asked(), promotePending.asked(), "Rollback"},
			},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{"Begin", lockFamily.asked(), "Rollback"}},
			{name: "revoked", arg: theTaken, zero: true, runs: []string{"Begin", lockFamily.asked(), "Rollback"}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{"Begin", lockFamily.asked(), "Rollback"}},
		},
	},
	{
		name: "SessionStore.Get",
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.sessions.Get(ctx, a.family()) },
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{familyByID.asked()}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{familyByID.asked()}},
		},
	},
	{
		name: "SessionStore.Lookup",
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			r, row, err := s.sessions.Lookup(ctx, []keyring.Digest{{0xff}, a.head()})
			return found{r, row}, err //nolint:nilnil // what stands beside an error is checked
		},
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{familyByDigest.asked()}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{familyByDigest.asked()}},
		},
	},
	{
		name: "SessionStore.Rekey", subject: true, instant: true, durable: true, unit: true, writes: true, lock: rekeyFamily.asked(),
		call:  func(ctx context.Context, s stores, a arg) (any, error) { return s.sessions.Rekey(ctx, a.rekey(), a.at) },
		ready: readySession,
		outcomes: []outcome{
			{name: "applied", arg: theHeld, runs: []string{"Begin", rekeyFamily.asked(), dropForRekey.asked(), putTokenRow.asked(), "Commit"}},
			{name: "another subject's", arg: strangers, zero: true, runs: []string{"Begin", rekeyFamily.asked(), "Rollback"}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{"Begin", rekeyFamily.asked(), "Rollback"}},
		},
	},
	{
		name: "SessionStore.Revoke", subject: true, instant: true, unit: true, writes: true, lock: revokeFamily.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.sessions.Revoke(ctx, a.subject, a.family(), a.at)
		},
		ready: readySession,
		outcomes: []outcome{
			{name: "ended", arg: theHeld, runs: []string{"Begin", revokeFamily.asked(), clearFamily.asked(), "Commit"}},
			{name: "another subject's", arg: strangers, zero: true, runs: []string{"Begin", revokeFamily.asked(), "Rollback"}},
			{name: "ended before", arg: theTaken, zero: true, runs: []string{"Begin", revokeFamily.asked(), "Rollback"}},
		},
	},
	{
		name: "SessionStore.RevokeSubject", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return number(s.sessions.RevokeSubject(ctx, a.subject, "", a.at))
		},
		outcomes: []outcome{{name: "one", arg: theHeld, runs: []string{"Begin", lockSubject, revokeFamilies.asked(), clearFamilies.asked(), "Commit"}}},
	},
	{
		name: "SessionStore.Rotate", instant: true, durable: true, unit: true, writes: true, lock: lockFamily.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			r := a.rotation(a.head())
			switch a.prev {
			case presentsOld:
				r.Presented = a.old()
			case isImpatient:
				r.PendingFor = time.Hour * 24
			case hasNoGrace:
				r.Presented, r.Grace = a.old(), 0
			}
			return s.sessions.Rotate(ctx, r, a.at)
		},
		ready: readySession,
		outcomes: []outcome{
			{name: "rotated", arg: theHeld, runs: []string{
				"Begin", lockFamily.asked(), tokensToDecide.asked(), dropPending.asked(), putTokenRow.asked(), setSuccessor.asked(), "Commit",
			}},
			{name: "reuse", arg: asking(hasNoGrace), runs: []string{
				"Begin", lockFamily.asked(), tokensToDecide.asked(), revokeFamily.asked(), clearFamily.asked(), "Commit",
			}},
			{name: "replayed", arg: asking(presentsOld), same: true, runs: []string{"Begin", lockFamily.asked(), tokensToDecide.asked(), "Rollback"}},
			{name: "retry", arg: asking(isImpatient), same: true, runs: []string{"Begin", lockFamily.asked(), tokensToDecide.asked(), "Rollback"}},
			{
				name: "an unknown token", arg: func(w world) arg { w.held.id = w.fresh.id; return w.held }, zero: true,
				runs: []string{"Begin", lockFamily.asked(), tokensToDecide.asked(), "Rollback"},
			},
			{name: "revoked", arg: theTaken, same: true, runs: []string{"Begin", lockFamily.asked(), tokensToDecide.asked(), "Rollback"}},
			{name: "an unknown family", arg: theFresh, same: true, runs: []string{"Begin", lockFamily.asked(), "Rollback"}},
		},
	},
	{
		name: "SessionStore.EraseSuccessors", instant: true, durable: true, unit: true, writes: true, lock: lockFamily.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return number(s.sessions.EraseSuccessors(ctx, a.at))
		},
		ready: func(t *testing.T, s stores, a arg) arg {
			t.Helper()
			return justAfterRotation(func(world) arg { return readySession(t, s, a) })(world{})
		},
		outcomes: []outcome{
			{name: "one", arg: justAfterRotation(theHeld), runs: []string{familiesToErase.asked(), "Begin", lockFamily.asked(), eraseFamily.asked(), "Commit"}},
			{name: "none", arg: func(w world) arg { w.held.at = t0.Add(-24 * time.Hour); return w.held }, zero: true, runs: []string{familiesToErase.asked()}},
		},
	},
	{
		name: "SessionStore.Touch", instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.sessions.Touch(ctx, a.family(), a.at)
		},
		outcomes: []outcome{
			{name: "moved", arg: theHeld, runs: []string{touchFamily.asked()}},
			{name: "ended", arg: theTaken, zero: true, runs: []string{touchFamily.asked()}},
			{name: "earlier", arg: func(w world) arg { w.held.at = t0.Add(-24 * time.Hour); return w.held }, zero: true, runs: []string{touchFamily.asked()}},
		},
	},
	{
		name: "SessionStore.List", subject: true, instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.sessions.List(ctx, a.subject, a.at) },
		outcomes: []outcome{
			{name: "one", arg: theHeld, runs: []string{liveFamilies.asked()}},
			{name: "ended", arg: theTaken, zero: true, runs: []string{liveFamilies.asked()}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{liveFamilies.asked()}},
		},
	},
	{
		name: "SessionStore.Purge", subject: true, instant: true, unit: true, writes: true, lock: purgeSubject.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.sessions.Purge(ctx, a.subject, a.at)
		},
		outcomes: []outcome{
			{name: "purged", arg: theHeld, runs: []string{"Begin", purgeSubject.asked(), lockFamilies.asked(), purgeTokens.asked(), purgeFamilies.asked(), "Commit"}},
			{name: "nothing", arg: theFresh, runs: []string{"Begin", purgeSubject.asked(), lockFamilies.asked(), purgeTokens.asked(), purgeFamilies.asked(), "Commit"}},
		},
	},
	{
		name: "SessionStore.SetAttrs", instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.sessions.SetAttrs(ctx, a.family(), 1, keyring.Sealed{4}, 2, a.at)
		},
		outcomes: []outcome{
			{name: "written", arg: theHeld, runs: []string{writeAttrs.asked()}},
			{name: "ended", arg: theTaken, zero: true, runs: []string{writeAttrs.asked()}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{writeAttrs.asked()}},
		},
	},
	{
		name: "ChallengeStore.Create", subject: true, instant: true, durable: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			err := s.challenges.Create(ctx, a.challenge(), a.at)
			return err == nil, err //nolint:nilnil // what stands beside an error is checked
		},
		ready: func(_ *testing.T, _ stores, a arg) arg { return readyArg(a) },
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, putChallenge.asked(), "Commit"}},
			{name: "replaced", arg: theTaken, runs: []string{"Begin", lockSubject, putChallenge.asked(), "Commit"}},
		},
	},
	{
		name: "ChallengeStore.Find", instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.challenges.Find(ctx, []keyring.Digest{{0xff}, a.handoff()}, a.at)
		},
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{challengeByDigest.asked()}},
			{name: "expired", arg: atItsEnd(theHeld), err: store.ErrNotFound, runs: []string{challengeByDigest.asked()}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{challengeByDigest.asked()}},
		},
	},
	{
		name: "ChallengeStore.Spend", subject: true, instant: true, durable: true, unit: true, writes: true, lock: spendAttempt.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.challenges.Spend(ctx, a.attempt(), a.at)
		},
		ready: readyChallenge,
		outcomes: []outcome{
			{name: "spent", arg: theHeld, runs: []string{"Begin", spendAttempt.asked(), takeOne.asked(), "Commit"}},
			{name: "exhausted", arg: theTaken, same: true, runs: []string{"Begin", spendAttempt.asked(), "Rollback", attemptsOf.asked()}},
			{name: "locked", arg: strangers, same: true, runs: []string{
				"Begin", spendAttempt.asked(), takeOne.asked(), "Rollback", attemptsOf.asked(), fullCounter.asked(),
			}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{"Begin", spendAttempt.asked(), "Rollback", attemptsOf.asked()}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{"Begin", spendAttempt.asked(), "Rollback", attemptsOf.asked()}},
		},
	},
	{
		name: "ChallengeStore.Advance", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.challenges.Advance(ctx, a.advance(), a.at)
		},
		ready: readyChallenge,
		outcomes: []outcome{
			{name: "applied", arg: theHeld, runs: []string{"Begin", lockSubject, clearSlot.asked(), step.asked(), giveOne.asked(), "Commit"}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{"Begin", lockSubject, clearSlot.asked(), step.asked(), "Rollback"}},
			{
				// The record of the slot is another one, which stays (CWE-362).
				name: "an unknown challenge for a held slot", zero: true, runs: []string{"Begin", lockSubject, clearSlot.asked(), step.asked(), "Rollback"},
				arg: func(w world) arg { w.held.prev = isUnknown; return w.held },
			},
		},
	},
	{
		name: "ChallengeStore.Consume", subject: true, instant: true, unit: true, writes: true, lock: endChallenge.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.challenges.Consume(ctx, a.challengeID(), a.handoff(), a.receipts(), a.at)
		},
		ready: readyChallenge,
		outcomes: []outcome{
			{name: "consumed", arg: theHeld, runs: []string{"Begin", endChallenge.asked(), giveOne.asked(), "Commit"}},
			{name: "expired", arg: atItsEnd(theHeld), zero: true, runs: []string{"Begin", endChallenge.asked(), "Rollback"}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{"Begin", endChallenge.asked(), "Rollback"}},
		},
	},
	{
		name: "ChallengeStore.Charge", subject: true, instant: true, durable: true, unit: true, writes: true, lock: takeOne.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.challenges.Charge(ctx, a.charges(), a.at)
		},
		ready: func(_ *testing.T, _ stores, a arg) arg { return readyArg(a) },
		outcomes: []outcome{
			{name: "taken", arg: theHeld, runs: []string{"Begin", takeOne.asked(), "Commit"}},
			{name: "a new window", arg: atItsEnd(theTaken), runs: []string{"Begin", takeOne.asked(), "Commit"}},
			{name: "locked", arg: theTaken, same: true, runs: []string{"Begin", takeOne.asked(), "Rollback", fullCounter.asked()}},
		},
	},
	{
		name: "ChallengeStore.Refund", subject: true, instant: true, durable: true, unit: true, writes: true, lock: giveOne.asked(),
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			err := s.challenges.Refund(ctx, a.receipts(), a.at)
			return err == nil, err //nolint:nilnil // what stands beside an error is checked
		},
		ready: readyChallenge,
		outcomes: []outcome{
			{name: "given back", arg: theHeld, runs: []string{"Begin", giveOne.asked(), "Commit"}},
			{name: "an unknown counter", arg: theFresh, same: true, runs: []string{"Begin", giveOne.asked(), "Commit"}},
		},
	},
	{
		name: "ChallengeStore.Discard", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.challenges.Discard(ctx, a.subject, a.at)
		},
		outcomes: []outcome{
			{name: "removed", arg: theHeld, runs: []string{"Begin", lockSubject, discardAll.asked(), "Commit"}},
			{name: "none", arg: theFresh, runs: []string{"Begin", lockSubject, discardAll.asked(), "Commit"}},
		},
	},
	{
		name: "DeleteSubject", subject: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, sqlstore.DeleteSubject(ctx, s.on(), a.subject)
		},
		outcomes: []outcome{
			{name: "deleted", arg: theHeld, runs: slices.Concat([]string{"Begin", lockSubject}, deletionsOfSubject(), []string{"Commit"})},
			{name: "nothing", arg: theFresh, runs: slices.Concat([]string{"Begin", lockSubject}, deletionsOfSubject(), []string{"Commit"})},
		},
	},
	{
		name: "CredentialStore.Insert", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.creds.Insert(ctx, a.credential())
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, insertPasskey, "Commit"}},
			{name: "held", arg: strangers, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, insertPasskey, "Rollback"}},
		},
	},
	{
		name: "CredentialStore.List", subject: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.creds.List(ctx, a.subject, rpID) },
		outcomes: []outcome{
			{name: "some", arg: theHeld, runs: []string{listPasskeys}},
			{name: "none", arg: theFresh, zero: true, runs: []string{listPasskeys}},
		},
	},
	{
		name: "CredentialStore.RecordAssertion", subject: true, instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.creds.RecordAssertion(ctx, a.update())
		},
		outcomes: []outcome{
			{name: "applied", arg: theHeld, runs: []string{recordAssertion}},
			{name: "a counter that moved", arg: func(w world) arg { w.held.prev = 9; return w.held }, zero: true, runs: []string{recordAssertion}},
			{name: "another subject's", arg: strangers, zero: true, runs: []string{recordAssertion}},
		},
	},
	{
		name: "CredentialStore.MarkCloneSuspected", subject: true, instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.creds.MarkCloneSuspected(ctx, a.subject, a.id, a.at.Add(time.Second)) // seed marked it already
		},
		outcomes: []outcome{
			{name: "marked", arg: theHeld, runs: []string{markSuspected}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{markSuspected}},
		},
	},
	{
		name: "CredentialStore.ClearCloneSuspected", subject: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.creds.ClearCloneSuspected(ctx, a.subject, a.id)
		},
		outcomes: []outcome{
			{name: "cleared", arg: theHeld, runs: []string{clearSuspected}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{clearSuspected}},
		},
	},
	{
		name: "CredentialStore.Confirm", subject: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.creds.Confirm(ctx, a.subject, a.id)
		},
		outcomes: []outcome{
			{name: "confirmed", arg: theHeld, runs: []string{confirm}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{confirm}},
		},
	},
	{
		name: "CredentialStore.Delete", subject: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.creds.Delete(ctx, a.subject, a.id)
		},
		outcomes: []outcome{
			{name: "deleted", arg: theHeld, runs: []string{"Begin", lockSubject, deletePasskey, "Commit"}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{"Begin", lockSubject, deletePasskey, "Rollback"}},
			{name: "of a subject without a row", arg: theFresh, err: store.ErrNotFound, runs: []string{"Begin", lockSubject, deletePasskey, "Rollback"}},
		},
	},
	{
		name: "HandleStore.Ensure", subject: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.handles.Ensure(ctx, a.subject, a.handle)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, insertHandle, handleOf, "Commit"}},
			{name: "held by the subject", arg: theHeld, runs: []string{"Begin", lockSubject, insertHandle, handleOf, "Commit"}},
			{
				name: "held by another", arg: func(w world) arg { w.fresh.handle = w.held.handle; return w.fresh }, err: store.ErrDuplicate,
				runs: []string{"Begin", lockSubject, insertHandle, handleOf, handleHeld, "Rollback"},
			},
		},
	},
	{
		name: "HandleStore.Subject",
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.handles.Subject(ctx, a.handle) },
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{subjectOfHandle}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{subjectOfHandle}},
		},
	},
	{
		name: "TokenStore.Insert", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.tokens.Insert(ctx, a.token(), a.at)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, putLinkRow, "Commit"}},
			{name: "held", arg: strangers, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, putLinkRow, "Rollback"}},
			{name: "held after use", arg: theTaken, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, putLinkRow, "Rollback"}},
		},
	},
	{
		name: "TokenStore.Replace", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.tokens.Replace(ctx, a.token(), a.at)
		},
		outcomes: []outcome{
			{
				name: "stored", arg: func(w world) arg { w.held.id = w.fresh.id; return w.held },
				runs: []string{"Begin", lockSubject, endUnused, putLinkRow, "Commit"},
			},
			{name: "held", arg: theHeld, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, endUnused, putLinkRow, "Rollback"}},
		},
	},
	{
		name: "TokenStore.Import", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.tokens.Import(ctx, a.token(), a.digests(), a.at)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, heldLinks, putLinkRow, "Commit"}},
			{name: "held", arg: strangers, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, heldLinks, "Rollback"}},
			{name: "held after use", arg: theTaken, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, heldLinks, "Rollback"}},
		},
	},
	{
		name: "TokenStore.Consume", instant: true, unit: true, writes: true, lock: lockOwners,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.tokens.Consume(ctx, resetPurpose, a.digests(), a.at)
		},
		ready: func(t *testing.T, s stores, a arg) arg {
			t.Helper()
			if err := s.tokens.Insert(t.Context(), a.token(), t0); err != nil {
				t.Fatal(err)
			}
			return a
		},
		outcomes: []outcome{
			{name: "consumed", arg: theHeld, runs: []string{"Begin", lockOwners, consumeLinks, "Commit"}},
			{name: "used", arg: theTaken, err: store.ErrNotFound, runs: []string{"Begin", lockOwners, consumeLinks, "Rollback"}},
			{name: "expired", arg: later(theHeld), err: store.ErrNotFound, runs: []string{"Begin", lockOwners, consumeLinks, "Rollback"}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{"Begin", lockOwners, consumeLinks, "Rollback"}},
		},
	},
	{
		name: "TokenStore.Find", instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.tokens.Find(ctx, resetPurpose, a.digests(), a.at)
		},
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{findLinks}},
			{name: "used", arg: theTaken, err: store.ErrNotFound, runs: []string{findLinks}},
			{name: "unknown", arg: theFresh, err: store.ErrNotFound, runs: []string{findLinks}},
		},
	},
	{
		name: "TokenStore.Invalidate", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return numeral(s.tokens.Invalidate(ctx, resetPurpose, a.subject, a.at))
		},
		outcomes: []outcome{
			{name: "one", arg: theHeld, runs: []string{"Begin", lockSubject, endUnused + ` RETURNING expires_at`, "Commit"}},
			{name: "none", arg: theFresh, runs: []string{"Begin", lockSubject, endUnused + ` RETURNING expires_at`, "Commit"}},
		},
	},
	{
		name: "Counter.Hit", instant: true, durable: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.attempts.Hit(ctx, a.key(), time.Hour, a.at)
		},
		outcomes: []outcome{
			{name: "counted", arg: theHeld, runs: []string{hitAttempt}},
			{name: "opened again", arg: theTaken, runs: []string{hitAttempt}},
			{name: "opened", arg: theFresh, runs: []string{hitAttempt}},
		},
	},
	{
		name: "Counter.Reset", writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return nil, s.attempts.Reset(ctx, a.key()) },
		outcomes: []outcome{
			{name: "forgotten", arg: theHeld, runs: []string{resetAttempt}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{resetAttempt}},
		},
	},
	{
		name: "Counter.Peek", instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.attempts.Peek(ctx, a.key(), a.at) },
		outcomes: []outcome{
			{name: "open", arg: theHeld, runs: []string{peekAttempt}},
			{name: "closed", arg: theTaken, zero: true, runs: []string{peekAttempt}},
			{name: "none", arg: theFresh, zero: true, runs: []string{peekAttempt}},
		},
	},
	{
		name: "Counter.Sweep", instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return numeral(s.attempts.Sweep(ctx, a.at, 10))
		},
		outcomes: []outcome{{name: "one", arg: theTaken, runs: []string{sweepAttempts}}},
	},
	{
		name: "Counter.Mark", instant: true, durable: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			err := s.attempts.Mark(ctx, a.key(), a.at)
			return err == nil, err //nolint:nilnil // what stands beside an error is checked
		},
		outcomes: []outcome{
			{name: "marked", arg: theFresh, runs: []string{putMark}},
			{name: "marked already", arg: theHeld, runs: []string{putMark}},
		},
	},
	{
		name: "Counter.Marked",
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.attempts.Marked(ctx, a.keys()) },
		outcomes: []outcome{
			{name: "marked", arg: theHeld, runs: []string{anyMark}},
			{name: "not marked", arg: theFresh, zero: true, runs: []string{anyMark}},
		},
	},
	{
		name: "Counter.Unmark", writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return nil, s.attempts.Unmark(ctx, a.keys()) },
		outcomes: []outcome{
			{name: "removed", arg: theHeld, runs: []string{removeMarks}},
			{name: "not marked", arg: theFresh, zero: true, runs: []string{removeMarks}},
		},
	},
	{
		name: "TOTPStore.PutPending", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.totps.PutPending(ctx, a.pending(), a.at)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, fillSlot, "Commit"}},
			{name: "replaced", arg: theHeld, runs: []string{"Begin", lockSubject, fillSlot, "Commit"}},
		},
	},
	{
		name: "TOTPStore.Insert", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.totps.Insert(ctx, a.current(totp.Enabled), a.at)
		},
		ready: func(_ *testing.T, _ stores, a arg) arg { return ownSubject(a) },
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, fillEmptySlot, "Commit"}},
			{name: "held", arg: theHeld, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, fillEmptySlot, "Rollback"}},
			{name: "held and disabled", arg: theTaken, err: store.ErrDuplicate, runs: []string{"Begin", lockSubject, fillEmptySlot, "Rollback"}},
		},
	},
	{
		name: "TOTPStore.Pending", subject: true, instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.totps.Pending(ctx, a.subject, a.at) },
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{pendingTOTP}},
			{name: "expired", arg: later(theHeld), err: store.ErrNotFound, runs: []string{pendingTOTP}},
			{name: "none", arg: theTaken, err: store.ErrNotFound, runs: []string{pendingTOTP}},
		},
	},
	{
		name: "TOTPStore.Current", subject: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.totps.Current(ctx, a.subject) },
		outcomes: []outcome{
			{name: "enabled", arg: theHeld, runs: []string{currentTOTP}},
			{name: "disabled", arg: theTaken, runs: []string{currentTOTP}},
			{name: "none", arg: theFresh, err: store.ErrNotFound, runs: []string{currentTOTP}},
		},
	},
	{
		// A pending record comes first, since one test runs the first outcome in a transaction.
		name: "TOTPStore.CountAttempt", subject: true, instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			n, ok, err := s.totps.CountAttempt(ctx, a.subject, a.totpID(), 3, a.at)
			return counted{n, ok}, err //nolint:nilnil // what stands beside an error is checked
		},
		outcomes: []outcome{
			{name: "pending", arg: theHeld, runs: []string{countTOTP + ` RETURNING failures`}},
			{name: "enabled", arg: ofCurrent(theHeld), runs: []string{countTOTP + ` RETURNING failures`}},
			{name: "disabled", arg: ofCurrent(theTaken), zero: true, runs: []string{countTOTP + ` RETURNING failures`}},
			{name: "expired", arg: later(theHeld), zero: true, runs: []string{countTOTP + ` RETURNING failures`}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{countTOTP + ` RETURNING failures`}},
		},
	},
	{
		name: "TOTPStore.AdvanceStep", subject: true, instant: true, durable: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.totps.AdvanceStep(ctx, a.subject, "c-"+a.subject, 6, a.at)
		},
		outcomes: []outcome{
			{name: "accepted", arg: theHeld, runs: []string{advanceTOTP}},
			{name: "accepted and enabled", arg: theTaken, runs: []string{advanceTOTP}},
			{name: "unknown", arg: theFresh, zero: true, runs: []string{advanceTOTP}},
		},
	},
	{
		name: "TOTPStore.Enable", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 7, a.at)
		},
		ready: func(t *testing.T, s stores, a arg) arg {
			t.Helper()
			a = ownSubject(a)
			if err := s.totps.PutPending(t.Context(), a.pending(), t0); err != nil {
				t.Fatal(err)
			}
			return a
		},
		outcomes: []outcome{
			{name: "enabled", arg: theHeld, runs: []string{"Begin", lockSubject, takePending, fillSlot, "Commit"}},
			{name: "expired", arg: later(theHeld), zero: true, runs: []string{"Begin", lockSubject, takePending, "Rollback"}},
			{name: "not pending", arg: theTaken, zero: true, runs: []string{"Begin", lockSubject, takePending, "Rollback"}},
		},
	},
	{
		name: "TOTPStore.Reseal", subject: true, instant: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.totps.Reseal(ctx, a.subject, a.totpID(), a.sealed(), []byte{1, 2, 3}, a.at)
		},
		outcomes: []outcome{
			{name: "the pending one", arg: theHeld, runs: []string{resealTOTP}},
			{name: "the current one", arg: ofCurrent(theTaken), runs: []string{resealTOTP}},
			{name: "of other bytes", arg: func(w world) arg { w.held.id = w.taken.id; return w.held }, zero: true, runs: []string{resealTOTP}},
		},
	},
	{
		name: "TOTPStore.Delete", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.totps.Delete(ctx, a.subject, a.at)
		},
		outcomes: []outcome{
			{name: "both", arg: theHeld, runs: []string{"Begin", lockSubject, deletePending, deleteTOTP, "Commit"}},
			{name: "none", arg: theFresh, runs: []string{"Begin", lockSubject, deletePending, deleteTOTP, "Commit"}},
		},
	},
	{
		name: "RecoveryStore.Replace", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.sheets.Replace(ctx, a.sheet(), a.at)
		},
		outcomes: []outcome{
			{name: "stored", arg: theFresh, runs: []string{"Begin", lockSubject, putSheet, deleteCodes, putCode, putCode, "Commit"}},
			{name: "replaced", arg: theTaken, runs: []string{"Begin", lockSubject, putSheet, deleteCodes, putCode, putCode, "Commit"}},
		},
	},
	{
		name: "RecoveryStore.Status", subject: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) { return s.sheets.Status(ctx, a.subject) },
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{sheetStatus}},
			{name: "none", arg: theFresh, err: store.ErrNotFound, runs: []string{sheetStatus}},
		},
	},
	{
		name: "RecoveryStore.Find", subject: true, instant: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.sheets.Find(ctx, a.subject, a.digests(), a.at)
		},
		outcomes: []outcome{
			{name: "found", arg: theHeld, runs: []string{sheetByCode}},
			{name: "spent", arg: theTaken, err: store.ErrNotFound, runs: []string{sheetByCode}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{sheetByCode}},
		},
	},
	{
		name: "RecoveryStore.Spend", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return s.sheets.Spend(ctx, a.subject, a.digests(), a.at)
		},
		ready: func(t *testing.T, s stores, a arg) arg {
			t.Helper()
			a = ownSubject(a)
			if err := s.sheets.Replace(t.Context(), a.sheet(), t0); err != nil {
				t.Fatal(err)
			}
			return a
		},
		outcomes: []outcome{
			{name: "spent", arg: theHeld, runs: []string{"Begin", lockSubject, lockSheet, useCode, unusedCodes, "Commit"}},
			{name: "spent before", arg: theTaken, err: store.ErrNotFound, runs: []string{"Begin", lockSubject, lockSheet, useCode, "Rollback"}},
			{name: "another subject's", arg: strangers, err: store.ErrNotFound, runs: []string{"Begin", lockSubject, lockSheet, useCode, "Rollback"}},
			{name: "no sheet", arg: theFresh, err: store.ErrNotFound, runs: []string{"Begin", lockSubject, lockSheet, "Rollback"}},
		},
	},
	{
		name: "RecoveryStore.Delete", subject: true, instant: true, unit: true, writes: true,
		call: func(ctx context.Context, s stores, a arg) (any, error) {
			return nil, s.sheets.Delete(ctx, a.subject, a.at)
		},
		outcomes: []outcome{
			{name: "deleted", arg: theHeld, runs: []string{"Begin", lockSubject, lockSheet, deleteCodes, deleteSheet, "Commit"}},
			{name: "none", arg: theFresh, runs: []string{"Begin", lockSubject, lockSheet, deleteCodes, deleteSheet, "Commit"}},
		},
	},
}

// eachMethod runs a test for every method that takes, on both databases. Each gets a
// database of its own, with the table notes.
func eachMethod(t *testing.T, applies func(m method) bool, run func(t *testing.T, p *pool, m method)) {
	t.Helper()
	each(t, func(t *testing.T, d db) {
		for _, m := range methods {
			if !applies(m) {
				continue
			}
			t.Run(m.name, func(t *testing.T) {
				t.Parallel()
				p := d.migrated(t, options{conns: 2})
				mustExec(t, p, `CREATE TABLE notes (id INTEGER PRIMARY KEY, note TEXT)`)
				run(t, p, m)
			})
		}
	})
}

func every(method) bool { return true }

func isZero(v any) bool { return v == nil || reflect.ValueOf(v).IsZero() }

func matchesSentinel(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) || errors.Is(err, session.ErrPurged)
}

// requireFault fails unless a call answered an error that a caller cannot take for
// an answer of the store, and nothing beside it.
func requireFault(t *testing.T, what string, result any, err error) {
	t.Helper()
	if err == nil || matchesSentinel(err) || !isZero(result) {
		t.Errorf("%s = (%+v, %v), want the zero value and an error that matches no sentinel", what, result, err)
	}
}

// storeTables are the tables that the stores write.
var storeTables = []string{
	"goauth_flows",
	"goauth_families",
	"goauth_session_tokens",
	"goauth_challenges",
	"goauth_challenge_counters",
	"goauth_subjects",
	"goauth_webauthn_handles",
	"goauth_webauthn_credentials",
	"goauth_tokens",
	"goauth_attempts",
	"goauth_attempt_marks",
	"goauth_totp",
	"goauth_recovery_sheets",
	"goauth_recovery_codes",
}

// snapshot is every row of storeTables.
func (p *pool) snapshot(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, table := range storeTables {
		rows, err := p.QueryContext(t.Context(), `SELECT * FROM `+table+` ORDER BY 1, 2`) //nolint:gosec // G202: a name from the list above
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		values, into := make([]any, len(columns)), make([]any, len(columns))
		for i := range values {
			into[i] = &values[i]
		}
		for rows.Next() {
			if err = rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %v\n", table, values)
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

func (p *pool) requireUnchanged(t *testing.T, what, want string) {
	t.Helper()
	if got := p.snapshot(t); got != want {
		t.Errorf("%s changed the tables from\n%s\nto\n%s", what, want, got)
	}
}

// The statements are the whole of what makes a method atomic, so a change of one is a
// change of the contract.
func TestStatements_AreTheStatedOnes(t *testing.T) {
	t.Parallel()
	eachMethod(t, every, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		for i, o := range m.outcomes {
			w := seed(t, s, byte(i))
			was := p.snapshot(t)
			p.w.forget()
			result, err := m.call(t.Context(), s, o.arg(w))
			got := p.w.trace()
			if !errors.Is(err, o.err) || o.err == nil && err != nil {
				t.Errorf("%s: error = %v, want %v", o.name, err, o.err)
			}
			if a := o.arg(w); err != nil && (strings.Contains(err.Error(), a.subject) || strings.Contains(err.Error(), a.flow)) {
				t.Errorf("%s: the error names whom it is about: %v", o.name, err)
			}
			if wantZero := o.err != nil || o.zero; result != nil && isZero(result) != wantZero {
				t.Errorf("%s: result = %+v, want zero %v", o.name, result, wantZero)
			}
			want := make([]string, len(o.runs))
			for j := range want {
				want[j] = p.d.marks(statedOn(p.d, o.runs[j]))
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s ran\n%s\nwant\n%s", o.name, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			// What comes before the unit is a look for what it is to change.
			if first := slices.Index(got, string(begin)) + 1; m.unit && first > 0 && (len(got) == first || got[first] != p.d.marks(cmp.Or(m.lock, lockSubject))) {
				t.Errorf("%s: the first statement of the unit is not its lock", o.name)
			}
			if o.err != nil || o.zero || o.same || !m.writes {
				p.requireUnchanged(t, o.name, was)
			}
		}
	})
}

// The attack: the caller's transaction rolls back after a failed ceremony, and the
// flow it consumed can be used again (replay, CWE-294).
func TestBoundHandle_RefusesDurableWrites(t *testing.T) {
	t.Parallel()
	eachMethod(t, func(m method) bool { return m.durable }, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		was := p.snapshot(t)
		tx, h := newBound(t, p, t.Context())
		bound := newStores(t, h)
		p.w.forget()
		result, err := m.call(t.Context(), bound, m.outcomes[0].arg(w))
		requireFault(t, "a durable write in a transaction", result, err)
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("it ran %q before it refused", ran)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		p.requireUnchanged(t, "the refused write", was)
		if result, err = m.call(t.Context(), s, m.outcomes[0].arg(w)); err != nil || isZero(result) {
			t.Errorf("the same call without a transaction = (%+v, %v), want it to work still", result, err)
		}
	})
}

// A duplicate or a not-found inside a caller's transaction is an answer: it takes
// back what the method wrote, the subject's row included, and nothing of the caller's. So
// does an answer that nothing applied.
func TestAtomic_BoundHandleRollsBackItsOwnWrites(t *testing.T) {
	t.Parallel()
	eachMethod(t, func(m method) bool { return m.unit && !m.durable }, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		for i, o := range m.outcomes {
			if o.err == nil && !o.zero && !o.same {
				continue
			}
			w := seed(t, s, byte(i))
			was := p.snapshot(t)
			tx, h := newBound(t, p, t.Context())
			mustExec(t, tx, p.d.marks(`INSERT INTO notes (id) VALUES (?)`), 2*i)
			if _, err := m.call(t.Context(), newStores(t, h), o.arg(w)); !errors.Is(err, o.err) {
				t.Errorf("%s in a transaction = %v, want %v", o.name, err, o.err)
			}
			mustExec(t, tx, p.d.marks(`INSERT INTO notes (id) VALUES (?)`), 2*i+1)
			if err := tx.Commit(); err != nil {
				t.Fatalf("%s: the caller's commit: %v", o.name, err)
			}
			p.requireUnchanged(t, o.name, was)
			if n := p.count(t, "notes WHERE id IN (?, ?)", 2*i, 2*i+1); n != 2 {
				t.Errorf("%s: %d of the caller's own two rows are kept", o.name, n)
			}
		}
	})
}

func TestBoundHandle_CommitsWithTheCaller(t *testing.T) {
	t.Parallel()
	eachMethod(t, func(m method) bool { return !m.durable }, func(t *testing.T, p *pool, m method) {
		s, o := newStores(t, p.handle(t)), m.outcomes[0]
		for i, commits := range []bool{false, true} {
			w := seed(t, s, byte(i))
			was := p.snapshot(t)
			tx, h := newBound(t, p, t.Context())
			if result, err := m.call(t.Context(), newStores(t, h), o.arg(w)); err != nil || result != nil && isZero(result) {
				t.Fatalf("in a transaction = (%+v, %v)", result, err)
			}
			end := tx.Rollback
			if commits {
				end = tx.Commit
			}
			if err := end(); err != nil {
				t.Fatal(err)
			}
			if changed := p.snapshot(t) != was; changed != (commits && m.writes) {
				t.Errorf("the caller commits: %v; the tables changed: %v", commits, changed)
			}
		}
	})
}

// PostgreSQL refuses two of these with an error of its own and SQLite stores them, so
// one rule for both comes before the statement (CWE-20, CWE-158).
func TestSubject_UnstorableRefused(t *testing.T) {
	t.Parallel()
	eachMethod(t, func(m method) bool { return m.subject }, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		p.w.forget()
		for name, subject := range map[string]string{
			"empty": "", "256 bytes": strings.Repeat("a", 256), "not UTF-8": "a\xff", "with a NUL": "a\x00b",
		} {
			for _, o := range m.outcomes {
				a := o.arg(w)
				a.subject = subject
				result, err := m.call(t.Context(), s, a)
				requireFault(t, name+", "+o.name, result, err)
			}
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("a refused subject ran %q", ran)
		}
		a := m.outcomes[0].arg(w)
		a.subject, a.id, a.handle = strings.Repeat("é", 127)+"a", []byte{9}, []byte{9}
		if _, err := m.call(t.Context(), s, a); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a subject of 255 bytes: %v, want it to reach the database", err)
		}
	})
}

// Against a zero now every record, an expired one included, has not expired, and a
// zero mark is no mark (CWE-613).
func TestZeroInstant_Refused(t *testing.T) {
	t.Parallel()
	eachMethod(t, func(m method) bool { return m.instant }, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		p.w.forget()
		for _, o := range m.outcomes {
			a := o.arg(w)
			a.at = time.Time{}
			if m.name == "CredentialStore.MarkCloneSuspected" { // its call adds a second
				a.at = a.at.Add(-time.Second)
			}
			result, err := m.call(t.Context(), s, a)
			requireFault(t, o.name, result, err)
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("a zero instant ran %q", ran)
		}
	})
}

// elsewhere are the exported calls that take a context and are no method of a store,
// each with tests of its own.
var elsewhere = []string{"Handle.Atomic", "Migrate", "SchemaVersion", "Sweep"}

// keyed are the methods whose text is an id or the key of a counter, and no subject.
var keyed = []string{
	"FlowStore.Put", "FlowStore.Take", "SessionStore.Get", "SessionStore.Touch", "SessionStore.SetAttrs", "ChallengeStore.Consume",
	"Counter.Hit", "Counter.Reset", "Counter.Peek", "Counter.Mark",
}

// storePackages are the directories exportedCalls reads: every package with a store.
var storePackages = []string{
	"../../sqlstore",
	"../../sqlstore/webauthnstore",
}

// exportedCalls reads from the source of the store packages the name of every exported
// function and method that takes a context: reflection sees no function, and only the
// stores it is given.
func exportedCalls(t *testing.T) []string {
	t.Helper()
	var names []string
	for _, dir := range storePackages {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, declared := range parsed.Decls {
				fn, ok := declared.(*ast.FuncDecl)
				if !ok || !fn.Name.IsExported() || len(fn.Type.Params.List) == 0 || types.ExprString(fn.Type.Params.List[0].Type) != "context.Context" {
					continue
				}
				name := fn.Name.Name
				if fn.Recv != nil {
					receiver := strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*")
					if !ast.IsExported(receiver) {
						continue
					}
					name = receiver + "." + name
				}
				names = append(names, name)
			}
		}
	}
	return names
}

// holds reports whether a value of the type holds a subject or an instant, at any depth.
func holds(in, instantType reflect.Type) (subject, instant bool) {
	switch {
	case in == instantType:
		return false, true
	case in.Kind() == reflect.Slice:
		return holds(in.Elem(), instantType)
	case in.Kind() != reflect.Struct:
		return false, false
	}
	_, subject = in.FieldByName("Subject")
	for f := range in.NumField() {
		inner, at := holds(in.Field(f).Type, instantType)
		subject, instant = subject || inner, instant || at
	}
	return subject, instant
}

// A later store, method or function must not be left out of the tables above.
func TestRefusals_EveryMethodIsListed(t *testing.T) {
	t.Parallel()
	listed := map[string]method{}
	for _, m := range methods {
		if _, twice := listed[m.name]; twice {
			t.Errorf("%s is listed twice", m.name)
		}
		listed[m.name] = m
	}
	exported := exportedCalls(t)
	for _, name := range exported {
		if _, ok := listed[name]; !ok && !slices.Contains(elsewhere, name) {
			t.Errorf("%s is in no table: list it in methods", name)
		}
	}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(listed)), elsewhere) {
		if !slices.Contains(exported, name) {
			t.Errorf("%s is listed and does not exist", name)
		}
	}
	contextType, instantType := reflect.TypeFor[context.Context](), reflect.TypeFor[time.Time]()
	all := reflect.TypeFor[stores]()
	for i := range all.NumField() {
		storeType := all.Field(i).Type
		for j := range storeType.NumMethod() {
			fn := storeType.Method(j)
			name := storeType.Elem().Name() + "." + fn.Name
			if fn.Type.NumIn() < 2 || fn.Type.In(1) != contextType {
				continue
			}
			m, ok := listed[name]
			if !ok {
				continue // reported above
			}
			instant, subject := false, false
			for k := 2; k < fn.Type.NumIn(); k++ {
				in := fn.Type.In(k)
				holdsSubject, holdsInstant := holds(in, instantType)
				instant = instant || holdsInstant
				subject = subject || holdsSubject || in == reflect.TypeFor[string]() && !slices.Contains(keyed, name)
			}
			if m.instant != instant || m.subject != subject {
				t.Errorf("%s is listed with instant %v and subject %v, and takes %v and %v", name, m.instant, m.subject, instant, subject)
			}
		}
	}
}

// Whatever fails in the middle of a method, it answers an error that is no answer of
// the store, leaves nothing half done, and spoils no connection. Only a rollback that
// fails keeps the answer: the connection is closed, and the unit is undone with it.
func TestFault_EveryEventInTurn(t *testing.T) {
	t.Parallel()
	eachMethod(t, every, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		n := byte(0)
		for _, o := range m.outcomes {
			for _, when := range []phase{before, after} {
				for nth := 1; ; nth++ {
					n++
					w := seed(t, s, n)
					was := p.snapshot(t)
					p.w.forget()
					p.w.failAt(nth, when)
					result, err := m.call(t.Context(), s, o.arg(w))
					p.w.unhook()
					events := slices.DeleteFunc(p.w.events(), func(e event) bool { return e.phase == after })
					if len(events) < nth {
						if nth == 1 || !errors.Is(err, o.err) {
							t.Errorf("%s: without a failure, after %d events: %v", o.name, len(events), err)
						}
						break
					}
					failed := events[nth-1]
					what := fmt.Sprintf("%s: a failure %s event %d, %s,", o.name, when, nth, describe(failed))
					if failed.kind == rollback {
						if !errors.Is(err, o.err) || isZero(result) == o.same {
							t.Errorf("%s = (%+v, %v), want the zero value and %v", what, result, err, o.err)
						}
					} else {
						requireFault(t, what, result, err)
					}
					if committed := when == after && (failed.kind == commit || !m.unit); !committed || o.err != nil || o.zero || o.same {
						p.requireUnchanged(t, what, was)
					}
					requireClean(t, p, int(n))
				}
			}
		}
	})
}

func TestFault_ClosedDatabase(t *testing.T) {
	t.Parallel()
	eachMethod(t, every, func(t *testing.T, p *pool, m method) {
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		for _, o := range m.outcomes {
			result, err := m.call(t.Context(), s, o.arg(w))
			requireFault(t, o.name, result, err)
		}
	})
}
