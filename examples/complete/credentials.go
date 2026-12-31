package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// holdings is what a subject holds at one instant: the credential state the library
// judges, and beside it what this application decides on.
type holdings struct {
	user   user
	state  amr.CredentialState
	keys   []webauthn.Credential
	links  []link           // the identities at a provider
	code   *totp.Record     // the authenticator, nil for none
	sheet  *recovery.Status // the recovery sheet, nil for none
	marker []byte           // the id of a carried factor nothing can verify, nil for none
}

// CredentialState is the session.CredentialReader. Everything the library decides about a
// session rests on it: it reads the writer, at one instant, and an error is an error and
// never "holds nothing".
func (a *app) CredentialState(ctx context.Context, subject string) (amr.CredentialState, error) {
	h, err := a.holdingsOf(ctx, subject)
	return h.state, err
}

// holdingsOf reads one snapshot. On SQLite a read transaction is one. PostgreSQL also
// needs the isolation level: its default, READ COMMITTED, takes a new snapshot for every
// statement.
func (a *app) holdingsOf(ctx context.Context, subject string) (holdings, error) {
	opts := &sql.TxOptions{ReadOnly: true}
	if a.onPostgres() {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := a.db.BeginTx(ctx, opts)
	if err != nil {
		return holdings{}, err
	}
	defer tx.Rollback() //nolint:errcheck // it read
	return a.holdingsIn(ctx, tx, subject)
}

// holdingsIn reads inside the caller's transaction. Beside an error the state is
// incomplete, which refuses everything.
func (a *app) holdingsIn(ctx context.Context, tx *sql.Tx, subject string) (holdings, error) {
	var none holdings
	st, err := a.storesOn(tx)
	if err != nil {
		return none, err
	}
	var h holdings
	h.user, err = userByID(ctx, tx, subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		h.user = user{Epoch: 1} // holds nothing; a zero epoch would be a fault, and tell the address apart
	case err != nil:
		return none, err
	}
	if h.keys, err = st.passkeys.List(ctx, subject, a.rp.ID()); err != nil {
		return none, err
	}
	if h.links, err = linksOf(ctx, tx, subject); err != nil {
		return none, err
	}
	ids := make([][]byte, len(h.links))
	for i := range h.links {
		ids[i] = []byte(h.links[i].ID)
	}
	var codes []totp.Record
	switch r, currentErr := st.totp.Current(ctx, subject); {
	case currentErr == nil:
		codes = []totp.Record{r}
		h.code = &r
	case !errors.Is(currentErr, store.ErrNotFound):
		return none, currentErr
	}
	var sheets []recovery.Status
	switch s, statusErr := st.recovery.Status(ctx, subject); {
	case statusErr == nil:
		sheets = []recovery.Status{s}
		h.sheet = &s
	case !errors.Is(statusErr, store.ErrNotFound):
		return none, statusErr
	}
	known := amr.NoneHeld()
	if h.user.Encoded != "" {
		known = amr.Held(amr.PasswordVersion(h.user.Version))
	}
	second := totp.FingerprintInputs(codes...)
	if id := h.user.unconverted(); id != nil && second.Answered() && !second.Any() {
		// Held and unable to prove: the floor stays where the other system had it. Answered
		// as "none", the password alone would sign in and could enroll a factor of its own.
		h.marker = id
		second = amr.Held(id).Suspend(id)
	}
	h.state = amr.CredentialState{
		Epoch:     h.user.Epoch,
		Password:  known,
		Passkeys:  webauthn.FingerprintInputs(h.keys),
		TOTP:      second,
		Recovery:  recovery.FingerprintInputs(sheets...),
		Federated: amr.Held(ids...),
		Other:     amr.NotOffered(),
	}
	return h, nil
}

// secondFactor reports whether a sign-in needs two factors. A recovery sheet alone does
// not make it so.
func (h *holdings) secondFactor() bool { return h.state.Floor() != amr.AnyFactor }

func usable(c *webauthn.Credential) bool {
	return c.Confirmation == webauthn.Confirmed && c.CloneSuspectedAt.IsZero()
}

func (h *holdings) usableKey() bool {
	return slices.ContainsFunc(h.keys, func(c webauthn.Credential) bool { return usable(&c) })
}

// verifyingKey reports a passkey whose assertion alone is two factors.
func (h *holdings) verifyingKey() bool {
	return slices.ContainsFunc(h.keys, func(c webauthn.Credential) bool { return usable(&c) && c.UVInitialized })
}

// otherWayIn reports whether something can begin a sign-in besides the passkey or the link with
// that id: the password, another passkey that verifies its user, or another linked identity.
// Without one a removal would shut the owner out.
func (h *holdings) otherWayIn(id []byte) bool {
	return h.user.Encoded != "" ||
		slices.ContainsFunc(h.keys, func(c webauthn.Credential) bool {
			return !slices.Equal(c.ID, id) && usable(&c) && c.UVInitialized
		}) ||
		slices.ContainsFunc(h.links, func(l link) bool { return l.ID != string(id) })
}

func (h *holdings) enabledCode() bool { return h.code != nil && h.code.State == totp.Enabled }

// provable reports whether anything can stand as the second factor of this subject now.
func (h *holdings) provable() bool {
	return h.usableKey() || h.enabledCode() || h.sheet != nil && h.sheet.Remaining > 0
}

// Admit is the session.Admitter: the account check, asked twice at every mint and at
// every re-authentication, and never per request. An account that is blocked therefore has
// its sessions revoked as well.
//
// A provider stands in for a second factor only for a session that was minted so. The library
// keeps that on the session and hands it back here. The setting is read again all the same.
func (a *app) Admit(ctx context.Context, r session.AdmitRequest) (session.Admission, error) {
	return a.admit(ctx, r, r.FederatedStandIn)
}

func (a *app) admit(ctx context.Context, r session.AdmitRequest, decided bool) (session.Admission, error) {
	u, err := userByID(ctx, a.db, r.Subject)
	if errors.Is(err, store.ErrNotFound) {
		return session.Admission{Code: codeGone}, nil
	}
	if err != nil {
		return session.Admission{}, err
	}
	if code := u.refusedFor(); code != "" {
		return session.Admission{Code: code}, nil
	}
	yes := session.Admission{Verdict: session.VerdictAdmit}
	if decided {
		yes.FederatedStandsIn, err = a.standsIn(ctx, r.Subject, r.Proofs)
		if err != nil {
			return session.Admission{}, err
		}
	}
	return yes, nil
}

// The refusals of an account that has proved its credential.
const (
	codeGone       = "gone"
	codeDisabled   = "disabled"
	codeUnverified = "unverified"
)

// refusedFor is why the account may not sign in, "" when it may.
func (u *user) refusedFor() string {
	switch {
	case u.Disabled != active:
		return codeDisabled
	case !u.Verified:
		return codeUnverified
	default:
		return ""
	}
}
