package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// maxKeys caps the passkeys of an account: every ceremony loads all of them.
const maxKeys = 20

const textMailbox = "Open the link that was mailed to you, in this browser."

// outcome answers a change of the account.
type outcome struct {
	Done        bool     `json:"done"`
	Codes       []string `json:"recovery_codes,omitempty"` // shown once
	SignInAgain bool     `json:"sign_in_again,omitempty"`  // the session could not go on
	Confirm     *begun   `json:"confirm,omitempty"`        // options of the assertion that keeps the session
}

// enrolled answers the start of an enrolment.
type enrolled struct {
	Authenticator *newCode `json:"authenticator,omitempty"`
	Passkey       *begun   `json:"passkey,omitempty"`
}

type newCode struct {
	Shown     string    `json:"secret"` // for a person to type; shown once
	URI       string    `json:"uri"`
	ExpiresAt time.Time `json:"expires_at"`
}

type stepUpBody struct {
	Proofs proofs `json:"proofs"`
}

// --- what the account holds

type keyView struct {
	ID        string     `json:"id"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
	Synced    bool       `json:"synced"`
	Marked    bool       `json:"marked"`         // may have been copied
	Confirm   bool       `json:"needs_confirm"`  // saved by the browser; signs nobody in yet
	Second    bool       `json:"after_password"` // signs in only after the password, until used once
}

type linkView struct {
	ID        string    `json:"id"`
	Provider  string    `json:"provider"`
	CreatedAt time.Time `json:"created_at"`
}

type accountView struct {
	Address       string       `json:"address"`
	Methods       []amr.Method `json:"methods"`
	AuthTime      time.Time    `json:"auth_time"`
	Password      bool         `json:"password"`
	Authenticator string       `json:"authenticator"` // "", "enabled" or "disabled"
	Unverifiable  bool         `json:"unverifiable"`  // a second factor from another system that nothing can check
	Passkeys      []keyView    `json:"passkeys"`
	Identities    []linkView   `json:"identities"` // at a provider
	CodesLeft     *int         `json:"codes_left,omitempty"`
	Review        bool         `json:"review"`        // after a reset: look at everything above
	OfferUpgrade  bool         `json:"offer_upgrade"` // the browser may save a passkey by itself
}

func keyID(c *webauthn.Credential) string { return base64.RawURLEncoding.EncodeToString(c.ID) }

// me shows what signs in to the account. A disabled authenticator is read from the store and
// not remembered from an event, which may have been lost.
func (a *app) me(w http.ResponseWriter, r *http.Request) {
	s, _ := httpmw.SessionFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), a.cfg.Limits.Request)
	defer cancel()
	h, err := a.holdingsOf(ctx, s.Subject)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	v := accountView{
		Address: h.user.Address, Methods: s.Methods, AuthTime: s.AuthTime, Password: h.user.Encoded != "",
		Unverifiable: h.marker != nil, Passkeys: []keyView{}, Identities: []linkView{}, Review: h.user.Review,
		OfferUpgrade: a.upgradable(&s, &h, a.now()) == nil,
	}
	if h.code != nil {
		v.Authenticator = "enabled"
		if h.code.State == totp.Disabled {
			v.Authenticator = "disabled"
		}
	}
	if h.sheet != nil {
		v.CodesLeft = &h.sheet.Remaining
	}
	for i := range h.keys {
		c := &h.keys[i]
		k := keyView{
			ID: keyID(c), CreatedAt: c.CreatedAt, Synced: c.BackupState, Marked: !c.CloneSuspectedAt.IsZero(),
			Confirm: c.Confirmation == webauthn.Unconfirmed, Second: usable(c) && !c.UVInitialized,
		}
		if !c.LastUsedAt.IsZero() {
			k.LastUsed = &c.LastUsedAt
		}
		v.Passkeys = append(v.Passkeys, k)
	}
	for _, l := range h.links {
		v.Identities = append(v.Identities, linkView{ID: l.ID, Provider: l.Provider, CreatedAt: l.CreatedAt})
	}
	slices.SortFunc(v.Passkeys, func(x, y keyView) int { return x.CreatedAt.Compare(y.CreatedAt) })
	a.answer(w, r, http.StatusOK, v)
}

// reviewed takes the notice down that a reset put up. It changes nothing that signs in. Only
// a session that has proved the password may: the reset gave the new one to the owner. A passkey planted before the reset still signs in, and would otherwise dismiss
// the notice that points at it.
func (a *app) reviewed(ctx context.Context, q *request[struct{}]) (any, error) {
	if !slices.Contains(q.session.Methods, amr.PWD) {
		return nil, refuse(http.StatusForbidden, "password_first", "Sign in with your new password to end this notice.")
	}
	if _, err := changed(ctx, a.db, `UPDATE users SET review = 0 WHERE id = $1`, q.session.Subject); err != nil {
		return nil, err
	}
	return done{Done: true}, nil
}

// --- the mailbox proof

// mailboxProof mails the link that begins what b names, on an account without a second factor:
// a first one, or a linked identity. The step-up alone never does. Somebody who knows only the
// password would plant what a reset does not remove, and sign in with it, or lock the owner out.
func (a *app) mailboxProof(ctx context.Context, s *session.Session, b binding) (any, error) {
	u, err := userByID(ctx, a.db, s.Subject)
	if err != nil {
		return nil, err
	}
	b.Family = s.Family
	err = a.enqueue(ctx, a.db, letter{Kind: mailFactor, Address: u.Address, Subject: u.ID, Send: true},
		facts{Binding: b})
	if err != nil {
		return nil, err
	}
	return accepted{Mailed: true, Text: textMailbox}, nil
}

type mailboxBody struct {
	Link   string `json:"link"`
	Action string `json:"action"`
}

// redeemMailboxProof begins the enrolment or the linking that the link names: in the session
// that asked, on the credentials it was asked on. The link is no factor and enters no session.
func (a *app) redeemMailboxProof(ctx context.Context, q *request[mailboxBody]) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "link", textBadLink) }
	u, b, err := a.grantOf(ctx, a.factors, q.in.Link)
	if err != nil {
		return refused(err)
	}
	if u.ID != q.session.Subject || b.Family != q.session.Family || b.Action != q.in.Action || b.Epoch != u.Epoch {
		return refused(token.ErrInvalidToken)
	}
	consume := func(ctx context.Context, un *unit) error {
		if un.before.user.Address != u.Address {
			return token.ErrInvalidToken
		}
		_, consumeErr := a.factors.Consume(ctx, un.st.tokens, keyring.NewSecret(q.in.Link), un.now)
		return consumeErr
	}
	var out any
	switch b.Action {
	case actionAddCode:
		out, err = a.beginCode(ctx, &q.session, b.Epoch, consume)
	case actionAddKey, actionAddSecurityKey:
		out, err = a.beginKey(ctx, &q.session, b.Epoch, b.Action, false, consume)
	case actionNewSheet:
		out, err = a.replaceSheet(ctx, q.w, q.r, &q.session, b.Epoch, kept{}, consume)
	case actionLink:
		out, err = a.beginProvenLink(ctx, q.w, &q.session, &b, consume)
	default:
		return nil, errBinding
	}
	if err != nil {
		return refused(err)
	}
	return out, nil
}

// first is what a transaction does before anything else, nil for nothing.
type first func(ctx context.Context, u *unit) error

func (f first) run(ctx context.Context, u *unit) error {
	if f == nil {
		return nil
	}
	return f(ctx, u)
}

// --- the authenticator

func (a *app) enrolCode(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionAddCode, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	if !p.factor {
		return a.mailboxProof(ctx, &q.session, binding{Action: actionAddCode, Epoch: p.epoch})
	}
	out, err := a.beginCode(ctx, &q.session, p.epoch, nil)
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return out, nil
}

// beginCode writes a pending authenticator and the epoch it was allowed at. Pending is not
// held: nothing about the account changes until a code confirms it.
func (a *app) beginCode(ctx context.Context, s *session.Session, epoch uint64, before first) (any, error) {
	var e totp.Enrolment
	err := a.locked(ctx, s.Subject, epoch, func(ctx context.Context, u *unit) error {
		if err := before.run(ctx, u); err != nil {
			return err
		}
		var err error
		if e, err = a.totps.Enrol(ctx, u.st.totp, s.Subject, u.before.user.Address, u.now); err != nil {
			return err
		}
		return putOpening(ctx, u.tx, &opening{
			ID: e.ID, Subject: s.Subject, Family: s.Family, Action: actionAddCode, Epoch: epoch, ExpiresAt: e.ExpiresAt,
		})
	})
	if err != nil {
		return nil, err
	}
	return enrolled{Authenticator: &newCode{Shown: e.Secret.Reveal(), URI: e.URI.Reveal(), ExpiresAt: e.ExpiresAt}}, nil
}

type confirmCodeBody struct {
	Code string `json:"code"`
}

const textConfirmCode = "That code is not right. Try the next one, or start again."

// confirmCode turns the pending authenticator on. The transaction is conditional on the
// epoch recorded when the enrolment began and not on one read here: a reset in between
// refuses it. A wrong code commits its count and nothing else.
func (a *app) confirmCode(ctx context.Context, q *request[confirmCodeBody]) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "code", textConfirmCode) }
	pending, err := a.unbound.totp.Pending(ctx, q.session.Subject, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return refused(totp.ErrInvalidCode)
	}
	if err != nil {
		return nil, err
	}
	o, err := getOpening(ctx, a.db, pending.ID, q.session.Subject, a.now())
	if errors.Is(err, store.ErrNotFound) || err == nil && o.Family != q.session.Family {
		return refused(totp.ErrInvalidCode)
	}
	if err != nil {
		return nil, err
	}
	var v totp.Verified
	var out outcome
	err = a.change(ctx, q.session.Subject, o.Epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		var txErr error
		v, txErr = a.totps.Confirm(ctx, u.st.totp, q.session.Subject, q.in.Code, u.now)
		if errors.Is(txErr, totp.ErrInvalidCode) || errors.Is(txErr, totp.ErrLocked) {
			return keepCount(txErr)
		}
		if txErr != nil {
			return txErr
		}
		// The factor the other system left is replaced. Left in place, it would come back when
		// this one is removed, and nothing could prove it.
		txErr = consumeCarried(ctx, u.tx, &u.before.user)
		if txErr != nil {
			return txErr
		}
		if out.Codes, _, txErr = u.addedSheet(ctx); txErr != nil {
			return txErr
		}
		txErr = dropOpening(ctx, u.tx, o.ID)
		if txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeAuthenticator)
	})
	if err != nil {
		return refused(err)
	}
	// The code proves the new authenticator and nothing that was held before: AuthTime stays.
	out.Done = true
	out.SignInAgain = !a.reauthenticate(ctx, q.w, q.r, q.session, kept{proven: provenBy(v.Proof, v.Method)})
	return out, nil
}

func (a *app) removeCode(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionRemoveCode, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		if u.before.code == nil {
			return refuse(http.StatusNotFound, "none", "This account has no authenticator app.")
		}
		if txErr := a.totps.Remove(ctx, u.st.totp, q.session.Subject, u.now); txErr != nil {
			return txErr
		}
		if txErr := u.factorRemoved(ctx, u.before.enabledCode()); txErr != nil {
			return txErr
		}
		if txErr := u.discardChallenges(ctx); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeCodeRemoved)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, p.kept())}, nil
}

// --- recovery codes

func (a *app) generateSheet(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionNewSheet, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	if !p.factor {
		return a.mailboxProof(ctx, &q.session, binding{Action: actionNewSheet, Epoch: p.epoch})
	}
	out, err := a.replaceSheet(ctx, q.w, q.r, &q.session, p.epoch, p.kept(), nil)
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return out, nil
}

// replaceSheet makes the new codes. A session that rests on a code of the old sheet may not
// reach two factors without it: it is shown the codes and ends.
func (a *app) replaceSheet(ctx context.Context, w http.ResponseWriter, r *http.Request, s *session.Session, epoch uint64, k kept, before first) (any, error) {
	var out outcome
	var was holdings
	var added []amr.Proof
	err := a.change(ctx, s.Subject, epoch, s.Family, func(ctx context.Context, u *unit) error {
		was = u.before
		if txErr := before.run(ctx, u); txErr != nil {
			return txErr
		}
		var txErr error
		if out.Codes, added, txErr = u.newSheet(ctx); txErr != nil {
			return txErr
		}
		txErr = u.discardChallenges(ctx)
		if txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeSheetAdded)
	})
	if err != nil {
		return nil, err
	}
	out.Done = true
	if len(k.proven) == 0 {
		// The mailbox proof verified no credential, so the session goes on as it was. One whose
		// account had an earlier sheet does not: more has changed than what was added.
		out.SignInAgain = !a.restamp(ctx, w, r, *s, &was, added)
	} else {
		out.SignInAgain = !a.reauthenticate(ctx, w, r, *s, k)
	}
	return out, nil
}

func (a *app) removeSheet(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionRemoveSheet, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		if u.before.sheet == nil {
			return refuse(http.StatusNotFound, "none", "This account has no recovery codes.")
		}
		if txErr := a.codes.Remove(ctx, u.st.recovery, q.session.Subject, u.now); txErr != nil {
			return txErr
		}
		if txErr := u.discardChallenges(ctx); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeSheetRemoved)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, p.kept())}, nil
}

// --- passkeys

// The purposes of a ceremony name the session it was begun in, so another session of the
// same account cannot finish it.
func purposeAdd(s *session.Session) string { return "add-passkey:" + s.Family }
func purposeConfirm(family string) string  { return "confirm-passkey:" + family }
func purposeConfirmSaved(family, key string) string {
	return "confirm-conditional:" + family + ":" + key
}

type addKeyBody struct {
	SecurityKey bool   `json:"security_key"`
	Proofs      proofs `json:"proofs"`
}

func (a *app) addKeyBegin(ctx context.Context, q *request[addKeyBody]) (any, error) {
	action := actionAddKey
	if q.in.SecurityKey {
		action = actionAddSecurityKey
	}
	p, err := a.stepUp(ctx, &q.session, action, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	if !p.factor {
		return a.mailboxProof(ctx, &q.session, binding{Action: action, Epoch: p.epoch})
	}
	out, err := a.beginKey(ctx, &q.session, p.epoch, action, false, nil)
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return out, nil
}

// beginKey writes the flow in the transaction of its opening, unlike every flow of a sign-in:
// neither may exist without the other, and nothing is granted when both are rolled back.
func (a *app) beginKey(ctx context.Context, s *session.Session, epoch uint64, action string, saved bool, before first) (any, error) {
	kind := webauthn.Passkey
	if action == actionAddSecurityKey {
		kind = webauthn.SecurityKey
	}
	var b webauthn.Begun
	err := a.locked(ctx, s.Subject, epoch, func(ctx context.Context, u *unit) error {
		if err := before.run(ctx, u); err != nil {
			return err
		}
		if len(u.before.keys) >= maxKeys {
			return refuse(http.StatusConflict, "too_many_passkeys", "Remove a passkey first.")
		}
		var err error
		b, err = a.rp.BeginRegistration(ctx, u.st.flows, u.st.passkeys, u.st.handles,
			webauthn.Subject{ID: s.Subject, Name: u.before.user.Address, DisplayName: u.before.user.Address},
			webauthn.RegistrationOptions{Kind: kind, Purpose: purposeAdd(s), Conditional: saved})
		if err != nil {
			return err
		}
		return putOpening(ctx, u.tx, &opening{
			ID: b.FlowID, Subject: s.Subject, Family: s.Family, Action: action, Epoch: epoch, ExpiresAt: u.now.Add(ttlCeremony),
		})
	})
	if err != nil {
		return nil, err
	}
	out := begunOf(b)
	return enrolled{Passkey: &out}, nil
}

const (
	textAddKey     = "The passkey was not added. Start again."
	textConfirmKey = "The passkey was not confirmed. Sign in again and use it after your password."
)

// addKeyFinish stores the new passkey. Nothing shows yet that the authenticator kept the
// key: a registration carries no signature by it. So the session does not gain a method, and
// one that the raised floor would end asserts the key first.
func (a *app) addKeyFinish(ctx context.Context, q *request[keyFinishBody]) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "passkey", textAddKey) }
	s := &q.session
	if !store.ValidFlowID(q.in.FlowID) {
		return refused(webauthn.ErrInvalidCredentials)
	}
	taken := store.TakeFirst(ctx, a.unbound.flows, q.in.FlowID, webauthn.KindRegistration, a.now())
	o, err := getOpening(ctx, a.db, q.in.FlowID, s.Subject, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return refused(webauthn.ErrInvalidCredentials)
	}
	if err != nil {
		return nil, err
	}
	var c webauthn.Credential
	var was holdings
	var out outcome
	var added []amr.Proof
	err = a.change(ctx, s.Subject, o.Epoch, s.Family, func(ctx context.Context, u *unit) error {
		was = u.before
		var txErr error
		// The purpose is built from the session of this request, and it alone refuses a ceremony
		// that another session of the account began.
		c, txErr = a.rp.FinishRegistration(ctx, taken, u.st.passkeys,
			webauthn.Expect{FlowID: q.in.FlowID, Purpose: purposeAdd(s), Subject: s.Subject}, q.in.Response)
		if errors.Is(txErr, store.ErrDuplicate) {
			return &refusal{status: http.StatusConflict, code: "duplicate", text: "This passkey is in use already.", cause: txErr}
		}
		if txErr != nil {
			return txErr
		}
		added = []amr.Proof{webauthn.ProofOf(c)}
		if c.Confirmation == webauthn.Confirmed {
			txErr = consumeCarried(ctx, u.tx, &u.before.user)
			if txErr != nil {
				return txErr
			}
			codes, sheet, sheetErr := u.addedSheet(ctx)
			if sheetErr != nil {
				return sheetErr
			}
			out.Codes = codes
			added = append(added, sheet...)
		}
		txErr = dropOpening(ctx, u.tx, o.ID)
		if txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeKeyAdded)
	})
	if err != nil {
		return refused(err)
	}
	// From here on every answer is one of success and carries the codes: they are in no
	// database, and no later request makes the same ones.
	out.Done = true
	if was.secondFactor() {
		out.SignInAgain = !a.restamp(ctx, q.w, q.r, *s, &was, added)
		return out, nil
	}
	if out.Confirm, err = a.beginConfirm(ctx, q.r, s, &was, added, c.ID); err != nil {
		if !errors.Is(err, session.ErrRefused) {
			a.log.Error("the confirmation of a passkey could not begin", "error", err)
		}
		detached, cancel := a.detached(ctx)
		defer cancel()
		a.end(detached, q.w, q.r, s)
		out.SignInAgain = true
	}
	return out, nil
}

// confirmation is what the confirming request needs. It is kept in a flow of the
// application under a name made from the cookie, so no other session finds it, and it is
// good once.
type confirmation struct {
	Subject    string         `json:"subject"`
	Family     string         `json:"family"`
	FlowID     string         `json:"flow_id"`
	Credential []byte         `json:"credential"`
	Ticket     keyring.Sealed `json:"ticket"`
}

const kindConfirmation = "complete.confirm-passkey"

func confirmationID(cookie keyring.Secret) string {
	return store.AppFlowID("confirm-passkey." + base64.RawURLEncoding.EncodeToString(digestOf(cookie.Reveal())))
}

// beginConfirm seals what keeps the session whose account has just gained its first passkey,
// and begins the assertion that proves the key.
func (a *app) beginConfirm(ctx context.Context, r *http.Request, s *session.Session, was *holdings, added []amr.Proof, credential []byte) (*begun, error) {
	ctx, cancel := a.detached(ctx)
	defer cancel()
	cookie, ok := a.cookie.Read(r)
	if !ok {
		return nil, errors.New("the session of this request has no cookie")
	}
	ticket, err := a.sessions.ConfirmTicket(ctx, a.sessionStore, a, session.RestampRequest{
		Family: s.Family, Subject: s.Subject, Before: was.state, Added: added,
	}, a.now())
	if err != nil {
		return nil, err
	}
	b, err := a.rp.BeginSecondFactor(ctx, a.unbound.flows, a.unbound.passkeys, a.unbound.handles, s.Subject,
		webauthn.SecondFactorOptions{Purpose: purposeConfirm(s.Family)})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(confirmation{Subject: s.Subject, Family: s.Family, FlowID: b.FlowID, Credential: credential, Ticket: ticket})
	if err != nil {
		return nil, err
	}
	now := a.now()
	err = a.unbound.flows.Put(ctx, confirmationID(cookie), store.Flow{Kind: kindConfirmation, Payload: raw, ExpiresAt: now.Add(ttlCeremony)}, now)
	if err != nil {
		return nil, err
	}
	out := begunOf(b)
	return &out, nil
}

type assertionBody struct {
	Response json.RawMessage `json:"response"`
}

// confirmKey keeps the session across its account's first passkey. It stands outside the
// session middleware, which would refuse the stamp that the new passkey made stale: the
// cookie and the ticket are its proof. AuthTime stays, since the key was not held before.
func (a *app) confirmKey(ctx context.Context, q *request[assertionBody]) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "passkey", textConfirmKey) }
	cookie, ok := a.cookie.Read(q.r)
	if !ok {
		return refused(webauthn.ErrInvalidCredentials)
	}
	flow, err := a.unbound.flows.Take(ctx, confirmationID(cookie), kindConfirmation, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return refused(webauthn.ErrInvalidCredentials)
	}
	if err != nil {
		return nil, err
	}
	var c confirmation
	err = json.Unmarshal(flow.Payload, &c)
	if err != nil {
		return nil, err
	}
	v, err := a.secondFactor(ctx, webauthn.Expect{FlowID: c.FlowID, Purpose: purposeConfirm(c.Family), Subject: c.Subject}, q.in.Response)
	if err == nil && !slices.Equal(v.CredentialID, c.Credential) {
		err = webauthn.ErrInvalidCredentials
	}
	if err != nil {
		return refused(err)
	}
	now := a.now()
	issued, err := a.sessions.Reauthenticate(ctx, a.sessionStore, a, a, session.ReauthRequest{
		Family: c.Family, Subject: c.Subject, Methods: v.Methods, Proofs: []amr.Proof{v.Proof}, Token: cookie, Ticket: c.Ticket,
		UserVerified: verifiedNow(provenBy(v.Proof, v.Methods...)),
	}, now)
	if err != nil {
		return refused(err)
	}
	err = a.cookie.Set(q.w, q.r, issued.Token, issued.Session.ExpiresAt, now)
	if err != nil {
		return nil, err
	}
	return outcome{Done: true}, nil
}

type keyBody struct {
	Key    string `json:"key"`
	Proofs proofs `json:"proofs"`
}

// ofKey steps up for an action on one passkey of the account.
func (a *app) ofKey(ctx context.Context, q *request[keyBody], action string) (stepped, []byte, error) {
	id, err := base64.RawURLEncoding.Strict().DecodeString(q.in.Key)
	if err != nil || len(id) == 0 {
		return stepped{}, nil, noSuchKey()
	}
	p, err := a.stepUp(ctx, &q.session, actionFor(action, q.in.Key), &q.in.Proofs)
	return p, id, err
}

func noSuchKey() error {
	return refuse(http.StatusNotFound, "none", "This account has no such passkey.")
}

func (h *holdings) key(id []byte) *webauthn.Credential {
	i := slices.IndexFunc(h.keys, func(c webauthn.Credential) bool { return slices.Equal(c.ID, id) })
	if i < 0 {
		return nil
	}
	return &h.keys[i]
}

func (a *app) removeKey(ctx context.Context, q *request[keyBody]) (any, error) {
	p, id, err := a.ofKey(ctx, q, actionRemoveKey)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		c := u.before.key(id)
		if c == nil {
			return noSuchKey()
		}
		if txErr := u.st.passkeys.Delete(ctx, q.session.Subject, id); txErr != nil {
			return txErr
		}
		if usable(c) && !u.before.otherWayIn(id) {
			return onlyWayIn()
		}
		if txErr := u.factorRemoved(ctx, usable(c)); txErr != nil {
			return txErr
		}
		if txErr := u.discardChallenges(ctx); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeKeyRemoved)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, p.kept())}, nil
}

func onlyWayIn() error {
	return refuse(http.StatusConflict, "only_way_in", "This is the only way you can sign in. Add another one first.")
}

// clearMark puts a passkey back in use that was taken for a copy. Every session ends first,
// that of the request too, and the mark stays when they could not be ended: a session that
// the copy had opened would otherwise work again once the passkey does.
func (a *app) clearMark(ctx context.Context, q *request[keyBody]) (any, error) {
	p, id, err := a.ofKey(ctx, q, actionClearMark)
	if err != nil {
		return nil, err
	}
	err = a.revoked(a.sessions.RevokeSubject(ctx, a.sessionStore, q.session.Subject, "", a.now()))
	if err != nil {
		return nil, err
	}
	a.clear(q.w, q.r)
	err = a.change(ctx, q.session.Subject, p.epoch, "", func(ctx context.Context, u *unit) error {
		if c := u.before.key(id); c == nil || c.CloneSuspectedAt.IsZero() {
			return noSuchKey()
		}
		if txErr := u.st.passkeys.ClearCloneSuspected(ctx, q.session.Subject, id); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeKeyCleared)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: true}, nil
}

// --- a passkey the browser saves by itself

// upgradable says why the browser may not be asked to save a passkey, nil when it may. The
// create shows nobody anything, so it stands on a sign-in with two factors, made within the
// upgrade window. An account with a second factor that cannot prove gets no other one.
func (a *app) upgradable(s *session.Session, h *holdings, now time.Time) error {
	suspended := h.marker != nil || slices.ContainsFunc(h.keys, func(c webauthn.Credential) bool { return !usable(&c) })
	if !policy.Satisfies(s.Methods, amr.MultiFactor) || !amr.Fresh(s.AuthTime, a.cfg.Limits.UpgradeWindow, now) ||
		suspended || !h.usableKey() && !h.enabledCode() {
		return refuse(http.StatusForbidden, "not_offered", "This is not offered now.")
	}
	return nil
}

func (a *app) saveKeyBegin(ctx context.Context, q *request[struct{}]) (any, error) {
	err := a.hit(ctx, a.begins, q.session.Family) // as in stepUpKeyBegin
	if err != nil {
		return nil, err
	}
	h, err := a.holdingsOf(ctx, q.session.Subject)
	if err != nil {
		return nil, err
	}
	err = a.upgradable(&q.session, &h, a.now())
	if err != nil {
		return nil, err
	}
	out, err := a.beginKey(ctx, &q.session, h.state.Epoch, actionAddKey, true, nil)
	if err != nil {
		return nil, verdict(err, "passkey", textAddKey)
	}
	return out, nil
}

// confirmSavedBegin begins the assertion of the very passkey that is to be confirmed, behind
// a step-up. The passkey cannot serve as a proof of it: it is suspended.
func (a *app) confirmSavedBegin(ctx context.Context, q *request[keyBody]) (any, error) {
	p, id, err := a.ofKey(ctx, q, actionConfirmKey)
	if err != nil {
		return nil, err
	}
	h, err := a.holdingsOf(ctx, q.session.Subject)
	if err != nil {
		return nil, err
	}
	if c := h.key(id); c == nil || c.Confirmation != webauthn.Unconfirmed {
		return nil, noSuchKey()
	}
	b, err := a.rp.BeginSecondFactor(ctx, a.unbound.flows, a.unbound.passkeys, a.unbound.handles, q.session.Subject,
		webauthn.SecondFactorOptions{Purpose: purposeConfirmSaved(q.session.Family, q.in.Key)})
	if err != nil {
		return nil, verdict(err, "passkey", textAddKey)
	}
	err = putOpening(ctx, a.db, &opening{
		ID: b.FlowID, Subject: q.session.Subject, Family: q.session.Family, Action: actionFor(actionConfirmKey, q.in.Key),
		Epoch: p.epoch, ExpiresAt: a.now().Add(ttlCeremony),
	})
	if err != nil {
		return nil, err
	}
	return begunOf(b), nil
}

type confirmSavedBody struct {
	Key      string          `json:"key"`
	FlowID   string          `json:"flow_id"`
	Response json.RawMessage `json:"response"`
}

func (a *app) confirmSaved(ctx context.Context, q *request[confirmSavedBody]) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "passkey", textAddKey) }
	s := &q.session
	id, err := base64.RawURLEncoding.Strict().DecodeString(q.in.Key)
	if err != nil {
		return nil, noSuchKey()
	}
	if !store.ValidFlowID(q.in.FlowID) {
		return refused(webauthn.ErrInvalidCredentials)
	}
	o, err := getOpening(ctx, a.db, q.in.FlowID, s.Subject, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return refused(webauthn.ErrInvalidCredentials)
	}
	if err != nil {
		return nil, err
	}
	v, err := a.secondFactor(ctx, webauthn.Expect{
		FlowID: q.in.FlowID, Purpose: purposeConfirmSaved(s.Family, q.in.Key), Subject: s.Subject,
	}, q.in.Response)
	if err == nil && !slices.Equal(v.CredentialID, id) {
		err = webauthn.ErrInvalidCredentials
	}
	if err != nil {
		return refused(err)
	}
	err = a.change(ctx, s.Subject, o.Epoch, s.Family, func(ctx context.Context, u *unit) error {
		if txErr := u.st.passkeys.Confirm(ctx, s.Subject, id); txErr != nil {
			return txErr
		}
		if txErr := dropOpening(ctx, u.tx, o.ID); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeKeyConfirmed)
	})
	if err != nil {
		return refused(err)
	}
	// The assertion proves a key that could prove nothing before the change: AuthTime stays.
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, kept{proven: provenBy(v.Proof, v.Methods...)})}, nil
}

// --- the password

type passwordBody struct {
	Next   string `json:"next"`
	Proofs proofs `json:"proofs"`
}

// hashNew checks and hashes a password outside any transaction: the derivation takes tens
// of milliseconds, and nobody else could write meanwhile.
func (a *app) hashNew(ctx context.Context, h *holdings, typed string) (string, error) {
	least := minAlone
	if h.secondFactor() {
		least = minOneOfTwo
	}
	encoded, err := a.hashing.Hash(ctx, hash.NewPassword{Password: []byte(typed), MinRunes: least, Words: []string{h.user.Address}})
	if err != nil {
		return "", rejected(err)
	}
	return encoded, nil
}

// write is the part every write of a password shares: links and open challenges end, and
// the write is conditional on the version that was read before any proof.
func (u *unit) write(ctx context.Context, version uint64, encoded string) error {
	if err := u.invalidateLinks(ctx); err != nil {
		return err
	}
	ok, err := writePassword(ctx, u.tx, u.before.user.ID, u.before.user.Address, version, encoded)
	if err != nil {
		return err
	}
	if !ok {
		return errMoved
	}
	return u.discardChallenges(ctx)
}

func (a *app) setPassword(ctx context.Context, q *request[passwordBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionNewPhrase, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	h, err := a.holdingsOf(ctx, q.session.Subject)
	if err != nil {
		return nil, err
	}
	encoded, err := a.hashNew(ctx, &h, q.in.Next)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		if txErr := u.write(ctx, p.version, encoded); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeChanged)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	k := p.kept()
	// Who proved the old password has just typed the new one. Who proved a passkey alone goes
	// on with that.
	if knew(&q.session, p) {
		k.proven = append(k.proven, provenBy(amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(p.version + 1)}, amr.PWD)...)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, k)}, nil
}

func knew(s *session.Session, p stepped) bool {
	if slices.Contains(s.Methods, amr.PWD) {
		return true
	}
	for _, x := range p.proven {
		if slices.Contains(x.Methods, amr.PWD) {
			return true
		}
	}
	return false
}

func (a *app) removePassword(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionDropPhrase, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		if u.before.user.Encoded == "" {
			return refuse(http.StatusNotFound, "none", "This account has no password.")
		}
		without := u.before
		without.user.Encoded = ""
		if !without.otherWayIn(nil) {
			return onlyWayIn()
		}
		if txErr := u.write(ctx, p.version, ""); txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeRemoved)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, p.kept())}, nil
}

type resetBody struct {
	Link string `json:"link"`
	Next string `json:"next"`
}

// reset sets a password through a mailed link, the first one of an account that has none
// too, and marks the address, which the link has proved. It makes and removes no factor and
// signs nobody in.
func (a *app) reset(ctx context.Context, q *request[resetBody]) (any, error) {
	client, _, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	// Checked, not spent: garbage costs no key derivation, and a password that is refused
	// leaves the link good.
	u, _, err := a.grantOf(ctx, a.resets, q.in.Link)
	if err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	h, err := a.holdingsOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	encoded, err := a.hashNew(ctx, &h, q.in.Next)
	if err != nil {
		return nil, err
	}
	link := keyring.NewSecret(q.in.Link)
	if a.split() {
		// Where no transaction covers everything the link is spent first: a failure after it
		// leaves a dead link and the old password. The other order leaves a link that works
		// again.
		if _, err = a.resets.Consume(ctx, a.unbound.tokens, link, a.now()); err != nil {
			return nil, verdict(err, "link", textBadLink)
		}
	}
	err = a.change(ctx, u.ID, u.Epoch, "", func(ctx context.Context, un *unit) error {
		if un.before.user.Address != u.Address {
			return token.ErrInvalidToken
		}
		if !a.split() {
			if _, txErr := a.resets.Consume(ctx, un.st.tokens, link, un.now); txErr != nil {
				return txErr
			}
		}
		if txErr := un.write(ctx, u.Version, encoded); txErr != nil {
			return txErr
		}
		if txErr := one(changed(ctx, un.tx, `UPDATE users SET review = 1, verified = 1 WHERE id = $1`, u.ID)); txErr != nil {
			return txErr
		}
		return un.notify(ctx, noticeReset)
	})
	if err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	err = a.lift(ctx, &u, client)
	if err != nil {
		return nil, err
	}
	return done{Done: true}, nil
}
