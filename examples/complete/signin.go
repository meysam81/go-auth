package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

const (
	// For everybody, since only the owner of a new address may learn that it is not verified.
	textWrong      = "Wrong address or password. A new address is verified first: open the link that was mailed to it."
	textSecondStep = "That did not work. Try again, or sign in from the start."
	// For everybody too. No link is mailed to an address that is not verified, for an account
	// that is blocked, past the stop or over the budget of the letters.
	textCheckMail  = "There were many attempts to sign in to this account. If the password was right and the address is verified, a link may be on its way: open it in this browser."
	textKeyRefused = "This passkey cannot sign you in."
	textKeySecond  = "Sign in with your password first, then use this passkey."
)

type signInBody struct {
	Address string `json:"address"`
	Typed   string `json:"password"`
}

// signedIn answers every sign-in: with a session, or with the challenge of a second step.
type signedIn struct {
	SignedIn  bool   `json:"signed_in"`
	Challenge string `json:"challenge,omitempty"` // to send with the second proof
	CheckMail string `json:"check_mail,omitempty"`
	CodesLeft *int   `json:"codes_left,omitempty"`
	NewSheet  bool   `json:"new_sheet_advised,omitempty"`
	Longer    bool   `json:"longer_password_advised,omitempty"`
}

// tooShortAlone reports a password below the minimum of one that is the only factor. One that
// was chosen beside a second factor can be, and so can one of an older system. The length is
// known only while the password is in hand, so each sign-in looks (NIST SP 800-63B-4, 3.1.1.2).
func tooShortAlone(typed string) bool { return utf8.RuneCountInString(typed) < minAlone }

// signInWithPassword keeps the order that package attempt numbers.
func (a *app) signInWithPassword(ctx context.Context, q *request[signInBody]) (any, error) {
	// 1. The spelling the account is looked up by is the one that is counted. What is no
	// address has no account, and its answer tells nothing about anybody.
	address, ok := normalize(q.in.Address)
	if !ok {
		return nil, refuse(http.StatusUnauthorized, "wrong", textWrong)
	}
	// 2. No address of the client, no sign-in.
	client, _, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	// 3 and 4. The attempt is counted, and committed, before anything is looked up or compared.
	gate, err := a.guard.Begin(ctx, a.unbound.counters, a.unbound.counters, address, client, a.now())
	if err != nil {
		return nil, err
	}
	if gate.Decision == attempt.Blocked {
		return nil, tooMany(gate.RetryAt)
	}
	// 5. The same reads for an account and for none. The fingerprint comes before the
	// password, so a password that changes in between refuses the session.
	u, err := userByAddress(ctx, a.db, address)
	if errors.Is(err, store.ErrNotFound) {
		u, err = user{ID: unknownSubject}, nil
	}
	if err != nil {
		return nil, err
	}
	since, err := a.sessions.Fingerprint(ctx, a, u.ID)
	if err != nil {
		return nil, err
	}
	known, err := passwordOf(ctx, a.db, u.ID)
	if err != nil {
		return nil, err
	}
	// 6. A password the operator has ended is a mismatch from here on, in the answer and in
	// the counts: any other answer confirms it to whoever stole it.
	res, matched, err := a.compare(ctx, gate.Decision, []byte(q.in.Typed), &known)
	if err != nil {
		return nil, err
	}
	compared, short := a.now(), tooShortAlone(q.in.Typed)
	switch gate.Decision {
	case attempt.Proceed, attempt.Friction: // an application would ask for a CAPTCHA at Friction, before 6
	default:
		// 9. One answer for every password.
		return a.answerAtCeiling(ctx, q, gate.Decision, matched, letter{Address: address, Subject: u.ID}, binding{
			Version: known.Version, Since: since, Compared: compared.UTC(), Short: short,
		})
	}
	// 7. An account whose address is not verified is a mismatch too, in the answer and in the
	// counts, also when it is blocked. Its password may be one that a stranger chose at a sign-up a moment ago: any other
	// answer tells them that the address had no account before (CWE-204).
	if !matched || !u.Verified {
		err = a.guard.ChargeSources(ctx, a.unbound.counters, client, gate.Decision, matched, compared) // the log has the truth
		if err != nil {
			return nil, err
		}
		// The owner is told where it is safe, in the mailbox. The budget of this network is left
		// alone, as at a sign-up: a stranger could read from their own letters that it was spent.
		if matched {
			err = a.queueLink(ctx, mailVerify, address)
			if err != nil {
				return nil, err
			}
		}
		return nil, refuse(http.StatusUnauthorized, "wrong", textWrong)
	}
	// 8. Why an account is refused is told only to someone who has its password, and such an
	// account gets no success and no rehash.
	if code := u.refusedFor(); code != "" {
		return nil, refusedAccount(code)
	}
	err = a.guard.Succeeded(ctx, a.unbound.counters, address, client)
	if err != nil {
		return nil, err
	}
	if res.NeedsRehash {
		err = a.keepRehash(ctx, &known, []byte(q.in.Typed), res.NewEncoded)
		if err != nil {
			return nil, err
		}
	}
	return a.afterPassword(ctx, q.w, q.r, u.ID, known.Version, since, compared, short)
}

func refusedAccount(code string) error {
	if code == codeUnverified {
		return refuse(http.StatusForbidden, code, "Verify your address first: open the link that was mailed to you, or ask for a new one.")
	}
	return refuse(http.StatusForbidden, code, "This account is closed.")
}

// compare does the same work whatever the account: a dummy run where there is no password
// and where the budget no longer lets the stored one be compared.
func (a *app) compare(ctx context.Context, d attempt.Decision, typed []byte, u *user) (hash.Result, bool, error) {
	var res hash.Result
	var err error
	if u.Encoded == "" || d == attempt.Closed {
		err = a.hashing.Equalise(ctx, typed) //nolint:misspell // its name in package hash
	} else {
		res, err = a.hashing.Verify(ctx, typed, u.Encoded)
	}
	if errors.Is(err, hash.ErrMismatch) {
		return hash.Result{}, false, nil
	}
	if err != nil {
		return hash.Result{}, false, err
	}
	if u.Invalidated {
		return hash.Result{}, false, nil
	}
	return res, true, nil
}

// keepRehash fails closed. When its write found another string, the sign-in goes on only if
// the version is the one that was verified and the new string takes the same password: a
// reset that landed in between refuses it.
func (a *app) keepRehash(ctx context.Context, u *user, typed []byte, encoded string) error {
	kept, err := swapPassword(ctx, a.db, u.ID, u.Encoded, encoded)
	if err == nil && kept {
		return nil
	}
	again, readErr := userByID(ctx, a.db, u.ID)
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	if again.Version != u.Version || again.Invalidated {
		return verdict(errMoved, "", "")
	}
	if code := again.refusedFor(); code != "" {
		return refusedAccount(code)
	}
	if again.Encoded == u.Encoded {
		return nil
	}
	_, matched, err := a.compare(ctx, attempt.Proceed, typed, &again)
	if err == nil && !matched {
		return verdict(errMoved, "", "")
	}
	return err
}

// answerAtCeiling is the one answer past the ceiling: the same writes, status, body, headers
// and cookie for a right, a wrong and an unknown password. The row of the queue is flagged
// for a right one only, and the worker drops the others.
func (a *app) answerAtCeiling(ctx context.Context, q *request[signInBody], d attempt.Decision, matched bool, l letter, b binding) (any, error) {
	now := a.now()
	client, _, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	err = a.guard.ChargeSources(ctx, a.unbound.counters, client, d, matched, now)
	if err != nil {
		return nil, err
	}
	// The link works only in the browser that typed the password. Without that, whoever holds
	// the password has the owner mailed, and the owner's click signs them in.
	mark := rand.Text()
	b.Cookie = digestOf(mark)
	l.Kind, l.Send = mailStepUp, matched
	err = a.enqueue(ctx, a.db, l, facts{Binding: b})
	if err != nil {
		return nil, err
	}
	err = a.browserCookie.Set(q.w, q.r, keyring.NewSecret(mark), now.Add(ttlStepUp), now)
	if err != nil {
		return nil, err
	}
	return signedIn{CheckMail: textCheckMail}, nil
}

// signInWithLink redeems the mailed step-up. The password was proved when it was compared
// and not at the click, so the session is minted against what was read then.
func (a *app) signInWithLink(ctx context.Context, q *request[linkBody]) (any, error) {
	client, _, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	u, b, err := a.grantOf(ctx, a.stepUps, q.in.Link)
	if err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	// Another browser is refused like a bad link and does not spend it (CWE-352).
	mark, ok := a.browserCookie.Read(q.r)
	if !ok || subtle.ConstantTimeCompare(digestOf(mark.Reveal()), b.Cookie) != 1 {
		return nil, verdict(token.ErrInvalidToken, "link", textBadLink)
	}
	if _, err = a.stepUps.Consume(ctx, a.unbound.tokens, keyring.NewSecret(q.in.Link), a.now()); err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	present, err := userByID(ctx, a.db, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err != nil || present.Address != u.Address || present.Version != b.Version || present.Invalidated {
		return nil, verdict(token.ErrInvalidToken, "link", textBadLink)
	}
	if code := present.refusedFor(); code != "" {
		return nil, refusedAccount(code)
	}
	err = a.lift(ctx, &present, client)
	if err != nil {
		return nil, err
	}
	err = a.browserCookie.Clear(q.w, q.r)
	if err != nil {
		return nil, err
	}
	return a.afterPassword(ctx, q.w, q.r, present.ID, b.Version, b.Since, b.Compared, b.Short)
}

// afterPassword decides on the second factor and mints, or opens a challenge. A short password
// that signs in alone is told so, and still signs in: refused, it would lock the owner out.
func (a *app) afterPassword(ctx context.Context, w http.ResponseWriter, r *http.Request, subject string, version uint64, since amr.Fingerprint, compared time.Time, short bool) (any, error) {
	state, err := a.CredentialState(ctx, subject)
	if err != nil {
		return nil, err
	}
	methods, proof := []amr.Method{amr.PWD}, amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(version)}
	if !a.challenges.Satisfied(state, methods, []amr.Proof{proof}) {
		return a.startChallenge(ctx, challenge.StartRequest{
			Subject: subject, Class: challenge.SignIn, Since: since,
			Proven: []challenge.Proven{{Methods: methods, Proof: proof}},
		})
	}
	err = a.signIn(ctx, w, r, session.MintRequest{
		Subject: subject, Methods: methods, Proofs: []amr.Proof{proof}, Since: since, AuthTime: compared, Phase: session.PhaseSignIn,
	})
	if err != nil {
		return nil, verdict(err, "wrong", "Your account changed meanwhile. Sign in again.")
	}
	return signedIn{SignedIn: true, Longer: short}, nil
}

func (a *app) startChallenge(ctx context.Context, req challenge.StartRequest) (any, error) {
	h, err := a.challenges.Start(ctx, a.unbound.challenges, req, a.now())
	if err != nil {
		return nil, err
	}
	return signedIn{Challenge: h.Token.Reveal()}, nil
}

type codeBody struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

type factorBeginBody struct {
	Challenge string `json:"challenge"`
}

type factorFinishBody struct {
	Challenge string          `json:"challenge"`
	FlowID    string          `json:"flow_id"`
	Response  json.RawMessage `json:"response"`
}

// secondStep is the order of every second proof: spend the attempt, look whether the first
// proof still counts, verify, read the state again, complete, mint.
//
// The look comes before anything is written. Whoever holds the password from before a reset
// would otherwise count failures toward the owner's authenticator, or burn a recovery code.
func (a *app) secondStep(ctx context.Context, w http.ResponseWriter, r *http.Request, phase session.Phase, typed string,
	open func(context.Context, challenge.Store, keyring.Secret, challenge.Expect, time.Time) (challenge.Attempt, error),
	verify func(rec *challenge.Record) (challenge.Proven, error),
) error {
	st := a.unbound.challenges
	spent, err := open(ctx, st, keyring.NewSecret(typed), challenge.ExpectSignIn(), a.now())
	if err != nil {
		return err
	}
	rec := spent.Record()
	state, err := a.CredentialState(ctx, rec.Subject)
	if err != nil {
		return err
	}
	err = a.challenges.Recheck(ctx, st, state, spent, a.now())
	if err != nil {
		return err
	}
	proven, err := verify(&rec)
	if err != nil {
		return err
	}
	// Read after the proof: a credential that changed while it was checked refuses here.
	if state, err = a.CredentialState(ctx, rec.Subject); err != nil {
		return err
	}
	c, err := a.challenges.Complete(ctx, st, state, spent, &proven, a.now())
	if err != nil {
		return err
	}
	return a.signIn(ctx, w, r, session.MintRequest{
		Subject: c.Subject, Methods: c.Methods, Proofs: c.Proofs, Since: c.Since, AuthTime: a.now(), Phase: phase,
	})
}

func (a *app) secondStepCode(ctx context.Context, q *request[codeBody]) (any, error) {
	err := a.secondStep(ctx, q.w, q.r, session.PhaseSecondFactor, q.in.Challenge, a.challenges.Open, func(rec *challenge.Record) (challenge.Proven, error) {
		return a.verifyCode(ctx, rec.Subject, q.in.Code)
	})
	if err != nil {
		return nil, verdict(err, "second_step", textSecondStep)
	}
	return signedIn{SignedIn: true}, nil
}

// verifyCode checks a code of the authenticator. The count of a wrong one and the step of a
// right one are committed when it returns, whatever becomes of the request.
func (a *app) verifyCode(ctx context.Context, subject, code string) (challenge.Proven, error) {
	before, err := a.unbound.totp.Current(ctx, subject)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return challenge.Proven{}, err
	}
	v, err := a.totps.Verify(ctx, a.unbound.totp, subject, code, a.now())
	if errors.Is(err, totp.ErrLocked) && before.State == totp.Enabled {
		if tellErr := a.tellOfLock(ctx, subject); tellErr != nil {
			a.log.Error("the owner was not told that an authenticator is off", "error", tellErr)
		}
	}
	if err != nil {
		return challenge.Proven{}, err
	}
	return challenge.Proven{Methods: []amr.Method{v.Method}, Proof: v.Proof}, nil
}

// tellOfLock tells the owner that the authenticator is off: somebody knows the first factor.
// The settings page shows it too, for the case that this message is lost.
func (a *app) tellOfLock(ctx context.Context, subject string) error {
	u, err := userByID(ctx, a.db, subject)
	if err != nil {
		return err
	}
	return a.notify(ctx, a.db, &u, noticeCodeDisabled)
}

func (a *app) secondStepRecovery(ctx context.Context, q *request[codeBody]) (any, error) {
	var left int
	err := a.secondStep(ctx, q.w, q.r, session.PhaseRecovery, q.in.Challenge, a.challenges.OpenRecovery, func(rec *challenge.Record) (p challenge.Proven, err error) {
		p, left, err = a.spendRecoveryCode(ctx, rec.Subject, q.in.Code)
		return p, err
	})
	if err != nil {
		return nil, verdict(err, "second_step", textSecondStep)
	}
	return signedIn{SignedIn: true, CodesLeft: &left, NewSheet: true}, nil
}

// spendRecoveryCode checks the code, queues the notice to the owner and spends, so that no
// code is burned that the owner is not told of. The last two are one transaction: of two
// requests with one code the second is refused and takes its notice back.
func (a *app) spendRecoveryCode(ctx context.Context, subject, code string) (challenge.Proven, int, error) {
	if err := a.codes.Check(ctx, a.unbound.recovery, subject, code, a.now()); err != nil {
		return challenge.Proven{}, 0, err
	}
	u, err := userByID(ctx, a.db, subject)
	if err != nil {
		return challenge.Proven{}, 0, err
	}
	var p challenge.Proven
	var left int
	err = a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		if txErr := a.notify(ctx, tx, &u, noticeCodeUsed); txErr != nil {
			return txErr
		}
		v, txErr := a.codes.Spend(ctx, st.recovery, subject, code, a.now())
		if txErr != nil {
			return txErr
		}
		p, left = challenge.Proven{Methods: []amr.Method{v.Method}, Proof: v.Proof}, v.Remaining
		return nil
	})
	return p, left, err
}

type begun struct {
	FlowID    string          `json:"flow_id"`
	Options   json.RawMessage `json:"options"`
	Mediation string          `json:"mediation,omitempty"`
}

func begunOf(b webauthn.Begun) begun {
	return begun{FlowID: b.FlowID, Options: b.Options, Mediation: b.Mediation}
}

// secondStepKeyBegin names the challenge as the purpose of the ceremony, so the assertion
// proves this challenge and no other.
func (a *app) secondStepKeyBegin(ctx context.Context, q *request[factorBeginBody]) (any, error) {
	_, source, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	err = a.hit(ctx, a.begins, source) // each writes a flow, and Peek spends nothing
	if err != nil {
		return nil, err
	}
	rec, err := a.challenges.Peek(ctx, a.unbound.challenges, keyring.NewSecret(q.in.Challenge), challenge.ExpectSignIn(), a.now())
	if err != nil {
		return nil, verdict(err, "second_step", textSecondStep)
	}
	b, err := a.rp.BeginSecondFactor(ctx, a.unbound.flows, a.unbound.passkeys, a.unbound.handles, rec.Subject, webauthn.SecondFactorOptions{
		Purpose: rec.Binding(),
		// The password stands beside the key, so this assertion may establish that the key
		// verifies its user. On the word of anything less a stolen key would become two factors.
		TrustUserVerification: slices.Contains(rec.Methods, amr.PWD),
	})
	if err != nil {
		return nil, verdict(err, "second_step", "This account has no passkey to use here.")
	}
	return begunOf(b), nil
}

func (a *app) secondStepKeyFinish(ctx context.Context, q *request[factorFinishBody]) (any, error) {
	err := a.secondStep(ctx, q.w, q.r, session.PhaseSecondFactor, q.in.Challenge, a.challenges.Open, func(rec *challenge.Record) (challenge.Proven, error) {
		v, err := a.secondFactor(ctx, webauthn.Expect{FlowID: q.in.FlowID, Purpose: rec.Binding(), Subject: rec.Subject}, q.in.Response)
		return challenge.Proven{Methods: v.Methods, Proof: v.Proof}, err
	})
	if err != nil {
		return nil, verdict(err, "second_step", textSecondStep)
	}
	return signedIn{SignedIn: true}, nil
}

// secondFactor verifies an assertion of a subject that is known already.
func (a *app) secondFactor(ctx context.Context, e webauthn.Expect, response []byte) (webauthn.Verified, error) {
	return a.assertion(ctx, e.FlowID, webauthn.KindSecondFactor, func(ctx context.Context, flows store.FlowStore, st stores) (webauthn.Verified, error) {
		return a.rp.FinishSecondFactor(ctx, flows, st.passkeys, e, response)
	})
}

type keyBeginBody struct {
	Autofill bool `json:"autofill"`
}

type keyFinishBody struct {
	FlowID   string          `json:"flow_id"`
	Response json.RawMessage `json:"response"`
}

const purposeSignIn = "sign-in"

// signInKeyBegin is open to anybody and writes a flow, so it has a budget of its own.
func (a *app) signInKeyBegin(ctx context.Context, q *request[keyBeginBody]) (any, error) {
	_, source, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	err = a.hit(ctx, a.begins, source)
	if err != nil {
		return nil, err
	}
	b, err := a.rp.BeginPasskey(ctx, a.unbound.flows, webauthn.PasskeyOptions{Purpose: purposeSignIn, Conditional: q.in.Autofill})
	if err != nil {
		return nil, err
	}
	return begunOf(b), nil
}

// signInKeyFinish knows its subject only after the proof. The fingerprint is read then, and
// the mint closes the gap: it asks that the state it reads still holds the proved passkey.
func (a *app) signInKeyFinish(ctx context.Context, q *request[keyFinishBody]) (any, error) {
	v, err := a.assertion(ctx, q.in.FlowID, webauthn.KindPasskey, func(ctx context.Context, flows store.FlowStore, st stores) (webauthn.Verified, error) {
		return a.rp.FinishPasskey(ctx, flows, st.passkeys, st.handles, webauthn.Expect{FlowID: q.in.FlowID, Purpose: purposeSignIn}, q.in.Response)
	})
	if err != nil {
		return nil, a.keyVerdict(err, q.in.Response)
	}
	since, err := a.sessions.Fingerprint(ctx, a, v.Subject)
	if err != nil {
		return nil, err
	}
	err = a.signIn(ctx, q.w, q.r, session.MintRequest{
		Subject: v.Subject, Methods: v.Methods, Proofs: []amr.Proof{v.Proof}, Since: since, AuthTime: v.At, Phase: session.PhaseSignIn,
	})
	var no *session.RefusedError
	switch {
	case !errors.As(err, &no):
	case no.Code == codeDisabled || no.Code == codeUnverified:
		return nil, refusedAccount(no.Code)
	default:
		// One factor where two are needed: a key that has not shown that it verifies its user, or
		// one its owner has yet to confirm.
		return nil, verdict(err, "password_first", textKeySecond)
	}
	if err != nil {
		return nil, err
	}
	return signedIn{SignedIn: true}, nil
}

// keyVerdict adds what the browser needs to drop a passkey that this account no longer has.
// It is safe only while the store of passkeys is complete, as this one is: after a restore
// from a backup it would make browsers delete passkeys that work.
func (a *app) keyVerdict(err error, response []byte) error {
	answer := verdict(err, "passkey", textKeyRefused)
	var no *refusal
	if !errors.Is(err, webauthn.ErrUnknownCredential) || !errors.As(answer, &no) {
		return answer
	}
	var posted struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(response, &posted) == nil {
		no.signal = &unknownKey{RPID: a.rp.ID(), CredentialID: posted.ID}
	}
	return answer
}

// signOut ends the session of the cookie, also one that no longer verifies, and only then
// clears the cookie.
func (a *app) signOut(ctx context.Context, q *request[struct{}]) (any, error) {
	if held, ok := a.cookie.Read(q.r); ok {
		if err := a.sessions.End(ctx, a.sessionStore, held, a.now()); err != nil {
			return nil, err
		}
	}
	a.clear(q.w, q.r)
	return done{Done: true}, nil
}

// signOutEverywhere ends every session of the account, this one included. No credential
// changed, so the epoch stays.
func (a *app) signOutEverywhere(ctx context.Context, q *request[struct{}]) (any, error) {
	if err := a.revoked(a.sessions.RevokeSubject(ctx, a.sessionStore, q.session.Subject, "", a.now())); err != nil {
		return nil, err
	}
	a.clear(q.w, q.r)
	return done{Done: true}, nil
}
