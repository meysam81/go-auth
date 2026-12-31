package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// The actions of a step-up. A proof is for one of them, in one session, and one that names a
// passkey, a provider or a linked identity is for that one.
const (
	actionAddCode        = "add-authenticator"
	actionRemoveCode     = "remove-authenticator"
	actionAddKey         = "add-passkey"
	actionAddSecurityKey = "add-security-key"
	actionRemoveKey      = "remove-passkey"
	actionClearMark      = "clear-mark"
	actionConfirmKey     = "confirm-passkey"
	actionNewSheet       = "new-sheet"
	actionRemoveSheet    = "remove-sheet"
	actionNewPhrase      = "set-password"
	actionDropPhrase     = "remove-password"
	actionDelete         = "delete-account"
	actionLink           = "link-identity"
	actionUnlink         = "unlink-identity"
)

// actionFor names what an action is about, "" for nothing. An action has 128 bytes and the id
// of a passkey up to 1023, so the id is in it as a digest.
func actionFor(action, about string) string {
	if about == "" {
		return action
	}
	return action + ":" + base64.RawURLEncoding.EncodeToString(digestOf(about))
}

// proofs is what a request brings to a step-up.
type proofs struct {
	Typed    string          `json:"password"`
	Code     string          `json:"code"`
	Recovery string          `json:"recovery"`
	FlowID   string          `json:"flow_id"`
	Passkey  json.RawMessage `json:"passkey"`
}

func (p *proofs) hasKey() bool { return len(p.Passkey) > 0 && string(p.Passkey) != "null" }

// stepped is what a step-up proved.
type stepped struct {
	epoch   uint64 // of the state it was completed on; the change it allows is conditional on it
	version uint64 // the password version, read before any proof
	proven  []challenge.Proven
	factor  bool // the account holds a second factor
}

func (s *stepped) kept() kept { return kept{proven: s.proven, held: true} }

type stepUpAnswer uint8

const (
	stepUpAsk             stepUpAnswer = iota // nothing in the request can be a first step
	stepUpGoOn                                // the account can finish
	stepUpSetPassword                         // unavailable: set a password through a mailed link
	stepUpVerifyAddress                       // unavailable: verify an address, then the same
	stepUpAskTheOperators                     // unavailable: no second factor can prove anything
)

// canFinish decides before anything is spent, from what the account holds and what the
// request brings. A sign-in is no proof here, however recent.
//
// The first step is the password, or one assertion of a passkey that verifies its user. An
// account with neither is refused with nothing verified, whatever code it brings: a stolen
// session could otherwise count failures until the owner's authenticator is off.
func canFinish(h *holdings, p *proofs) stepUpAnswer {
	switch {
	case h.secondFactor() && !h.provable():
		return stepUpAskTheOperators
	case h.state.Password.Any() && p.Typed != "", h.verifyingKey() && p.hasKey():
		return stepUpGoOn
	case h.state.Password.Any(), h.verifyingKey():
		return stepUpAsk
	case !h.user.Verified:
		return stepUpVerifyAddress
	default:
		return stepUpSetPassword
	}
}

func (s stepUpAnswer) refusal() error {
	switch s {
	case stepUpGoOn:
		return nil
	case stepUpSetPassword:
		return refuse(http.StatusForbidden, "set_password_first", "Set a password first: ask for a reset link.")
	case stepUpVerifyAddress:
		return refuse(http.StatusForbidden, "verify_address_first", "Verify your address first, then set a password.")
	case stepUpAskTheOperators:
		return refuse(http.StatusForbidden, "ask_operator", "None of your second factors can be checked. Ask an operator.")
	default:
		return refuse(http.StatusForbidden, "proof_needed", "Prove that this is you: with your password, or with a passkey.")
	}
}

const textStepUp = "That did not prove that this is you."

// stepUp proves the subject of a session again, for one action. It never touches the budgets
// of the sign-in: a stolen session could otherwise shut the owner out.
func (a *app) stepUp(ctx context.Context, s *session.Session, action string, p *proofs) (stepped, error) {
	out, err := a.prove(ctx, s, action, p)
	return out, verdict(err, "step_up", textStepUp)
}

func (a *app) prove(ctx context.Context, s *session.Session, action string, p *proofs) (stepped, error) {
	h, err := a.holdingsOf(ctx, s.Subject)
	if err != nil {
		return stepped{}, err
	}
	err = canFinish(&h, p).refusal()
	if err != nil {
		return stepped{}, err
	}
	req := challenge.OneShotRequest{Subject: s.Subject, Session: s.Family, Action: action}
	shot, err := a.challenges.SpendOneShot(ctx, a.unbound.challenges, req, a.now())
	if err != nil {
		return stepped{}, err
	}
	var proven []challenge.Proven
	if h.state.Password.Any() && p.Typed != "" {
		first, firstErr := a.proveFirst(ctx, &h.user, p.Typed)
		if firstErr != nil {
			return stepped{}, firstErr
		}
		proven = append(proven, first)
	}
	// A code is looked at only once the password was right. Every wrong one counts toward
	// turning the authenticator off, and nothing but this order keeps a stolen session from
	// doing that to the owner.
	second, err := a.proveSecond(ctx, s.Subject, req.Binding(), p, len(proven) > 0)
	if err != nil {
		return stepped{}, err
	}
	proven = append(proven, second...)
	after, err := a.holdingsOf(ctx, s.Subject)
	if err != nil {
		return stepped{}, err
	}
	if _, err = a.challenges.CompleteOneShot(ctx, a.unbound.challenges, after.state, shot, proven, a.now()); err != nil {
		return stepped{}, err
	}
	return stepped{epoch: after.state.Epoch, version: h.user.Version, proven: proven, factor: after.secondFactor()}, nil
}

// proveFirst counts, then compares. The budget is the step-up's own.
func (a *app) proveFirst(ctx context.Context, u *user, typed string) (challenge.Proven, error) {
	if err := a.hit(ctx, a.stepUpFirst, u.ID); err != nil {
		return challenge.Proven{}, err
	}
	_, matched, err := a.compare(ctx, attempt.Proceed, []byte(typed), u)
	if err != nil {
		return challenge.Proven{}, err
	}
	if !matched {
		return challenge.Proven{}, hash.ErrMismatch
	}
	return challenge.Proven{Methods: []amr.Method{amr.PWD}, Proof: amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(u.Version)}}, nil
}

// proveSecond verifies the second proof a request brings, if any. afterFirst says that the
// password was right; without that only a passkey is looked at.
func (a *app) proveSecond(ctx context.Context, subject, purpose string, p *proofs, afterFirst bool) ([]challenge.Proven, error) {
	if !p.hasKey() && (!afterFirst || p.Code == "" && p.Recovery == "") {
		return nil, nil
	}
	if err := a.hit(ctx, a.stepUpSecond, subject); err != nil {
		return nil, err
	}
	var proven challenge.Proven
	var err error
	switch {
	case p.hasKey():
		var v webauthn.Verified
		v, err = a.secondFactor(ctx, webauthn.Expect{FlowID: p.FlowID, Purpose: purpose, Subject: subject}, p.Passkey)
		proven = challenge.Proven{Methods: v.Methods, Proof: v.Proof}
	case p.Code != "":
		proven, err = a.verifyCode(ctx, subject, p.Code)
	default:
		proven, _, err = a.spendRecoveryCode(ctx, subject, p.Recovery)
	}
	if err != nil {
		return nil, err
	}
	return []challenge.Proven{proven}, nil
}

type stepUpKeyBody struct {
	Action string `json:"action"`
	Key    string `json:"key"` // what the action is about, for those that are about one thing
}

// stepUpKeyBegin issues the options of an assertion for one action of this session. Nothing
// stands beside the session yet, so the assertion may not establish that a key verifies its
// user.
func (a *app) stepUpKeyBegin(ctx context.Context, q *request[stepUpKeyBody]) (any, error) {
	// Each writes a flow. The budget is that of the session, so a stolen one uses up no other.
	if err := a.hit(ctx, a.begins, q.session.Family); err != nil {
		return nil, err
	}
	req := challenge.OneShotRequest{Subject: q.session.Subject, Session: q.session.Family, Action: actionFor(q.in.Action, q.in.Key)}
	b, err := a.rp.BeginSecondFactor(ctx, a.unbound.flows, a.unbound.passkeys, a.unbound.handles, q.session.Subject,
		webauthn.SecondFactorOptions{Purpose: req.Binding()})
	if err != nil {
		return nil, verdict(err, "step_up", "This account has no passkey to use here.")
	}
	return begunOf(b), nil
}

// lift ends the step-up of the password sign-in for every identifier of the account, which
// is one address here.
func (a *app) lift(ctx context.Context, u *user, client netip.Addr) error {
	return a.guard.Lift(ctx, a.unbound.counters, a.unbound.counters, u.Address, client)
}
