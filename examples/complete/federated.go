package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// maxLinks caps the linked identities of an account: every sign-in loads all of them.
const maxLinks = 10

const (
	ttlFederation = 10 * time.Minute // from the page to the provider and back
	ttlHandoff    = time.Minute      // from the callback to the page and back
)

// callbackPath is where a provider sends the browser. Each provider has a path of its own, so
// an answer of one is never taken for that of another (RFC 9700, section 4.4.2.2).
const callbackPath = "/callback/"

// What the callback tells the page, as the name of a parameter of the fragment.
const (
	backWithCode = "federated" // its value is the hand-off code
	backDenied   = "denied"    // the provider said no, or the person did
	backRefused  = "refused"
)

const (
	textFederated = "That sign-in did not work. Start it again on this page."
	textLink      = "The identity was not linked. Start again."
	textNoAddress = "The provider does not vouch for an address of yours, so no account was made. Sign up with your address, then link this identity in your settings."
	textCollision = "There is an account with this address already. Sign in to it, or reset its password, then link this identity in your settings."
	textInUse     = "This identity signs in to an account already."
)

type providerBody struct {
	Provider string `json:"provider"`
}

type linkBeginBody struct {
	Provider string `json:"provider"`
	Proofs   proofs `json:"proofs"`
}

// goTo is where the page sends the browser. A redirect would be followed by the request of
// the page and not by the browser.
type goTo struct {
	URL string `json:"go_to"`
}

// federatedBegin starts a sign-in through a provider. It is open to anybody, writes a flow and
// may fetch a document, so it has a budget of its own.
func (a *app) federatedBegin(ctx context.Context, q *request[providerBody]) (any, error) {
	_, source, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	err = a.hit(ctx, a.federations, source)
	if err != nil {
		return nil, err
	}
	return a.toProvider(ctx, q.w, oidcrp.BeginRequest{ProviderID: q.in.Provider, Purpose: oidcrp.SignIn})
}

// linkBegin starts the linking of an identity, behind a step-up. A sign-in at the provider is
// no proof of the owner of this account, and neither is the session: a stolen one would
// otherwise add a way in that outlives it (CWE-306). An account without a second factor proves
// its mailbox as well, as it does for a passkey: the password alone would otherwise add a way
// in that outlives a reset.
func (a *app) linkBegin(ctx context.Context, q *request[linkBeginBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionFor(actionLink, q.in.Provider), &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	if !p.factor {
		// Known before anything is mailed for it.
		_, err = a.providers.Resolve(ctx, q.in.Provider)
		if errors.Is(err, store.ErrNotFound) {
			return nil, notOffered(err)
		}
		if err != nil {
			return nil, err
		}
		return a.mailboxProof(ctx, &q.session, binding{Action: actionLink, Provider: q.in.Provider, Epoch: p.epoch})
	}
	o := a.linkOpening(&q.session, q.in.Provider, p.epoch)
	err = putOpening(ctx, a.db, &o)
	if err != nil {
		return nil, err
	}
	return a.toProviderForLink(ctx, q.w, q.in.Provider, &o)
}

// beginProvenLink goes on where the mailbox proof was asked for. The proof is spent with the
// opening it allows. The provider is asked after that, since it may take its time: when it
// cannot be reached the proof is gone, and the owner starts again.
func (a *app) beginProvenLink(ctx context.Context, w http.ResponseWriter, s *session.Session, b *binding, consume first) (any, error) {
	o := a.linkOpening(s, b.Provider, b.Epoch)
	err := a.locked(ctx, s.Subject, b.Epoch, func(ctx context.Context, u *unit) error {
		if err := consume.run(ctx, u); err != nil {
			return err
		}
		return putOpening(ctx, u.tx, &o)
	})
	if err != nil {
		return nil, err
	}
	return a.toProviderForLink(ctx, w, b.Provider, &o)
}

// linkOpening makes the record a link waits with. The link is written two requests later, and
// only while the account is still as the step-up found it. The epoch waits in this record,
// under an id that travels with the flow.
func (a *app) linkOpening(s *session.Session, provider string, epoch uint64) opening {
	return opening{
		ID: rand.Text(), Subject: s.Subject, Family: s.Family, Action: actionFor(actionLink, provider),
		Epoch: epoch, ExpiresAt: a.now().Add(ttlFederation + ttlHandoff),
	}
}

func (a *app) toProviderForLink(ctx context.Context, w http.ResponseWriter, provider string, o *opening) (any, error) {
	return a.toProvider(ctx, w, oidcrp.BeginRequest{
		ProviderID: provider, Purpose: oidcrp.Link, Subject: o.Subject, Session: o.Family, AppData: []byte(o.ID),
	})
}

func notOffered(cause error) error {
	return &refusal{status: http.StatusNotFound, code: "provider", text: "This provider is not offered.", cause: cause}
}

// toProvider writes the flow and gives the browser the cookie that binds it. Every route that
// calls it stands behind the origin guard, so no other site starts a sign-in.
func (a *app) toProvider(ctx context.Context, w http.ResponseWriter, req oidcrp.BeginRequest) (any, error) {
	req.Intent = oidcrp.SameOriginPost
	b, err := a.federation.Begin(ctx, a.unbound.flows, a.providers, req, a.now())
	if errors.Is(err, oidcrp.ErrRefused) {
		return nil, notOffered(err)
	}
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, b.Binding)
	return goTo{URL: b.RedirectURL}, nil
}

// handedOver is what the callback saw, for the request that redeems the code. The store holds
// it encrypted under that code. It records facts and admits nobody: what can be withdrawn
// since, the setting of the provider for one, is read again.
type handedOver struct {
	Purpose  oidcrp.Purpose `json:"purpose"`
	Provider string         `json:"provider"`
	Issuer   string         `json:"issuer"`
	Identity string         `json:"identity"`
	Address  string         `json:"address,omitempty"`   // only one the provider vouches for
	StandsIn bool           `json:"stands_in,omitempty"` // sign-in: the setting of the provider at the callback
	Subject  string         `json:"subject,omitempty"`   // link: who began it
	Family   string         `json:"family,omitempty"`    // link: in which session
	Opening  string         `json:"opening,omitempty"`   // link: the change it completes
}

// callback is where the browser comes back to. Another site sent it here, so it signs nobody
// in: it hands the outcome over under a code that only this browser can redeem, once, and that
// the page posts from this origin (login CSRF, CWE-352).
func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), a.cfg.Limits.Request)
	defer cancel()
	cb := oidcrp.Callback{Request: r, Route: r.PathValue("provider")}
	s, had, err := a.presented(ctx, r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if had { // a link comes back to the session that began it, or not at all
		cb.Subject, cb.Session = s.Subject, s.Family
	}
	res, err := a.federation.Complete(ctx, a.unbound.flows, a.providers, cb, a.now())
	var denied *oidcrp.ProviderError
	switch {
	case errors.As(err, &denied):
		http.SetCookie(w, denied.Clear)
		a.back(w, r, backDenied, "1", err)
		return
	case errors.Is(err, oidcrp.ErrInvalidCallback):
		a.back(w, r, backRefused, "1", err)
		return
	case err != nil:
		a.fail(w, r, err)
		return
	}
	code, err := a.handOver(ctx, &res)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.back(w, r, backWithCode, code.Reveal(), nil)
}

func (a *app) handOver(ctx context.Context, res *oidcrp.Result) (keyring.Secret, error) {
	v := &res.Verified
	// UnprovenEmail stays here. Anybody can give a provider the address of somebody else.
	o := handedOver{
		Purpose: res.Purpose, Provider: v.ProviderID, Issuer: v.Issuer, Identity: v.Subject, Address: v.Email,
		Subject: res.Subject, Family: res.Session, Opening: string(res.AppData),
	}
	if res.Purpose == oidcrp.SignIn {
		var err error
		if o.StandsIn, err = a.standInAllowed(ctx, v.ProviderID); err != nil {
			return keyring.Secret{}, err
		}
	}
	payload, err := json.Marshal(o)
	if err != nil {
		return keyring.Secret{}, err
	}
	return a.federation.Handoff(ctx, a.unbound.flows, *res, payload, a.now())
}

// back sends the browser to the page. The fragment reaches no server and no log.
func (a *app) back(w http.ResponseWriter, r *http.Request, name, value string, cause error) {
	if cause != nil {
		a.log.Info("a request was refused", "path", r.URL.Path, "status", http.StatusSeeOther, "reason", cause.Error())
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer") // the address of this request has the provider's code
	http.Redirect(w, r, a.link(name, value, ""), http.StatusSeeOther)
}

type redeemBody struct {
	Code string `json:"code"`
}

// redeem finishes what the callback saw. Whether that was a sign-in or a link was decided when
// it began and is in the payload, never in the request.
func (a *app) redeem(ctx context.Context, q *request[redeemBody]) (any, error) {
	payload, spent, err := a.federation.Redeem(ctx, a.unbound.flows, keyring.NewSecret(q.in.Code), q.r, a.now())
	if err != nil {
		return nil, verdict(err, "federated", textFederated)
	}
	http.SetCookie(q.w, spent)
	var o handedOver
	err = json.Unmarshal(payload, &o)
	if err != nil {
		return nil, err
	}
	switch o.Purpose {
	case oidcrp.SignIn:
		return a.signInFederated(ctx, q.w, q.r, &o)
	case oidcrp.Link:
		return a.linkIdentity(ctx, q.w, q.r, &o)
	default:
		return nil, fmt.Errorf("a hand-off has the purpose %d", o.Purpose)
	}
}

func (l *link) proof() amr.Proof { return amr.Proof{Kind: amr.FederatedInput, ID: []byte(l.ID)} }

// signInFederated signs in to the account of the identity, or makes one. The link is committed
// before the fingerprint is read: a session never rests on a link that was not written.
func (a *app) signInFederated(ctx context.Context, w http.ResponseWriter, r *http.Request, o *handedOver) (any, error) {
	l, fresh, err := a.linkFor(ctx, o)
	if err != nil {
		return nil, err
	}
	since, err := a.sessions.Fingerprint(ctx, a, l.Subject)
	if err != nil {
		return nil, err
	}
	h, err := a.holdingsOf(ctx, l.Subject)
	if err != nil {
		return nil, err
	}
	if !h.state.Of(amr.FederatedInput).Contains([]byte(l.ID)) {
		return nil, verdict(errMoved, "", "") // unlinked since it was found
	}
	if code := h.user.refusedFor(); code != "" {
		return nil, refusedAccount(code)
	}
	methods, proof := []amr.Method{amr.FED}, l.proof()
	enough := a.challenges.Satisfied(h.state, methods, []amr.Proof{proof})
	if !enough && o.StandsIn {
		// Decided at the callback, and only while the provider still may.
		if enough, err = a.standsIn(ctx, l.Subject, []amr.Proof{proof}); err != nil {
			return nil, err
		}
	}
	if !enough {
		return a.startChallenge(ctx, challenge.StartRequest{
			Subject: l.Subject, Class: challenge.FederatedSignIn, Since: since,
			Proven: []challenge.Proven{{Methods: methods, Proof: proof}},
		})
	}
	err = a.signInWith(ctx, w, r, fromCallback{a, o.StandsIn}, session.MintRequest{
		Subject: l.Subject, Methods: methods, Proofs: []amr.Proof{proof}, Since: since, AuthTime: a.now(), Phase: session.PhaseSignIn, Fresh: fresh,
	})
	if err != nil {
		return nil, verdict(err, "federated", textFederated)
	}
	return signedIn{SignedIn: true}, nil
}

// linkFor finds the account of an identity, and makes one for an identity that nobody has. An
// address finds no account here. Whoever controls a provider, or only a mailbox that somebody
// once had, would otherwise walk into the account of another person (CWE-287).
func (a *app) linkFor(ctx context.Context, o *handedOver) (l link, fresh bool, err error) {
	l, err = linkOf(ctx, a.db, o.Provider, o.Issuer, o.Identity)
	if !errors.Is(err, store.ErrNotFound) {
		return l, false, err
	}
	address, ok := normalize(o.Address) // the zero address is none
	if !ok {
		return link{}, false, refuse(http.StatusForbidden, "no_address", textNoAddress)
	}
	l = link{ID: rand.Text(), Subject: rand.Text(), Provider: o.Provider, Issuer: o.Issuer, Identity: o.Identity, CreatedAt: a.now()}
	err = a.inTx(ctx, func(tx *sql.Tx, _ stores) error {
		u := user{ID: l.Subject, Address: address, Verified: true, Version: 1}
		added, txErr := addUser(ctx, tx, &u)
		if txErr == nil && added {
			added, txErr = addLink(ctx, tx, &l)
		}
		if txErr != nil {
			return txErr
		}
		if !added {
			return store.ErrDuplicate
		}
		return a.notify(ctx, tx, &u, noticeJoined)
	})
	if !errors.Is(err, store.ErrDuplicate) {
		return l, true, err
	}
	// Either a second tab made this very account a moment ago, or the address is taken.
	l, err = linkOf(ctx, a.db, o.Provider, o.Issuer, o.Identity)
	if errors.Is(err, store.ErrNotFound) {
		return link{}, false, refuse(http.StatusConflict, "address_taken", textCollision)
	}
	return l, false, err
}

// linkIdentity adds the identity to the account that asked for it, in the session that asked.
func (a *app) linkIdentity(ctx context.Context, w http.ResponseWriter, r *http.Request, o *handedOver) (any, error) {
	refused := func(err error) (any, error) { return nil, verdict(err, "federated", textLink) }
	s, had, err := a.presented(ctx, r)
	if err != nil {
		return nil, err
	}
	if !had || s.Subject != o.Subject || s.Family != o.Family {
		return refused(oidcrp.ErrInvalidCallback)
	}
	opened, err := getOpening(ctx, a.db, o.Opening, s.Subject, a.now())
	if errors.Is(err, store.ErrNotFound) || err == nil && (opened.Family != s.Family || opened.Action != actionFor(actionLink, o.Provider)) {
		return refused(oidcrp.ErrInvalidCallback)
	}
	if err != nil {
		return nil, err
	}
	l := link{ID: rand.Text(), Subject: s.Subject, Provider: o.Provider, Issuer: o.Issuer, Identity: o.Identity, CreatedAt: a.now()}
	var was holdings
	err = a.change(ctx, s.Subject, opened.Epoch, s.Family, func(ctx context.Context, u *unit) error {
		was = u.before
		if len(was.links) >= maxLinks {
			return refuse(http.StatusConflict, "too_many_identities", "Remove a linked identity first.")
		}
		added, txErr := addLink(ctx, u.tx, &l)
		if txErr != nil {
			return txErr
		}
		if !added {
			return refuse(http.StatusConflict, "identity_in_use", textInUse)
		}
		txErr = dropOpening(ctx, u.tx, opened.ID)
		if txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeLinked)
	})
	if err != nil {
		return refused(err)
	}
	// The step-up was in an earlier request, so nothing is proved here: the session goes on with
	// what it had, and the new identity is none of its methods.
	return outcome{Done: true, SignInAgain: !a.restamp(ctx, w, r, s, &was, []amr.Proof{l.proof()})}, nil
}

type unlinkBody struct {
	Identity string `json:"identity"` // the id of the link, as the settings show it
	Proofs   proofs `json:"proofs"`
}

func (a *app) unlink(ctx context.Context, q *request[unlinkBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionFor(actionUnlink, q.in.Identity), &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, q.session.Family, func(ctx context.Context, u *unit) error {
		if !u.before.otherWayIn([]byte(q.in.Identity)) {
			return onlyWayIn()
		}
		removed, txErr := changed(ctx, u.tx, `DELETE FROM links WHERE id = $1 AND subject = $2`, q.in.Identity, q.session.Subject)
		if txErr != nil {
			return txErr
		}
		if !removed {
			return refuse(http.StatusNotFound, "none", "This account has no such identity.")
		}
		txErr = u.discardChallenges(ctx)
		if txErr != nil {
			return txErr
		}
		return u.notify(ctx, noticeUnlinked)
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	return outcome{Done: true, SignInAgain: !a.reauthenticate(ctx, q.w, q.r, q.session, p.kept())}, nil
}

// --- a provider that stands in for a second factor

// fromCallback is the account check of a sign-in through a provider. The library asks it twice
// during the mint. That the provider may stand in for a second factor was decided at the
// callback and comes with the hand-off, never from the methods: a password session with a
// linked identity would otherwise skip the factor too.
type fromCallback struct {
	app      *app
	standsIn bool
}

// Admit is the session.Admitter.
func (c fromCallback) Admit(ctx context.Context, r session.AdmitRequest) (session.Admission, error) {
	return c.app.admit(ctx, r, c.standsIn)
}

// standInAllowed reads the setting of a provider.
func (a *app) standInAllowed(ctx context.Context, provider string) (bool, error) {
	var n int
	err := a.db.QueryRowContext(ctx, `SELECT count(*) FROM stand_ins WHERE provider = $1`, provider).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read the setting of a provider: %w", err)
	}
	return n > 0, nil
}

// standsIn reports whether the provider behind the federated proof may stand in at this
// moment. The provider is found through the link that the proof names, so the setting of one
// provider never speaks for another.
func (a *app) standsIn(ctx context.Context, subject string, held []amr.Proof) (bool, error) {
	yes := false
	for _, p := range held {
		if p.Kind != amr.FederatedInput {
			continue
		}
		var n int
		err := a.db.QueryRowContext(ctx, `SELECT count(*) FROM links JOIN stand_ins ON stand_ins.provider = links.provider
WHERE links.id = $1 AND links.subject = $2`, string(p.ID), subject).Scan(&n)
		if err != nil {
			return false, fmt.Errorf("read the setting of the provider of a link: %w", err)
		}
		if n == 0 {
			return false, nil
		}
		yes = true
	}
	return yes, nil
}

// setStandIn is the operator's command.
//
// Ending it keeps an order. The setting goes first, by a commit of its own; then every subject
// that is linked to the provider loses its sessions. A mint under way either asks after the
// commit and is refused, or has written its session, which the revoke ends. The subjects come
// from the links and not from a list of sessions, which leaves out one about to become active.
// When a revoke fails the command does, and it can be run again.
//
// A name that nothing knows is refused: whoever mistypes it would otherwise read a success
// while the provider still stands in.
func (a *app) setStandIn(ctx context.Context, provider, to string) error {
	switch to {
	case "on":
		if _, err := a.providers.Resolve(ctx, provider); err != nil {
			return fmt.Errorf("find the provider %q: %w", provider, err)
		}
		_, err := changed(ctx, a.db, `INSERT INTO stand_ins (provider) VALUES ($1) ON CONFLICT (provider) DO NOTHING`, provider)
		return err
	case "off":
	default:
		return errors.New(operatorUsage)
	}
	if err := a.knownProvider(ctx, provider); err != nil {
		return fmt.Errorf("find the provider %q: %w", provider, err)
	}
	if _, err := changed(ctx, a.db, `DELETE FROM stand_ins WHERE provider = $1`, provider); err != nil {
		return err
	}
	subjects, err := texts(ctx, a.db, `SELECT DISTINCT subject FROM links WHERE provider = $1`, provider)
	for _, s := range subjects {
		// One that fails keeps none of the others alive.
		err = errors.Join(err, a.revoked(a.sessions.RevokeSubject(ctx, a.sessionStore, s, "", a.now())))
	}
	return err
}

// knownProvider answers store.ErrNotFound for a name that is no provider of this program and
// has left neither a setting nor a link. One that was taken out of the configuration is known
// by those.
func (a *app) knownProvider(ctx context.Context, provider string) error {
	_, err := a.providers.Resolve(ctx, provider)
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var n int
	err = a.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM stand_ins WHERE provider = $1) + (SELECT count(*) FROM links WHERE provider = $1)`, provider).Scan(&n)
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}
