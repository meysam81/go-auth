package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// mailer sends one message.
type mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// console prints mail in place of sending it.
type console struct{ out io.Writer }

func (c console) Send(_ context.Context, to, subject, body string) error {
	_, err := fmt.Fprintf(c.out, "\n--- mail to %s: %s\n%s\n---\n", to, subject, body)
	return err
}

// The purposes of mailed links. One purpose is one action, so no link performs another's.
const (
	purposeReset  token.Purpose = "reset"
	purposeStepUp token.Purpose = "step-up"
	purposeFactor token.Purpose = "factor"
	purposeVerify token.Purpose = "verify-address"
)

// purposeAddress keys the digest of an address inside a link: the database then holds no
// address beside a token, and a link names the address it was mailed to.
const purposeAddress keyring.Purpose = "app.address"

// binding is what a mailed link carries beside its subject.
type binding struct {
	Address  keyring.Digest  `json:"address"`
	Action   string          `json:"action,omitempty"`   // the mailbox proof: what it starts
	Provider string          `json:"provider,omitempty"` // the mailbox proof of a link: to which provider
	Family   string          `json:"family,omitempty"`   // the mailbox proof: in which session
	Epoch    uint64          `json:"epoch,omitempty"`    // the mailbox proof: on which credentials
	Cookie   []byte          `json:"cookie,omitempty"`   // the step-up: SHA-256 of the browser's cookie
	Version  uint64          `json:"version,omitempty"`  // the step-up: of the password that was compared
	Compared time.Time       `json:"compared,omitzero"`  // the step-up: when it was compared
	Since    amr.Fingerprint `json:"since,omitempty"`    // the step-up: read before it was compared
	Short    bool            `json:"short,omitempty"`    // the step-up: too short to be the only factor
}

func (b *binding) encode() ([]byte, error) { return json.Marshal(b) }

var errBinding = errors.New("a link carries a binding that this program did not write")

// decodeBinding accepts what encode writes and nothing else, so an unknown or a repeated
// field is not passed over.
func decodeBinding(raw []byte) (binding, error) {
	var b binding
	if err := json.Unmarshal(raw, &b); err != nil {
		return binding{}, errBinding
	}
	if again, err := b.encode(); err != nil || !bytes.Equal(again, raw) {
		return binding{}, errBinding
	}
	return b, nil
}

// linkBinding returns the binding of a link that was mailed to the present address of u.
// Any other answers token.ErrInvalidToken, as a bad token does: whoever holds the former
// mailbox of an account must not act on it (CWE-640).
func (a *app) linkBinding(g token.Grant, u *user) (binding, error) {
	b, err := decodeBinding(g.Binding)
	if err != nil {
		return binding{}, err
	}
	if !a.ring.Verify(purposeAddress, []byte(u.Address), b.Address) {
		return binding{}, token.ErrInvalidToken
	}
	return b, nil
}

// grantOf checks a link without spending it and returns the account it is for.
func (a *app) grantOf(ctx context.Context, m *token.Manager, typed string) (user, binding, error) {
	g, err := m.Check(ctx, a.unbound.tokens, keyring.NewSecret(typed), a.now())
	if err != nil {
		return user{}, binding{}, err
	}
	u, err := userByID(ctx, a.db, g.Subject)
	if errors.Is(err, store.ErrNotFound) {
		return user{}, binding{}, token.ErrInvalidToken
	}
	if err != nil {
		return user{}, binding{}, err
	}
	b, err := a.linkBinding(g, &u)
	return u, b, err
}

// invalidateLinks ends every live link of the account, of whatever purpose.
func (a *app) invalidateLinks(ctx context.Context, st token.Store, subject string, now time.Time) error {
	for _, m := range []*token.Manager{a.resets, a.stepUps, a.factors, a.verifies} {
		if _, err := m.Invalidate(ctx, st, subject, now); err != nil {
			return err
		}
	}
	return nil
}

// The kinds of a queued message. All but a notice are requests that the worker answers
// with a link, a notice or nothing: whether the address has an account is found out off the
// request path, so the request takes the same time and writes the same row for both.
const (
	mailNotice = "notice"
	mailReset  = "reset"
	mailVerify = "verify"
	mailSignup = "signup" // somebody signed up with an address that is taken
	mailStepUp = "step-up"
	mailFactor = "factor"
)

type letter struct {
	ID, Kind, Address, Subject, Facts string
	Send                              bool // false on the row of a refused password: it is dropped
}

// facts are what a row carries for the worker; which are set depends on the kind.
type facts struct {
	Notice  notice  `json:"notice,omitzero"`
	Binding binding `json:"binding,omitzero"`
}

func (a *app) enqueue(ctx context.Context, q sqlstore.DBTX, l letter, f facts) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return one(changed(ctx, q, `INSERT INTO mail_queue (id, kind, address, subject, facts, send, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		rand.Text(), l.Kind, l.Address, l.Subject, string(raw), number(l.Send), a.now().UnixMicro()))
}

// notice is a message about something that has happened. It holds no link and no secret.
type notice struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

var (
	noticeAuthenticator = notice{"An authenticator app was added", "An authenticator app now belongs to your account. If this was not you, reset your password and remove it."}
	noticeCodeRemoved   = notice{"Your authenticator app was removed", "Your account no longer uses an authenticator app. If this was not you, reset your password."}
	noticeCodeDisabled  = notice{"Your authenticator app was turned off", "Too many wrong codes were tried, so your authenticator app is off. Somebody may know your password: change it, then set the app up again."}
	noticeKeyAdded      = notice{"A passkey was added", "A passkey now belongs to your account. If this was not you, reset your password and remove it."}
	noticeKeyConfirmed  = notice{"A passkey was confirmed", "A passkey that your browser had saved can now sign you in. If this was not you, reset your password and remove it."}
	noticeKeyRemoved    = notice{"A passkey was removed", "A passkey no longer belongs to your account. If this was not you, reset your password."}
	noticeKeyCleared    = notice{"A passkey is in use again", "The warning on one of your passkeys was cleared and you were signed out everywhere. If this was not you, reset your password."}
	noticeClone         = notice{"A passkey may have been copied", "One of your passkeys answered like a copy of itself, so it no longer signs in. Remove it, or clear the warning if you know the reason."}
	noticeSheetAdded    = notice{"You have new recovery codes", "Your account has a new set of recovery codes. Earlier ones no longer work. If this was not you, reset your password."}
	noticeSheetRemoved  = notice{"Your recovery codes were removed", "Your account no longer has recovery codes. If this was not you, reset your password."}
	noticeCodeUsed      = notice{"A recovery code was used", "One of your recovery codes was used. Make a new set. If this was not you, reset your password."}
	noticeChanged       = notice{"Your password was changed", "Your password was changed and your other sessions have ended. If this was not you, reset it."}
	noticeRemoved       = notice{"Your password was removed", "Your account no longer has a password. If this was not you, reset it."}
	noticeReset         = notice{"Your password was reset", "Your password was reset and you were signed out everywhere. Sign in and look at what else can sign in to your account."}
	noticeInvalidated   = notice{"Your password no longer works", "An operator has ended your password and your sessions. Reset your password to sign in."}
	noticeRecovered     = notice{"Your second factor was removed", "An operator has removed a second factor that could no longer be checked, and every linked identity. Reset your password, then set up what you need again."}
	noticeJoined        = notice{"Your account was created", "An account with this address was created by a sign-in through a provider. If this was not you, ask for a reset. It sets a password and shows you what signs in."}
	noticeLinked        = notice{"A linked identity was added", "An identity at a sign-in provider now signs in to your account. If this was not you, reset your password and remove it."}
	noticeUnlinked      = notice{"A linked identity was removed", "An identity at a sign-in provider no longer signs in to your account. If this was not you, reset your password."}
	noticeTaken         = notice{"You already have an account", "Somebody signed up with this address, and you have an account already. If it was you, sign in, or reset your password."}
	noticeDeleted       = notice{"Your account was deleted", "Your account and everything in it was deleted."}
)

// notify queues a notice to the owner. It is written in the transaction of what it tells,
// so neither exists without the other.
func (a *app) notify(ctx context.Context, q sqlstore.DBTX, u *user, n notice) error {
	return a.enqueue(ctx, q, letter{Kind: mailNotice, Address: u.Address, Subject: u.ID, Send: true}, facts{Notice: n})
}

func (u *unit) notify(ctx context.Context, n notice) error {
	return u.app.notify(ctx, u.tx, &u.before.user, n)
}

// lettersPerRound bounds what one round of the worker reads into memory.
const lettersPerRound = 100

// work is one round of what happens off the request path: the revokes that are owed,
// accounts whose erasure broke off, and the mail.
func (a *app) work(ctx context.Context) error {
	return errors.Join(a.settleAll(ctx), a.eraseAll(ctx), a.sendMail(ctx))
}

func (a *app) settleAll(ctx context.Context) error {
	subjects, err := texts(ctx, a.db, `SELECT subject FROM owed_revokes`)
	for _, s := range subjects {
		err = errors.Join(err, a.settle(ctx, s))
	}
	return err
}

func (a *app) sendMail(ctx context.Context) error {
	return a.send(ctx, func(*letter) bool { return true })
}

// sendNotices is what an operator's command does before it ends: it tells the owner. The
// links that wait in the queue stay there for the running program, since a command prints
// its mail on the screen of whoever ran it.
func (a *app) sendNotices(ctx context.Context) error {
	return a.send(ctx, func(l *letter) bool { return l.Kind == mailNotice })
}

func (a *app) send(ctx context.Context, which func(l *letter) bool) error {
	letters, err := a.letters(ctx)
	for i := range letters {
		if !which(&letters[i]) {
			continue
		}
		// One message that fails keeps none of the others back.
		err = errors.Join(err, a.deliver(ctx, &letters[i]))
	}
	return err
}

func (a *app) letters(ctx context.Context) ([]letter, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT id, kind, address, subject, facts, send FROM mail_queue ORDER BY created_at, id LIMIT $1`, lettersPerRound)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // rows.Err has the error of the read
	var out []letter
	for rows.Next() {
		var l letter
		err = rows.Scan(&l.ID, &l.Kind, &l.Address, &l.Subject, &l.Facts, &l.Send)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func texts(ctx context.Context, q sqlstore.DBTX, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // rows.Err has the error of the read
	var out []string
	for rows.Next() {
		var s string
		err = rows.Scan(&s)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// claim deletes the row of a letter. Of several workers one gets it.
func claim(ctx context.Context, q sqlstore.DBTX, l *letter) (bool, error) {
	return changed(ctx, q, `DELETE FROM mail_queue WHERE id = $1`, l.ID)
}

func (a *app) deliver(ctx context.Context, l *letter) error {
	var f facts
	if err := json.Unmarshal([]byte(l.Facts), &f); err != nil {
		return fmt.Errorf("a queued message does not decode: %w", err)
	}
	drop := func() error {
		_, err := claim(ctx, a.db, l)
		return err
	}
	if !l.Send {
		return drop()
	}
	if l.Kind == mailNotice {
		return a.deliverNotice(ctx, l, f.Notice)
	}
	u, err := a.recipient(ctx, l)
	if errors.Is(err, store.ErrNotFound) {
		return drop()
	}
	if err != nil {
		return err
	}
	// The address of the account may have changed since the row was written, and a link goes
	// only where it was asked for.
	if u.Address != l.Address || u.Disabled != active {
		return drop()
	}
	if !u.Verified {
		switch {
		case l.Kind == mailStepUp || l.Kind == mailFactor:
			return drop()
		case l.Kind == mailVerify || u.Encoded == "":
			return a.sendLink(ctx, l, &u, a.verifies, binding{})
		default:
			// Who signs up with it again, or asks for a reset, may not be who chose the password.
			// This link sets another one, and verifies the address.
			return a.sendLink(ctx, l, &u, a.resets, binding{})
		}
	}
	switch l.Kind {
	case mailReset:
		return a.sendLink(ctx, l, &u, a.resets, binding{})
	case mailFactor:
		return a.sendLink(ctx, l, &u, a.factors, f.Binding)
	case mailStepUp:
		// Before the token: a refused send must not end the link that was mailed before it.
		ok, _, spendErr := a.spend(ctx, a.stepUpMail, u.ID)
		if spendErr != nil {
			return spendErr
		}
		if !ok {
			return drop()
		}
		return a.sendLink(ctx, l, &u, a.stepUps, f.Binding)
	case mailSignup:
		return a.deliverNotice(ctx, l, noticeTaken)
	default: // mailVerify, and there is nothing left to verify
		return drop()
	}
}

func (a *app) recipient(ctx context.Context, l *letter) (user, error) {
	if l.Subject != "" {
		return userByID(ctx, a.db, l.Subject)
	}
	return userByAddress(ctx, a.db, l.Address)
}

func (a *app) deliverNotice(ctx context.Context, l *letter, n notice) error {
	mine, err := claim(ctx, a.db, l)
	if err != nil || !mine {
		return err
	}
	return a.sendOrKeep(ctx, l, l.Address, n.Title, n.Text)
}

// sendOrKeep puts the letter back when it could not be sent. The next round makes a new
// link for it: the one in a message that failed is in no database.
func (a *app) sendOrKeep(ctx context.Context, l *letter, to, title, text string) error {
	err := a.mail.Send(ctx, to, title, text)
	if err == nil {
		return nil
	}
	ctx, cancel := a.detached(ctx)
	defer cancel()
	_, keepErr := changed(ctx, a.db, `INSERT INTO mail_queue (id, kind, address, subject, facts, send, created_at) VALUES ($1, $2, $3, $4, $5, 1, $6)`,
		l.ID, l.Kind, l.Address, l.Subject, l.Facts, a.now().UnixMicro())
	return errors.Join(err, keepErr)
}

var errAddressMoved = errors.New("the address changed while its link was made")

// sendLink issues a token and mails it. The digest of the address is in the token, and the
// address is read again once the token exists, in the same transaction: the store holds the
// subject's row from the issue to the commit, so a change of the address either waits and
// then ends this link, or has committed and is seen here.
func (a *app) sendLink(ctx context.Context, l *letter, u *user, m *token.Manager, b binding) error {
	var err error
	if b.Address, err = a.ring.Digest(purposeAddress, []byte(u.Address)); err != nil {
		return err
	}
	raw, err := b.encode()
	if err != nil {
		return err
	}
	var issued token.Issued
	mine := false
	err = a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		var txErr error
		if mine, txErr = claim(ctx, tx, l); txErr != nil || !mine {
			return txErr
		}
		if issued, txErr = m.Issue(ctx, st.tokens, token.IssueRequest{Subject: u.ID, Binding: raw}, a.now()); txErr != nil {
			return txErr
		}
		present, txErr := userByID(ctx, tx, u.ID)
		if txErr != nil {
			return txErr
		}
		if !a.ring.Verify(purposeAddress, []byte(present.Address), b.Address) {
			return errAddressMoved
		}
		return nil
	})
	if errors.Is(err, errAddressMoved) {
		_, err = claim(ctx, a.db, l)
		return err
	}
	if err != nil || !mine {
		return err
	}
	title, text := a.linkText(m, u, &b, issued.Token)
	return a.sendOrKeep(ctx, l, u.Address, title, text)
}

// link is built from the configured origin and never from a header of the request, which
// anybody can write (CWE-640). The token is in the fragment: it stays out of the server's
// log and of the Referer, and a scanner that opens the link spends nothing.
func (a *app) link(name, value, action string) string {
	q := url.Values{name: {value}}
	if action != "" {
		q.Set("action", action)
	}
	return a.cfg.Origin + "/#" + q.Encode()
}

func (a *app) linkText(m *token.Manager, u *user, b *binding, t keyring.Secret) (title, text string) {
	switch {
	case m == a.verifies:
		return "Verify your address", "Open this link and type the password you signed up with. If you did not sign up, ignore it.\n" + a.link("verify", t.Reveal(), "")
	case m == a.resets && !u.Verified:
		return "Set your password", "Somebody signed up with this address and has not verified it. If it was you, or you want the account, open this link to set its password. If not, ignore it.\n" + a.link("reset", t.Reveal(), "")
	case m == a.resets:
		return "Reset your password", "Open this link to set a password. If you did not ask for it, ignore it.\n" + a.link("reset", t.Reveal(), "")
	case m == a.stepUps:
		return "Finish signing in", "There were many attempts to sign in to your account. Open this link in the browser you signed in with. If that was not you, change your password.\n" + a.link("step-up", t.Reveal(), "")
	default:
		return "Confirm a change to your account", "Open this link in the browser you are signed in with. If you did not ask for it, somebody knows your password: reset it.\n" + a.link("factor", t.Reveal(), b.Action)
	}
}

// spend takes one from a budget. When none is left it reports false and when to come back.
func (a *app) spend(ctx context.Context, l *attempt.Limiter, parts ...string) (ok bool, again time.Time, err error) {
	k, err := l.Key(parts...)
	if err != nil {
		return false, time.Time{}, err
	}
	c, err := l.Hit(ctx, a.unbound.counters, k, a.now())
	if errors.Is(err, attempt.ErrExceeded) {
		return false, c.ResetAt, nil
	}
	return err == nil, c.ResetAt, err
}

func digestOf(v string) []byte {
	sum := sha256.Sum256([]byte(v))
	return sum[:]
}
