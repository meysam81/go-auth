package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/webauthnstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// stores are the library's stores on one handle.
//
// a.unbound commits each call by itself. What must outlive the failure of the request is
// only ever taken from there: attempts, challenges, flows that are taken, the codes of an
// enabled authenticator. The stores of a transaction refuse those calls.
type stores struct {
	flows      *sqlstore.FlowStore
	tokens     *sqlstore.TokenStore
	counters   *sqlstore.Counter
	challenges *sqlstore.ChallengeStore
	totp       *sqlstore.TOTPStore
	recovery   *sqlstore.RecoveryStore
	passkeys   *webauthnstore.CredentialStore
	handles    *webauthnstore.HandleStore
	sessions   *sqlstore.SessionStore
}

func newStores(h sqlstore.Handle) (stores, error) {
	var s stores
	var errs [9]error
	s.flows, errs[0] = sqlstore.NewFlowStore(h)
	s.tokens, errs[1] = sqlstore.NewTokenStore(h)
	s.counters, errs[2] = sqlstore.NewCounter(h)
	s.challenges, errs[3] = sqlstore.NewChallengeStore(h)
	s.totp, errs[4] = sqlstore.NewTOTPStore(h)
	s.recovery, errs[5] = sqlstore.NewRecoveryStore(h)
	s.passkeys, errs[6] = webauthnstore.NewCredentialStore(h)
	s.handles, errs[7] = webauthnstore.NewHandleStore(h)
	s.sessions, errs[8] = sqlstore.NewSessionStore(h)
	return s, errors.Join(errs[:]...)
}

func (a *app) storesOn(tx *sql.Tx) (stores, error) {
	h, err := sqlstore.NewTx(tx, a.dialect)
	if err != nil {
		return stores{}, err
	}
	return newStores(h)
}

func (a *app) onPostgres() bool { return a.dialect == sqlstore.Postgres }

// split reports that sessions are in a database of their own, so that no transaction
// covers a change and its revoke.
func (a *app) split() bool { return a.sessionsDB != a.db }

// begin starts a transaction that writes. On SQLite the address of the database asks for
// the write lock at the start (_txlock=immediate): a transaction that reads first and
// writes later would fail at once beside another writer.
//
// With one connection, as SQLite wants it, a call on the pool waits for the transaction
// this request holds, which waits for the call. So no handler calls the pool, the state
// reader or a session method between begin and the end of the transaction.
func (a *app) begin(ctx context.Context) (*sql.Tx, error) {
	opts := &sql.TxOptions{}
	if a.onPostgres() {
		opts.Isolation = sql.LevelReadCommitted
	}
	return a.db.BeginTx(ctx, opts)
}

// inTx runs fn in a transaction and commits when it returns nil.
func (a *app) inTx(ctx context.Context, fn func(tx *sql.Tx, st stores) error) error {
	tx, err := a.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after a commit it does nothing
	st, err := a.storesOn(tx)
	if err != nil {
		return err
	}
	err = fn(tx, st)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// errMoved means that the account changed after the request had read it. Nothing was
// written.
var errMoved = errors.New("the account changed meanwhile")

// unit is one transaction that holds the row of a user.
type unit struct {
	app    *app
	tx     *sql.Tx
	st     stores
	before holdings // as the transaction found the account
	now    time.Time
	codes  []string // of the recovery sheet that fn wrote, to be shown
}

// locked runs fn in a transaction that holds the user's row, taken while the epoch is the
// one the caller decided on. Otherwise it is errMoved.
//
// The lock order of the whole program is the user's row, then the subject's row of the
// library, then everything else.
func (a *app) locked(ctx context.Context, subject string, epoch uint64, fn func(ctx context.Context, u *unit) error) error {
	return a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		held, err := lockUser(ctx, tx, subject, epoch)
		if err != nil {
			return err
		}
		if !held {
			return errMoved
		}
		before, err := a.holdingsIn(ctx, tx, subject)
		if err != nil {
			return err
		}
		return fn(ctx, &unit{app: a, tx: tx, st: st, before: before, now: a.now()})
	})
}

// countOnly is the error of a change that did not happen and still commits: a wrong code
// of a new authenticator was counted, and rolled back the guess would be free.
type countOnly struct{ err error }

func (e *countOnly) Error() string { return "only the attempt is kept: " + e.err.Error() }

func keepCount(err error) error { return &countOnly{err} }

// unfinished is the error of a change that has committed while its revoke is still owed. It
// carries the recovery codes that the change wrote, for the answer alone: they are no part of
// its text, which is logged.
type unfinished struct {
	codes []string
	err   error
}

func (e *unfinished) Error() string { return e.err.Error() }
func (e *unfinished) Unwrap() error { return e.err }

// change is one credential change, and the only way this program makes one, but for the mark of
// a clone (assertion). In one transaction it takes the user's row at the epoch the caller read,
// runs fn, revokes every session but keep, and raises the epoch. A change that landed since
// then refuses this one: a reset between a proof and the write it allowed, for
// example.
//
// With the sessions elsewhere the same commit records the revoke as owed. The change is
// reported as done only when the revoke is, and no further change of the subject runs
// before it. A sheet that such a change wrote is there all the same, so its error carries the
// codes (unfinished).
func (a *app) change(ctx context.Context, subject string, epoch uint64, keep string, fn func(ctx context.Context, u *unit) error) error {
	if err := a.settle(ctx, subject); err != nil {
		return err
	}
	var counted *countOnly
	var codes []string
	err := a.locked(ctx, subject, epoch, func(ctx context.Context, u *unit) error {
		switch err := fn(ctx, u); {
		case errors.As(err, &counted):
			return nil // commit the count, and change nothing else
		case err != nil:
			return err
		}
		if a.split() {
			// A row that is there belongs to a change whose revoke has not run. Both are owed
			// then, and the later one keeps nobody: which session made the first is not known here.
			err := one(changed(ctx, u.tx, `INSERT INTO owed_revokes (subject, keep, epoch) VALUES ($1, $2, $3)
ON CONFLICT (subject) DO UPDATE SET keep = '', epoch = excluded.epoch`, subject, keep, int64(epoch+1)))
			if err != nil {
				return err
			}
		} else if err := a.revoked(a.sessions.RevokeSubject(ctx, u.st.sessions, subject, keep, u.now)); err != nil {
			return err
		}
		codes = u.codes
		return raiseEpoch(ctx, u.tx, subject)
	})
	if err != nil {
		return err
	}
	if counted != nil {
		return counted.err
	}
	// The change has committed. A client that hangs up now must not leave the revoke undone.
	ctx, cancel := a.detached(ctx)
	defer cancel()
	err = a.settle(ctx, subject)
	if err != nil && len(codes) > 0 {
		return &unfinished{codes: codes, err: err}
	}
	return err
}

// revoked passes on the error of a revocation, except that its event was lost: the
// sessions have ended then, and rolling back would bring them to life again.
func (a *app) revoked(_ int, err error) error {
	if errors.Is(err, audit.ErrNotRecorded) {
		a.log.Error("sessions were revoked and the event is lost", "error", err)
		return nil
	}
	return err
}

// settle runs the revoke that is owed for the subject, if one is.
func (a *app) settle(ctx context.Context, subject string) error {
	if !a.split() {
		return nil
	}
	var keep string
	var epoch int64
	err := a.db.QueryRowContext(ctx, `SELECT keep, epoch FROM owed_revokes WHERE subject = $1`, subject).Scan(&keep, &epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read an owed revoke: %w", err)
	}
	err = a.revoked(a.sessions.RevokeSubject(ctx, a.sessionStore, subject, keep, a.now()))
	if err != nil {
		return err
	}
	// The epoch names the change: the row of a later one stays.
	_, err = changed(ctx, a.db, `DELETE FROM owed_revokes WHERE subject = $1 AND epoch = $2`, subject, epoch)
	return err
}

// detached is a context for what must happen although the client has gone.
func (a *app) detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Limits.Request)
}

// discardChallenges ends the open second steps of the account. A change of a password, a
// replaced sheet and a removed factor do this; a proof given before them must not finish a
// sign-in after them. It is part of the change: ended before it, they could begin again on
// what the change is about to replace, and after it a crash would leave them.
func (u *unit) discardChallenges(ctx context.Context) error {
	return u.app.challenges.Discard(ctx, u.st.challenges, u.before.user.ID, u.now)
}

// invalidateLinks ends every link that was mailed before the change.
func (u *unit) invalidateLinks(ctx context.Context) error {
	return u.app.invalidateLinks(ctx, u.st.tokens, u.before.user.ID, u.now)
}

// addedSheet gives the account a recovery sheet when it has none, so that its first factor
// never becomes the only way in. It returns the codes to show and the proof of the sheet.
func (u *unit) addedSheet(ctx context.Context) ([]string, []amr.Proof, error) {
	if u.before.sheet != nil {
		return nil, nil, nil
	}
	return u.newSheet(ctx)
}

func (u *unit) newSheet(ctx context.Context) ([]string, []amr.Proof, error) {
	made, err := u.app.codes.Generate(ctx, u.st.recovery, u.before.user.ID, u.now)
	if err != nil {
		return nil, nil, err
	}
	shown := make([]string, len(made.Codes))
	for i, c := range made.Codes {
		shown[i] = c.Reveal()
	}
	u.codes = shown
	return shown, []amr.Proof{{Kind: amr.RecoveryInput, ID: []byte(made.SheetID)}}, nil
}

// factorRemoved settles what a removed second factor leaves behind. after is what the
// account still holds.
//
//   - Nothing: the recovery sheet goes too.
//   - Only the carried factor that nothing can verify: it is consumed. The step-up has just
//     proved a real factor, and without this only an operator could let the owner in again.
//   - Only passkeys that are marked or not confirmed, or an authenticator that is off:
//     refused, unless the removed one could prove nothing either and the account is no worse
//     off.
func (u *unit) factorRemoved(ctx context.Context, usableRemoved bool) error {
	after, err := u.app.holdingsIn(ctx, u.tx, u.before.user.ID)
	if err != nil {
		return err
	}
	if after.usableKey() || after.enabledCode() {
		return nil
	}
	if len(after.keys) > 0 || after.code != nil {
		if usableRemoved {
			return refuse(http.StatusConflict, "only_suspended_left", "This would leave only second factors that cannot sign you in. Remove those first.")
		}
		return nil
	}
	err = consumeCarried(ctx, u.tx, &after.user)
	if err != nil {
		return err
	}
	return u.app.codes.Remove(ctx, u.st.recovery, u.before.user.ID, u.now)
}

// assertion runs one WebAuthn assertion in a transaction.
//
// The flow is taken first and outside, so that no rollback makes it usable again. The
// transaction outlives a client that hangs up, and it commits when the ceremony found a
// clone: rolled back, the mark is gone and the clone signs in. A new mark is a credential
// change, so it raises the epoch; a mark that was there raises nothing, or whoever holds
// the clone could end the owner's sessions as often as they like.
func (a *app) assertion(ctx context.Context, flowID, kind string,
	fn func(ctx context.Context, flows store.FlowStore, st stores) (webauthn.Verified, error),
) (webauthn.Verified, error) {
	ctx, cancel := a.detached(ctx)
	defer cancel()
	taken := store.TakeFirst(ctx, a.unbound.flows, flowID, kind, a.now())
	var verified webauthn.Verified
	var clone *webauthn.CloneSuspectedError
	err := a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		var err error
		verified, err = fn(ctx, taken, st)
		if !errors.As(err, &clone) {
			return err
		}
		if !clone.New {
			return nil
		}
		return a.tellOfClone(ctx, tx, clone.Subject)
	})
	switch {
	case clone == nil && err != nil:
		return webauthn.Verified{}, err
	case clone == nil:
		return verified, nil
	case err != nil && clone.New:
		// The mark did not commit. It is written again before anything is answered.
		if markErr := a.markAgain(ctx, clone); markErr != nil && !errors.Is(markErr, errAlreadyMarked) {
			return webauthn.Verified{}, fmt.Errorf("a clone mark is lost: %w", errors.Join(err, markErr))
		}
	}
	return webauthn.Verified{}, clone
}

func (a *app) tellOfClone(ctx context.Context, tx *sql.Tx, subject string) error {
	if err := raiseEpoch(ctx, tx, subject); err != nil {
		return err
	}
	u, err := userByID(ctx, tx, subject)
	if err != nil {
		return err
	}
	return a.notify(ctx, tx, &u, noticeClone)
}

// markAgain writes a mark that was rolled back, unless somebody has written it since, and
// takes the user's row first.
func (a *app) markAgain(ctx context.Context, clone *webauthn.CloneSuspectedError) error {
	return a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		if err := raiseEpoch(ctx, tx, clone.Subject); err != nil {
			return err
		}
		h, err := a.holdingsIn(ctx, tx, clone.Subject)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(h.keys, func(c webauthn.Credential) bool {
			return slices.Equal(c.ID, clone.CredentialID) && !c.CloneSuspectedAt.IsZero()
		}) {
			return errAlreadyMarked
		}
		err = st.passkeys.MarkCloneSuspected(ctx, clone.Subject, clone.CredentialID, a.now())
		if err != nil {
			return err
		}
		return a.notify(ctx, tx, &h.user, noticeClone)
	})
}

var errAlreadyMarked = errors.New("the credential is marked already")

// kept is what a request proved, for the session that goes on after its change.
type kept struct {
	proven []challenge.Proven
	// held says that one of the proofs is of a credential the subject held before the
	// change. Only that moves AuthTime. A code of an authenticator just enrolled does not:
	// each change would otherwise restart every window that is measured from it.
	held bool
}

func provenBy(p amr.Proof, by ...amr.Method) []challenge.Proven {
	return []challenge.Proven{{Methods: by, Proof: p}}
}

// reauthenticate keeps the acting session after a change that came with a proof. It
// reports false when the session ended instead: the person signs in again.
func (a *app) reauthenticate(ctx context.Context, w http.ResponseWriter, r *http.Request, s session.Session, k kept) bool {
	ctx, cancel := a.detached(ctx)
	defer cancel()
	issued, err := func() (session.Issued, error) {
		since, err := a.sessions.Fingerprint(ctx, a, s.Subject)
		if err != nil {
			return session.Issued{}, err
		}
		state, err := a.CredentialState(ctx, s.Subject)
		if err != nil {
			return session.Issued{}, err
		}
		now := a.now()
		req := session.ReauthRequest{Family: s.Family, Subject: s.Subject, Since: since, AuthTime: s.AuthTime}
		req.Methods, req.Proofs = surviving(&s, k.proven, state)
		req.UserVerified = verifiedNow(k.proven)
		if k.held {
			req.AuthTime = now
		}
		return a.sessions.Reauthenticate(ctx, a.sessionStore, a, a, req, now)
	}()
	return a.handOut(ctx, w, r, &s, issued, err)
}

// restamp keeps the acting session after it added a credential without a proof. It raises
// nothing that the session proves.
func (a *app) restamp(ctx context.Context, w http.ResponseWriter, r *http.Request, s session.Session, before *holdings, added []amr.Proof) bool {
	ctx, cancel := a.detached(ctx)
	defer cancel()
	issued, err := a.sessions.Restamp(ctx, a.sessionStore, a, a, session.RestampRequest{
		Family: s.Family, Subject: s.Subject, Before: before.state, Added: added,
	}, a.now())
	return a.handOut(ctx, w, r, &s, issued, err)
}

// handOut writes the cookie of a session that goes on, or ends it. An error may have left
// a session whose new token nobody holds, so there is no third way.
func (a *app) handOut(ctx context.Context, w http.ResponseWriter, r *http.Request, s *session.Session, issued session.Issued, err error) bool {
	if err == nil {
		err = a.cookie.Set(w, r, issued.Token, issued.Session.ExpiresAt, a.now())
	}
	if err == nil {
		return true
	}
	if !errors.Is(err, session.ErrRefused) {
		a.log.Error("a session could not be kept", "error", err)
	}
	a.end(ctx, w, r, s)
	return false
}

// end revokes the acting session and clears its cookie. When the revoke fails the stamp of
// the session still refuses it, since the change raised the epoch.
func (a *app) end(ctx context.Context, w http.ResponseWriter, r *http.Request, s *session.Session) {
	if err := a.sessions.Revoke(ctx, a.sessionStore, s.Subject, s.Family, a.now()); err != nil {
		a.log.Error("a session could not be revoked", "error", err)
	}
	a.clear(w, r)
}

func (a *app) clear(w http.ResponseWriter, r *http.Request) {
	if err := a.cookie.Clear(w, r); err != nil {
		a.log.Error("a cookie could not be cleared", "error", err)
	}
}

// verifiedNow names the passkey that verified the user in this request, if one did. A session
// gains mfa only by that name, and keeps it only so once one of its passkeys is gone. A
// request may be stepped up with the passkey it removes: that one is no longer among the
// proofs, and the session manager ignores it.
func verifiedNow(proven []challenge.Proven) amr.Proof {
	for _, p := range proven {
		if p.Proof.Kind == amr.PasskeyInput && slices.Contains(p.Methods, amr.MFA) {
			return p.Proof
		}
	}
	return amr.Proof{}
}

// surviving is what a session goes on with: its own methods and proofs, less those whose
// credential is gone, and what this request proved, less the same. It takes away and never
// adds: a list built from what the subject holds would pass every check and prove nothing.
func surviving(s *session.Session, proven []challenge.Proven, state amr.CredentialState) ([]amr.Method, []amr.Proof) {
	var methods []amr.Method
	var proofs []amr.Proof
	add := func(p amr.Proof, by []amr.Method) {
		if !state.Of(p.Kind).Contains(p.ID) {
			return
		}
		if !slices.ContainsFunc(proofs, func(o amr.Proof) bool { return o.Kind == p.Kind && slices.Equal(o.ID, p.ID) }) {
			proofs = append(proofs, p)
		}
		for _, m := range by {
			if !slices.Contains(methods, m) {
				methods = append(methods, m)
			}
		}
	}
	lostKey := slices.ContainsFunc(s.Proofs, func(p amr.Proof) bool {
		return p.Kind == amr.PasskeyInput && !state.Of(p.Kind).Contains(p.ID)
	})
	for _, p := range s.Proofs {
		var by []amr.Method
		for _, m := range s.Methods {
			// Which of two passkeys verified the user is not recorded, so mfa goes with the first
			// one that is gone.
			if policy.Factors[m].Input == p.Kind || m == amr.MFA && p.Kind == amr.PasskeyInput && !lostKey {
				by = append(by, m)
			}
		}
		add(p, by)
	}
	for _, p := range proven {
		add(p.Proof, p.Methods)
	}
	return methods, proofs
}
