package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// unknownSubject is what an address without an account is looked up as. No account has
// this id, since every id is 26 random characters.
const unknownSubject = "nobody"

// The values of users.disabled.
const (
	active  = 0
	blocked = 1
	erasing = 2
)

type user struct {
	ID          string
	Address     string
	Verified    bool
	Disabled    int
	Encoded     string // "" is no password
	Version     uint64
	Invalidated bool
	Epoch       uint64
	Review      bool
	Carried     carried
}

// carried is a second factor that another system left and this one cannot verify yet.
type carried struct {
	Value    string // base32, as the other system wrote it
	Enabled  bool
	Consumed string // the id of the value that was consumed, "" for none
}

// id names the carried value. It is stable, so the fingerprint of the subject is, and it
// is no way back to the value, which has at least 80 random bits.
func (c carried) id(subject string) string {
	sum := sha256.Sum256(keyring.Frame([]byte("carried"), []byte(subject), []byte(c.Value)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// unconverted is the id of a carried factor that is still in force, nil when there is
// none. The placeholder is derived, so it ends when its source is consumed, and a value
// that differs from the consumed one is held again.
func (u *user) unconverted() []byte {
	if !u.Carried.Enabled || u.Carried.Value == "" {
		return nil
	}
	id := u.Carried.id(u.ID)
	if id == u.Carried.Consumed {
		return nil
	}
	return []byte(id)
}

// normalize is applied to an address before it is stored, looked up or counted: two
// spellings of one address must share an account and a budget. It reports false for what no
// account can have. That is stricter than the grammar of mail: a colon, for one, cannot be
// part of the name an authenticator app shows, and what does not print (a control, a zero-width
// or a direction character) would let a stranger write to the screen that shows the address.
//
// The final dot of a domain names the root and changes nothing, so it goes. A domain outside
// ASCII is refused: mail systems take its spellings, the A-label among them, to one mailbox
// (RFC 5890). A real application maps it to its A-label instead, for which this program has no
// package.
func normalize(address string) (string, bool) {
	valid := utf8.ValidString(address) && !changesLetter(address) // before ToLower, which replaces what is not
	address = strings.ToLower(strings.TrimSpace(address))
	local, domain, found := strings.Cut(address, "@")
	if found {
		domain = strings.TrimSuffix(domain, ".")
		address = local + "@" + domain
	}
	ok := valid && found && local != "" && plainDomain(domain) && len(address) <= 254 &&
		!strings.ContainsFunc(address, func(r rune) bool { return r == ' ' || !unicode.IsPrint(r) || strings.ContainsRune(`":;<>()[],\`, r) })
	return address, ok
}

// plainDomain reports a lowercase domain of ASCII letters, digits and hyphens. No label is
// empty: a dot before the final one would be another spelling.
func plainDomain(domain string) bool {
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// changesLetter reports a character that lowercasing turns into a letter it is not a capital
// of, as U+212A turns into "k" and U+212B into U+00E5: the address would become that of
// another mailbox.
func changesLetter(address string) bool {
	return strings.ContainsFunc(address, func(r rune) bool {
		lower := unicode.ToLower(r)
		return lower != r && unicode.ToUpper(lower) != r
	})
}

const userColumns = `SELECT id, address, verified, disabled, password, password_version, password_invalidated,
  credential_epoch, review, carried_value, carried_enabled, carried_consumed FROM users WHERE `

// userByID and userByAddress answer store.ErrNotFound for no such account.
func userByID(ctx context.Context, q sqlstore.DBTX, id string) (user, error) {
	return scanUser(q.QueryRowContext(ctx, userColumns+`id = $1`, id))
}

func userByAddress(ctx context.Context, q sqlstore.DBTX, address string) (user, error) {
	return scanUser(q.QueryRowContext(ctx, userColumns+`address = $1`, address))
}

func scanUser(row *sql.Row) (user, error) {
	var u user
	err := row.Scan(&u.ID, &u.Address, &u.Verified, &u.Disabled, &u.Encoded, &u.Version, &u.Invalidated,
		&u.Epoch, &u.Review, &u.Carried.Value, &u.Carried.Enabled, &u.Carried.Consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return user{}, store.ErrNotFound
	}
	if err != nil {
		return user{}, fmt.Errorf("read a user: %w", err)
	}
	return u, nil
}

// addUser reports false when the address is taken.
func addUser(ctx context.Context, q sqlstore.DBTX, u *user) (bool, error) {
	return changed(ctx, q, `INSERT INTO users (id, address, verified, disabled, password, password_version, password_invalidated,
  credential_epoch, review, carried_value, carried_enabled, carried_consumed)
VALUES ($1, $2, $3, $4, $5, $6, 0, 1, 0, $7, $8, '') ON CONFLICT (address) DO NOTHING`,
		u.ID, u.Address, number(u.Verified), u.Disabled, u.Encoded, int64(u.Version), u.Carried.Value, number(u.Carried.Enabled))
}

// passwordOf reads the string, its version and whether it was invalidated in one read:
// an old string never meets a new version. An unknown account answers as one without a
// password does.
func passwordOf(ctx context.Context, q sqlstore.DBTX, id string) (user, error) {
	u := user{ID: id}
	err := q.QueryRowContext(ctx, `SELECT password, password_version, password_invalidated FROM users WHERE id = $1`, id).
		Scan(&u.Encoded, &u.Version, &u.Invalidated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return user{}, fmt.Errorf("read a password: %w", err)
	}
	return u, nil
}

// writePassword sets, changes or removes a password. It is the write of a decision made
// on the version and the address the caller read, so it names both.
func writePassword(ctx context.Context, q sqlstore.DBTX, id, address string, version uint64, encoded string) (bool, error) {
	return changed(ctx, q, `UPDATE users SET password = $1, password_version = password_version + 1, password_invalidated = 0
WHERE id = $2 AND address = $3 AND password_version = $4`, encoded, id, address, int64(version))
}

// invalidatePassword keeps the string and stops it from signing anybody in.
func invalidatePassword(ctx context.Context, q sqlstore.DBTX, id string, version uint64) (bool, error) {
	return changed(ctx, q, `UPDATE users SET password_version = password_version + 1, password_invalidated = 1
WHERE id = $1 AND password_version = $2`, id, int64(version))
}

// swapPassword keeps a rehash. It changes the string and nothing else: not the version,
// and not the epoch.
func swapPassword(ctx context.Context, q sqlstore.DBTX, id, old, encoded string) (bool, error) {
	if old == "" {
		return false, nil // no password is no string to swap
	}
	return changed(ctx, q, `UPDATE users SET password = $1 WHERE id = $2 AND password = $3`, encoded, id, old)
}

// lockUser takes the row of the user for the rest of the transaction, while the epoch is
// still the one the caller decided on. It is the first statement of every credential
// change, so two changes of one account stand in line and the second one is refused.
func lockUser(ctx context.Context, q sqlstore.DBTX, id string, epoch uint64) (bool, error) {
	return changed(ctx, q, `UPDATE users SET credential_epoch = credential_epoch WHERE id = $1 AND credential_epoch = $2`, id, int64(epoch))
}

// raiseEpoch is the last write of a credential change.
func raiseEpoch(ctx context.Context, q sqlstore.DBTX, id string) error {
	return one(changed(ctx, q, `UPDATE users SET credential_epoch = credential_epoch + 1 WHERE id = $1`, id))
}

// consumeCarried ends the carried factor, if one is in force. The id that is kept names it from
// then on. The value goes: it is a secret in clear, and nothing reads it any more.
func consumeCarried(ctx context.Context, q sqlstore.DBTX, u *user) error {
	if u.unconverted() == nil {
		return nil
	}
	return one(changed(ctx, q, `UPDATE users SET carried_consumed = $1, carried_value = '' WHERE id = $2`, u.Carried.id(u.ID), u.ID))
}

// opening is a change that a later request completes.
type opening struct {
	ID, Subject, Family, Action string
	Epoch                       uint64 // the one the step-up read
	ExpiresAt                   time.Time
}

func putOpening(ctx context.Context, q sqlstore.DBTX, o *opening) error {
	return one(changed(ctx, q, `INSERT INTO opened (id, subject, family, action, epoch, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		o.ID, o.Subject, o.Family, o.Action, int64(o.Epoch), o.ExpiresAt.UnixMicro()))
}

// getOpening answers store.ErrNotFound for one that is unknown, expired or another
// subject's.
func getOpening(ctx context.Context, q sqlstore.DBTX, id, subject string, now time.Time) (opening, error) {
	o := opening{ID: id, Subject: subject}
	var expires int64
	err := q.QueryRowContext(ctx, `SELECT family, action, epoch, expires_at FROM opened WHERE id = $1 AND subject = $2 AND expires_at > $3`,
		id, subject, now.UnixMicro()).Scan(&o.Family, &o.Action, &o.Epoch, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return opening{}, store.ErrNotFound
	}
	if err != nil {
		return opening{}, fmt.Errorf("read an opened change: %w", err)
	}
	o.ExpiresAt = time.UnixMicro(expires)
	return o, nil
}

func dropOpening(ctx context.Context, q sqlstore.DBTX, id string) error {
	_, err := changed(ctx, q, `DELETE FROM opened WHERE id = $1`, id)
	return err
}

// link is one identity at a provider that signs in to an account.
type link struct {
	ID, Subject                string
	Provider, Issuer, Identity string
	CreatedAt                  time.Time
}

const linkColumns = `SELECT id, subject, provider, issuer, identity, created_at FROM links WHERE `

func scanLink(scan func(into ...any) error) (link, error) {
	var l link
	var created int64
	err := scan(&l.ID, &l.Subject, &l.Provider, &l.Issuer, &l.Identity, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return link{}, store.ErrNotFound
	}
	if err != nil {
		return link{}, fmt.Errorf("read a linked identity: %w", err)
	}
	l.CreatedAt = time.UnixMicro(created)
	return l, nil
}

// linkOf finds the link of an identity: by provider, issuer and subject, and by nothing else.
// It answers store.ErrNotFound for none.
func linkOf(ctx context.Context, q sqlstore.DBTX, provider, issuer, identity string) (link, error) {
	return scanLink(q.QueryRowContext(ctx, linkColumns+`provider = $1 AND issuer = $2 AND identity = $3`, provider, issuer, identity).Scan)
}

func linksOf(ctx context.Context, q sqlstore.DBTX, subject string) ([]link, error) {
	rows, err := q.QueryContext(ctx, linkColumns+`subject = $1 ORDER BY created_at, id`, subject)
	if err != nil {
		return nil, fmt.Errorf("read the linked identities: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err has the error of the read
	var out []link
	for rows.Next() {
		l, scanErr := scanLink(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// addLink reports false when the identity is linked already, to whichever account. The unique
// index decides and no read before it: two accounts can ask at once.
func addLink(ctx context.Context, q sqlstore.DBTX, l *link) (bool, error) {
	return changed(ctx, q, `INSERT INTO links (id, subject, provider, issuer, identity, created_at)
VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (provider, issuer, identity) DO NOTHING`,
		l.ID, l.Subject, l.Provider, l.Issuer, l.Identity, l.CreatedAt.UnixMicro())
}

// changed runs a statement and reports whether it changed a row.
func changed(ctx context.Context, q sqlstore.DBTX, statement string, args ...any) (bool, error) {
	res, err := q.ExecContext(ctx, statement, args...)
	if err != nil {
		return false, fmt.Errorf("%.40s: %w", statement, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("%.40s: %w", statement, err)
	}
	return n > 0, nil
}

// one turns a write that found no row into an error, where the row must be there.
func one(ok bool, err error) error {
	if err == nil && !ok {
		return errors.New("a row that must be there is not")
	}
	return err
}

func number(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
