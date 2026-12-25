package webauthnstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// maxID is the longest credential id that WebAuthn allows, in bytes.
const maxID = 1023

// CredentialStore is a [webauthn.CredentialStore]. It reads no clock.
type CredentialStore struct{ base }

var _ webauthn.CredentialStore = (*CredentialStore)(nil)

// NewCredentialStore returns a CredentialStore on h.
func NewCredentialStore(h sqlstore.Handle) (*CredentialStore, error) {
	b, err := newBase("NewCredentialStore", h)
	if err != nil {
		return nil, err
	}
	return &CredentialStore{base: b}, nil
}

// querier answers an error for a nil store, whose base has no address to take.
func (s *CredentialStore) querier() (sqlstore.DBTX, error) {
	if s == nil {
		return (*base)(nil).querier()
	}
	return s.base.querier()
}

var insertPasskey = sqlkit.Q(`INSERT INTO goauth_webauthn_credentials
  (credential_id, subject, rp_id, version, public_key, algorithm, aaguid, transports, sign_count,
   backup_eligible, backup_state, uv_initialized, confirmation, discoverable, created_at, last_used_at, clone_suspected_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (credential_id) DO NOTHING`)

// Insert stores a new credential. It answers [store.ErrDuplicate] when any subject
// holds the credential id, and for nothing else. It refuses an id that is empty or
// longer than 1023 bytes, an empty public key, a Confirmation that is neither
// Confirmed nor Unconfirmed, and a zero CreatedAt.
func (s *CredentialStore) Insert(ctx context.Context, c webauthn.Credential) error {
	const method = "CredentialStore.Insert"
	if _, err := s.querier(); err != nil {
		return wrap(method, err)
	}
	args, err := encode(&c)
	if err != nil {
		return wrap(method, err)
	}
	err = s.locked(ctx, c.Subject, func(ctx context.Context, q sqlstore.DBTX) error {
		return changeOne(ctx, q, store.ErrDuplicate, s.text(insertPasskey), args...)
	})
	if err != nil {
		return wrap(method, err)
	}
	return nil
}

// encode returns the columns of c in the order of insertPasskey, or why c cannot
// be stored.
func encode(c *webauthn.Credential) ([]any, error) {
	createdAt, err := sqlkit.Instant(c.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("created at: %w", err)
	}
	if subjectErr := sqlkit.CheckSubject(c.Subject); subjectErr != nil {
		return nil, subjectErr
	}
	switch {
	case len(c.ID) == 0 || len(c.ID) > maxID:
		return nil, errors.New("a credential id is 1 to 1023 bytes")
	case len(c.PublicKey) == 0:
		return nil, errors.New("empty public key")
	case c.Confirmation != webauthn.Confirmed && c.Confirmation != webauthn.Unconfirmed:
		return nil, fmt.Errorf("unknown confirmation %d", c.Confirmation)
	}
	if rpErr := sqlkit.CheckText("RP ID", c.RPID); rpErr != nil {
		return nil, rpErr
	}
	transports, err := encodeTransports(c.Transports)
	if err != nil {
		return nil, err
	}
	lastUsedAt, err := sqlkit.OptionalInstant(c.LastUsedAt)
	if err != nil {
		return nil, fmt.Errorf("last used at: %w", err)
	}
	cloneSuspectedAt, err := sqlkit.OptionalInstant(c.CloneSuspectedAt)
	if err != nil {
		return nil, fmt.Errorf("clone suspected at: %w", err)
	}
	var discoverable sql.NullInt64
	if c.Discoverable != nil {
		discoverable = sql.NullInt64{Int64: sqlkit.Bool(*c.Discoverable), Valid: true}
	}
	return []any{
		c.ID, c.Subject, c.RPID, int64(c.Version), c.PublicKey, int64(c.Algorithm), c.AAGUID[:], transports, int64(c.SignCount),
		sqlkit.Bool(c.BackupEligible), sqlkit.Bool(c.BackupState), sqlkit.Bool(c.UVInitialized), int64(c.Confirmation),
		discoverable, createdAt, lastUsedAt, cloneSuspectedAt,
	}, nil
}

// encodeTransports writes nil and none alike as [], never as null.
func encodeTransports(transports []string) (string, error) {
	for _, transport := range transports {
		if !utf8.ValidString(transport) { // encoding/json would store another text
			return "", errors.New("a transport is not valid UTF-8")
		}
	}
	if transports == nil {
		transports = []string{}
	}
	b, err := json.Marshal(transports)
	if err != nil {
		return "", fmt.Errorf("transports: %w", err)
	}
	return string(b), nil
}

// decodeTransports accepts one array of strings and nothing else. encoding/json
// takes a null for an empty string, hence the pointers.
func decodeTransports(text string) ([]string, error) {
	var stored []*string
	if err := json.Unmarshal([]byte(text), &stored); err != nil {
		return nil, fmt.Errorf("transports: %w", err)
	}
	if stored == nil {
		return nil, errors.New("transports: null where a list is stored")
	}
	var transports []string
	for _, transport := range stored {
		if transport == nil {
			return nil, errors.New("transports: a null in the list")
		}
		transports = append(transports, *transport)
	}
	return transports, nil
}

var listPasskeys = sqlkit.Q(`SELECT credential_id, subject, rp_id, version, public_key, algorithm, aaguid, transports, sign_count,
  backup_eligible, backup_state, uv_initialized, confirmation, discoverable, created_at, last_used_at, clone_suspected_at
FROM goauth_webauthn_credentials WHERE subject = ? AND rp_id = ?`)

// List returns the subject's credentials for this RP ID, in no order. A row that
// does not decode fails the call: no credential is returned beside it.
func (s *CredentialStore) List(ctx context.Context, subject, rpID string) ([]webauthn.Credential, error) {
	const method = "CredentialStore.List"
	q, err := s.querier()
	if err != nil {
		return nil, wrap(method, err)
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return nil, wrap(method, err)
	}
	if err = sqlkit.CheckText("RP ID", rpID); err != nil {
		return nil, wrap(method, err)
	}
	rows, err := q.QueryContext(ctx, s.text(listPasskeys), subject, rpID)
	if err != nil {
		return nil, wrap(method, err)
	}
	creds, err := decodeAll(rows)
	if err = errors.Join(err, rows.Close()); err != nil {
		return nil, wrap(method, err)
	}
	return creds, nil
}

func decodeAll(rows *sql.Rows) ([]webauthn.Credential, error) {
	var creds []webauthn.Credential
	for rows.Next() {
		c, err := decode(rows)
		if err != nil {
			return nil, fmt.Errorf("a stored credential: %w", err)
		}
		creds = append(creds, c)
	}
	return creds, rows.Err()
}

// decode reads one row of listPasskeys. Scan refuses a version and a counter that
// their Go types cannot hold.
func decode(rows *sql.Rows) (webauthn.Credential, error) {
	var (
		c                                   webauthn.Credential
		aaguid                              []byte
		transports                          string
		eligible, backedUp, uv, confirmed   int64
		discoverable, lastUsedAt, suspected sql.NullInt64
		createdAt                           int64
	)
	if err := rows.Scan(&c.ID, &c.Subject, &c.RPID, &c.Version, &c.PublicKey, &c.Algorithm, &aaguid, &transports, &c.SignCount,
		&eligible, &backedUp, &uv, &confirmed, &discoverable, &createdAt, &lastUsedAt, &suspected); err != nil {
		return webauthn.Credential{}, err
	}
	if len(aaguid) != len(c.AAGUID) {
		return webauthn.Credential{}, fmt.Errorf("an AAGUID of %d bytes", len(aaguid))
	}
	copy(c.AAGUID[:], aaguid)
	var err error
	if c.Transports, err = decodeTransports(transports); err != nil {
		return webauthn.Credential{}, err
	}
	for _, flag := range []struct {
		column string
		stored int64
		into   *bool
	}{
		{"backup_eligible", eligible, &c.BackupEligible},
		{"backup_state", backedUp, &c.BackupState},
		{"uv_initialized", uv, &c.UVInitialized},
	} {
		if *flag.into, err = sqlkit.ReadBool(flag.stored); err != nil {
			return webauthn.Credential{}, fmt.Errorf("%s: %w", flag.column, err)
		}
	}
	if discoverable.Valid {
		known, readErr := sqlkit.ReadBool(discoverable.Int64)
		if readErr != nil {
			return webauthn.Credential{}, fmt.Errorf("discoverable: %w", readErr)
		}
		c.Discoverable = &known
	}
	switch confirmed {
	case int64(webauthn.Confirmed):
		c.Confirmation = webauthn.Confirmed
	case int64(webauthn.Unconfirmed):
		c.Confirmation = webauthn.Unconfirmed
	default:
		return webauthn.Credential{}, fmt.Errorf("unknown confirmation %d", confirmed)
	}
	c.CreatedAt = sqlkit.Time(createdAt)
	c.LastUsedAt = sqlkit.OptionalTime(lastUsedAt)
	c.CloneSuspectedAt = sqlkit.OptionalTime(suspected)
	return c, nil
}

var recordAssertion = sqlkit.Q(`UPDATE goauth_webauthn_credentials SET sign_count = ?, backup_eligible = ?, backup_state = ?,
  version = ?, last_used_at = ?, uv_initialized = CASE WHEN ? = 1 THEN 1 ELSE uv_initialized END
WHERE subject = ? AND credential_id = ? AND sign_count = ?`)

// RecordAssertion applies one verified assertion while the stored counter still
// equals u.PrevSignCount. It answers false when it does not, and when the subject
// holds no such credential. It raises UVInitialized and never lowers it, and it
// touches neither the clone mark nor the confirmation.
func (s *CredentialStore) RecordAssertion(ctx context.Context, u webauthn.AssertionUpdate) (applied bool, err error) {
	const method = "CredentialStore.RecordAssertion"
	q, err := s.querier()
	if err != nil {
		return false, wrap(method, err)
	}
	at, err := sqlkit.Instant(u.At)
	if err != nil {
		return false, wrap(method, fmt.Errorf("at: %w", err))
	}
	if err = sqlkit.CheckSubject(u.Subject); err != nil {
		return false, wrap(method, err)
	}
	notApplied := errors.New("not applied")
	err = changeOne(ctx, q, notApplied, s.text(recordAssertion),
		int64(u.SignCount), sqlkit.Bool(u.BackupEligible), sqlkit.Bool(u.BackupState), int64(u.Version), at,
		sqlkit.Bool(u.UVInitialized), u.Subject, u.CredentialID, int64(u.PrevSignCount))
	switch {
	case errors.Is(err, notApplied):
		return false, nil
	case err != nil:
		return false, wrap(method, err)
	}
	return true, nil
}

var markCloneSuspected = sqlkit.Q(`UPDATE goauth_webauthn_credentials SET clone_suspected_at = ?
WHERE subject = ? AND credential_id = ?`)

// MarkCloneSuspected suspends one credential of the subject from at on, else
// [store.ErrNotFound]. On a handle bound to a transaction the mark is kept only when
// that transaction commits.
func (s *CredentialStore) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	const method = "CredentialStore.MarkCloneSuspected"
	q, err := s.querier()
	if err != nil {
		return wrap(method, err)
	}
	suspectedAt, err := sqlkit.Instant(at)
	if err != nil {
		return wrap(method, fmt.Errorf("at: %w", err))
	}
	return s.update(ctx, method, q, subject, s.text(markCloneSuspected), suspectedAt, subject, id)
}

// update runs a single statement on one credential of the subject, and answers
// store.ErrNotFound when the subject does not hold it.
func (s *CredentialStore) update(ctx context.Context, method string, q sqlstore.DBTX, subject, query string, args ...any) error {
	if err := sqlkit.CheckSubject(subject); err != nil {
		return wrap(method, err)
	}
	if err := changeOne(ctx, q, store.ErrNotFound, query, args...); err != nil {
		return wrap(method, err)
	}
	return nil
}

var clearCloneSuspected = sqlkit.Q(`UPDATE goauth_webauthn_credentials SET clone_suspected_at = NULL
WHERE subject = ? AND credential_id = ?`)

// ClearCloneSuspected removes the mark after the application has dealt with it, else
// [store.ErrNotFound]. End the subject's sessions first.
func (s *CredentialStore) ClearCloneSuspected(ctx context.Context, subject string, id []byte) error {
	const method = "CredentialStore.ClearCloneSuspected"
	q, err := s.querier()
	if err != nil {
		return wrap(method, err)
	}
	return s.update(ctx, method, q, subject, s.text(clearCloneSuspected), subject, id)
}

var confirmPasskey = sqlkit.Q(`UPDATE goauth_webauthn_credentials SET confirmation = 1
WHERE subject = ? AND credential_id = ?`)

// Confirm marks a conditionally created credential as the owner's own, else
// [store.ErrNotFound]. Call it only behind a step-up that this credential cannot
// satisfy itself and an assertion of this very credential.
func (s *CredentialStore) Confirm(ctx context.Context, subject string, id []byte) error {
	const method = "CredentialStore.Confirm"
	q, err := s.querier()
	if err != nil {
		return wrap(method, err)
	}
	return s.update(ctx, method, q, subject, s.text(confirmPasskey), subject, id)
}

var deletePasskey = sqlkit.Q(`DELETE FROM goauth_webauthn_credentials WHERE subject = ? AND credential_id = ?`)

// Delete removes one credential of the subject, else [store.ErrNotFound].
func (s *CredentialStore) Delete(ctx context.Context, subject string, id []byte) error {
	const method = "CredentialStore.Delete"
	if _, err := s.querier(); err != nil {
		return wrap(method, err)
	}
	if err := sqlkit.CheckSubject(subject); err != nil {
		return wrap(method, err)
	}
	err := s.locked(ctx, subject, func(ctx context.Context, q sqlstore.DBTX) error {
		return changeOne(ctx, q, store.ErrNotFound, s.text(deletePasskey), subject, id)
	})
	if err != nil {
		return wrap(method, err)
	}
	return nil
}
