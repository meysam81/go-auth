package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
)

// ChallengeStore is a [challenge.Store]. It reads no clock. An expired challenge and a
// counter whose window has ended stay until [Sweep] removes them.
//
// Create, Spend, Charge and Refund are refused on a handle bound to a transaction. An id
// that no challenge can have is not found, as an unknown one is.
type ChallengeStore struct{ h Handle }

var _ challenge.Store = (*ChallengeStore)(nil)

// NewChallengeStore returns a ChallengeStore on h.
func NewChallengeStore(h Handle) (*ChallengeStore, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewChallengeStore", err)
	}
	return &ChallengeStore{h: h}, nil
}

func (s *ChallengeStore) handle() Handle {
	if s == nil {
		return Handle{}
	}
	return s.h
}

const challengeColumns = `id, token, subject, class, action, session, stage, methods, proofs, since, facts, ` +
	`attempts, created_at, expires_at, hard_expires_at`

var (
	putChallenge = sqlkit.Q(`INSERT INTO goauth_challenges (` + challengeColumns + `)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (subject, class, session) DO UPDATE SET
  id = excluded.id, token = excluded.token, action = excluded.action, stage = excluded.stage,
  methods = excluded.methods, proofs = excluded.proofs, since = excluded.since, facts = excluded.facts,
  attempts = excluded.attempts, created_at = excluded.created_at, expires_at = excluded.expires_at,
  hard_expires_at = excluded.hard_expires_at`)
	spendAttempt = sqlkit.Q(`UPDATE goauth_challenges SET attempts = attempts + 1
WHERE id = ? AND token = ? AND expires_at > ? AND attempts < ?
RETURNING ` + challengeColumns)
	takeFromCounter = sqlkit.Q(`INSERT INTO goauth_challenge_counters (subject, class, session, used, window_ends)
VALUES (?, ?, ?, 1, ?)
ON CONFLICT (subject, class, session) DO UPDATE SET
  used = CASE WHEN goauth_challenge_counters.window_ends <= ? THEN 1 ELSE goauth_challenge_counters.used + 1 END,
  window_ends = CASE WHEN goauth_challenge_counters.window_ends <= ?
    THEN excluded.window_ends ELSE goauth_challenge_counters.window_ends END
WHERE goauth_challenge_counters.window_ends <= ? OR goauth_challenge_counters.used < ?
RETURNING window_ends`)
	attemptsOf = sqlkit.Q(`SELECT attempts FROM goauth_challenges
WHERE id = ? AND token = ? AND expires_at > ?`)
	fullCounter = sqlkit.Q(`SELECT window_ends FROM goauth_challenge_counters
WHERE subject = ? AND class = ? AND session = ? AND window_ends > ? AND used >= ?`)
	clearSlot = sqlkit.Q(`DELETE FROM goauth_challenges
WHERE subject = ? AND class = ? AND session = ? AND id <> ?`)
	stepChallenge = sqlkit.Q(`UPDATE goauth_challenges
SET token = ?, class = ?, stage = ?, methods = ?, proofs = ?, facts = ?, expires_at = ?,
  attempts = CASE WHEN ? = 1 THEN 0 ELSE attempts END
WHERE id = ? AND token = ? AND expires_at > ? AND hard_expires_at >= ? AND subject = ? AND session = ?`)
	giveBack = sqlkit.Q(`UPDATE goauth_challenge_counters SET used = used - 1
WHERE subject = ? AND class = ? AND session = ? AND window_ends = ? AND used > 0`)
	consumeChallenge  = sqlkit.Q(`DELETE FROM goauth_challenges WHERE id = ? AND token = ? AND expires_at > ?`)
	discardChallenges = sqlkit.Q(`DELETE FROM goauth_challenges WHERE subject = ?`)
)

const challengeByDigest = `SELECT ` + challengeColumns + ` FROM goauth_challenges
WHERE token IN (...) AND expires_at > ?`

// Create stores r in place of any challenge of its subject, class and session.
func (s *ChallengeStore) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	const method = "ChallengeStore.Create"
	h := s.handle()
	if _, _, err := h.durableAt(method, "now", now); err != nil {
		return err
	}
	if err := sqlkit.CheckSubject(r.Subject); err != nil {
		return failed(method, err)
	}
	row, err := challengeArgs(&r)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) error {
		return sqlkit.ChangeOne(ctx, q, errGone, h.text(putChallenge), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// challengeArgs returns the columns of r in the order of challengeColumns.
func challengeArgs(r *challenge.Record) ([]any, error) {
	if err := sqlkit.CheckKey("id", r.ID); err != nil {
		return nil, err
	}
	if err := checkTexts([]named{{"action", r.Action}, {"session", r.Session}, {"stage", r.Stage}, {"since", string(r.Since)}}); err != nil {
		return nil, err
	}
	if r.Attempts < 0 {
		return nil, errors.New("attempts below 0")
	}
	methods, proofs, err := factArgs(r.Methods, r.Proofs)
	if err != nil {
		return nil, err
	}
	createdAt, err := instantOf("created at", r.CreatedAt)
	if err != nil {
		return nil, err
	}
	expiresAt, err := instantOf("expires at", r.ExpiresAt)
	if err != nil {
		return nil, err
	}
	hardExpiresAt, err := instantOf("hard expires at", r.HardExpiresAt)
	if err != nil {
		return nil, err
	}
	return []any{
		r.ID, blob(r.Token), r.Subject, int64(r.Class), r.Action, r.Session, r.Stage, methods, proofs, string(r.Since),
		blobOrNull(r.Facts), int64(r.Attempts), createdAt, expiresAt, hardExpiresAt,
	}, nil
}

type named struct{ name, text string }

func checkTexts(texts []named) error {
	for _, t := range texts {
		if err := sqlkit.CheckText(t.name, t.text); err != nil {
			return err
		}
	}
	return nil
}

// Find returns the live challenge that has one of the digests, or [store.ErrNotFound].
func (s *ChallengeStore) Find(ctx context.Context, tokens []keyring.Digest, now time.Time) (challenge.Record, error) {
	const method = "ChallengeStore.Find"
	h := s.handle()
	q, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return challenge.Record{}, err
	}
	if len(tokens) == 0 {
		return challenge.Record{}, failed(method, store.ErrNotFound)
	}
	statement := sqlkit.In(challengeByDigest, len(tokens))
	r, err := readChallenge(q.QueryRowContext(ctx, h.text(statement), append(digestArgs(tokens), at)...))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return challenge.Record{}, failed(method, store.ErrNotFound)
	case err != nil:
		return challenge.Record{}, failed(method, err)
	}
	return r, nil
}

// readChallenge decodes one row of challengeColumns.
func readChallenge(row *sql.Row) (challenge.Record, error) {
	var r challenge.Record
	var token, facts []byte
	var methods, proofs, since string
	var class, attempts, createdAt, expiresAt, hardExpiresAt sqlkit.Integer
	err := row.Scan(&r.ID, &token, &r.Subject, &class, &r.Action, &r.Session, &r.Stage, &methods, &proofs, &since, &facts,
		&attempts, &createdAt, &expiresAt, &hardExpiresAt)
	if err != nil {
		return challenge.Record{}, err
	}
	if class < sqlkit.Integer(challenge.SignIn) || class > sqlkit.Integer(challenge.Recovery) {
		return challenge.Record{}, errors.New("a stored class that this release does not know")
	}
	if r.Attempts, err = readCount(attempts); err != nil {
		return challenge.Record{}, err
	}
	if r.Methods, err = sqlkit.ReadStrings[amr.Method](methods); err != nil {
		return challenge.Record{}, err
	}
	if r.Proofs, err = readProofs(proofs); err != nil {
		return challenge.Record{}, err
	}
	r.Token, r.Class, r.Since, r.Facts = present(token), challenge.Class(class), amr.Fingerprint(since), present(facts)
	r.CreatedAt, r.ExpiresAt, r.HardExpiresAt = sqlkit.Time(int64(createdAt)), sqlkit.Time(int64(expiresAt)), sqlkit.Time(int64(hardExpiresAt))
	return r, nil
}

// counterArgs is a counter as the columns of its key.
func counterArgs(c challenge.Counter) []any {
	return []any{c.Subject, int64(c.Class), c.Session}
}

// budget is a charge that was checked.
type budget struct {
	counter challenge.Counter
	limit   int64
	ends    int64 // of the window it opens
}

// budgets checks the charges, the subject of each before anything else. A limit below 1
// is refused: the statement compares the limit with a counter that exists only, and
// would take from a fresh one although nothing is allowed.
func budgets(charges []challenge.Charge, now time.Time) ([]budget, error) {
	for _, c := range charges {
		if err := sqlkit.CheckSubject(c.Counter.Subject); err != nil {
			return nil, err
		}
	}
	list := make([]budget, len(charges))
	for i, c := range charges {
		if err := sqlkit.CheckText("session", c.Counter.Session); err != nil {
			return nil, err
		}
		if c.Limit < 1 {
			return nil, errors.New("a limit below 1")
		}
		ends, err := instantOf("end of the window", now.Add(c.Window))
		if err != nil {
			return nil, err
		}
		list[i] = budget{counter: c.Counter, limit: int64(c.Limit), ends: ends}
	}
	return list, nil
}

// errRefused ends a unit that found no attempt to take.
var errRefused = errors.New("no attempt left")

// take takes one attempt from each counter, in order, or answers errRefused.
func (h Handle) take(ctx context.Context, q DBTX, list []budget, at int64) ([]challenge.Receipt, error) {
	receipts := make([]challenge.Receipt, 0, len(list))
	for _, b := range list {
		var ends sqlkit.Integer
		found, err := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(takeFromCounter), append(counterArgs(b.counter), b.ends, at, at, at, b.limit)...), &ends)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, errRefused
		}
		receipts = append(receipts, challenge.Receipt{Counter: b.counter, WindowEnds: sqlkit.Time(int64(ends))})
	}
	return receipts, nil
}

// whyRefused reads which of the counters are full. One that was full can be free again
// by now: with none full, the answer is [challenge.OutcomeRefused].
func (h Handle) whyRefused(ctx context.Context, q DBTX, list []budget, at int64) (challenge.SpendResult, error) {
	var last sqlkit.Integer
	locked := false
	for _, b := range list {
		var ends sqlkit.Integer
		full, err := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(fullCounter), append(counterArgs(b.counter), at, b.limit)...), &ends)
		if err != nil {
			return challenge.SpendResult{}, err
		}
		switch {
		case !full:
		case !locked:
			locked, last = true, ends
		default:
			last = max(last, ends)
		}
	}
	if !locked {
		return challenge.SpendResult{Outcome: challenge.OutcomeRefused}, nil
	}
	return challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: sqlkit.Time(int64(last))}, nil
}

// Spend takes one attempt from the challenge and one from every charge, or from none.
func (s *ChallengeStore) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	const method = "ChallengeStore.Spend"
	h := s.handle()
	q, at, err := h.durableAt(method, "now", now)
	if err != nil {
		return challenge.SpendResult{}, err
	}
	list, err := budgets(r.Charges, now)
	if err != nil {
		return challenge.SpendResult{}, failed(method, err)
	}
	if sqlkit.CheckKey("id", r.ID) != nil {
		return challenge.SpendResult{Outcome: challenge.OutcomeRefused}, nil
	}
	result := challenge.SpendResult{Outcome: challenge.OutcomeSpent}
	err = h.Atomic(ctx, func(ctx context.Context, q DBTX) (err error) {
		result.Record, err = readChallenge(q.QueryRowContext(ctx, h.text(spendAttempt), r.ID, blob(r.Token), at, int64(r.PerChallenge)))
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return errRefused
		case err != nil:
			return err
		}
		result.Receipts, err = h.take(ctx, q, list, at)
		return err
	})
	switch {
	case err == nil:
		return result, nil
	case !errors.Is(err, errRefused):
		return challenge.SpendResult{}, failed(method, err)
	}
	var attempts sqlkit.Integer
	live, err := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(attemptsOf), r.ID, blob(r.Token), at), &attempts)
	switch {
	case err != nil:
		return challenge.SpendResult{}, failed(method, err)
	case !live:
		return challenge.SpendResult{Outcome: challenge.OutcomeRefused}, nil
	case int64(attempts) >= int64(r.PerChallenge):
		return challenge.SpendResult{Outcome: challenge.OutcomeExhausted}, nil
	}
	if result, err = h.whyRefused(ctx, q, list, at); err != nil {
		return challenge.SpendResult{}, failed(method, err)
	}
	return result, nil
}

// Charge takes one attempt from every charge, or from none.
func (s *ChallengeStore) Charge(ctx context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	const method = "ChallengeStore.Charge"
	h := s.handle()
	q, at, err := h.durableAt(method, "now", now)
	if err != nil {
		return challenge.SpendResult{}, err
	}
	list, err := budgets(charges, now)
	if err != nil {
		return challenge.SpendResult{}, failed(method, err)
	}
	result := challenge.SpendResult{Outcome: challenge.OutcomeSpent}
	if len(list) == 0 {
		return result, nil
	}
	err = h.Atomic(ctx, func(ctx context.Context, q DBTX) (err error) {
		result.Receipts, err = h.take(ctx, q, list, at)
		return err
	})
	if errors.Is(err, errRefused) {
		result, err = h.whyRefused(ctx, q, list, at)
	}
	if err != nil {
		return challenge.SpendResult{}, failed(method, err)
	}
	return result, nil
}

// refund is a receipt that was checked.
type refund struct {
	counter challenge.Counter
	ends    int64
}

// refunds checks the receipts. subjects have been checked before.
func refunds(receipts []challenge.Receipt) ([]refund, error) {
	list := make([]refund, len(receipts))
	for i, r := range receipts {
		if err := sqlkit.CheckText("session", r.Counter.Session); err != nil {
			return nil, err
		}
		ends, err := instantOf("end of the window", r.WindowEnds)
		if err != nil {
			return nil, err
		}
		list[i] = refund{counter: r.Counter, ends: ends}
	}
	return list, nil
}

func checkReceiptSubjects(receipts []challenge.Receipt) error {
	for _, r := range receipts {
		if err := sqlkit.CheckSubject(r.Counter.Subject); err != nil {
			return err
		}
	}
	return nil
}

// give gives back one attempt for each receipt whose window is still the one of its
// counter. Any other changes nothing.
func (h Handle) give(ctx context.Context, q DBTX, list []refund) error {
	for _, r := range list {
		if err := sqlkit.ChangeOne(ctx, q, nil, h.text(giveBack), append(counterArgs(r.counter), r.ends)...); err != nil {
			return err
		}
	}
	return nil
}

// Refund gives back one attempt for each receipt, inside its window only.
func (s *ChallengeStore) Refund(ctx context.Context, receipts []challenge.Receipt, now time.Time) error {
	const method = "ChallengeStore.Refund"
	h := s.handle()
	if _, _, err := h.durableAt(method, "now", now); err != nil {
		return err
	}
	if err := checkReceiptSubjects(receipts); err != nil {
		return failed(method, err)
	}
	list, err := refunds(receipts)
	if err != nil {
		return failed(method, err)
	}
	if len(list) == 0 {
		return nil
	}
	if err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error { return h.give(ctx, q, list) }); err != nil {
		return failed(method, err)
	}
	return nil
}

// Advance moves a live challenge of this subject and session one step on, with a new
// digest, and gives the receipts back. False changes nothing, in a transaction of the
// caller's too.
func (s *ChallengeStore) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	const method = "ChallengeStore.Advance"
	h := s.handle()
	_, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return false, err
	}
	if err = sqlkit.CheckSubject(a.Subject); err != nil {
		return false, failed(method, err)
	}
	if err = checkReceiptSubjects(a.Refund); err != nil {
		return false, failed(method, err)
	}
	if err = checkTexts([]named{{"session", a.Session}, {"stage", a.Stage}}); err != nil {
		return false, failed(method, err)
	}
	methods, proofs, err := factArgs(a.Methods, a.Proofs)
	if err != nil {
		return false, failed(method, err)
	}
	expiresAt, err := instantOf("expires at", a.ExpiresAt)
	if err != nil {
		return false, failed(method, err)
	}
	list, err := refunds(a.Refund)
	if err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("id", a.ID) != nil {
		return false, nil
	}
	return applied(method, h.locked(ctx, a.Subject, func(ctx context.Context, q DBTX) error {
		if err := sqlkit.ChangeOne(ctx, q, nil, h.text(clearSlot), a.Subject, int64(a.Class), a.Session, a.ID); err != nil {
			return err
		}
		if err := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(stepChallenge), blob(a.Next), int64(a.Class), a.Stage, methods, proofs,
			blobOrNull(a.Facts), expiresAt, sqlkit.Bool(a.ResetAttempts), a.ID, blob(a.Token), at, expiresAt, a.Subject, a.Session); err != nil {
			return err
		}
		return h.give(ctx, q, list)
	}))
}

// Consume removes the live challenge with this id and digest, once, and gives the
// receipts back.
//
// It takes no lock for the subject, which it does not know. A transaction that runs
// Consume and then a call that does, such as Discard, [SessionStore.RevokeSubject] or
// [DeleteSubject], can deadlock with a Create for the same subject: the database ends one
// of the two, which has then written nothing and can be made again. The package
// documentation has an order of the calls that a Create cannot meet so, and names what
// that order leaves.
func (s *ChallengeStore) Consume(ctx context.Context, id string, token keyring.Digest, receipts []challenge.Receipt, now time.Time) (bool, error) {
	const method = "ChallengeStore.Consume"
	h := s.handle()
	_, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return false, err
	}
	if err = checkReceiptSubjects(receipts); err != nil {
		return false, failed(method, err)
	}
	list, err := refunds(receipts)
	if err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("id", id) != nil {
		return false, nil
	}
	return applied(method, h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		if err := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(consumeChallenge), id, blob(token), at); err != nil {
			return err
		}
		return h.give(ctx, q, list)
	}))
}

// Discard removes every challenge of the subject. Its counters stay.
func (s *ChallengeStore) Discard(ctx context.Context, subject string, now time.Time) error {
	const method = "ChallengeStore.Discard"
	h := s.handle()
	if _, _, err := h.readyAt(method, "now", now); err != nil {
		return err
	}
	if err := sqlkit.CheckSubject(subject); err != nil {
		return failed(method, err)
	}
	if err := h.locked(ctx, subject, func(ctx context.Context, q DBTX) error {
		_, err := h.changedRows(ctx, q, discardChallenges, subject)
		return err
	}); err != nil {
		return failed(method, err)
	}
	return nil
}
