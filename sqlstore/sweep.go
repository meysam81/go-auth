package sqlstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// Swept counts what a [Sweep] deleted.
type Swept struct {
	Flows             int // expired, used or not
	Sessions          int // families, each with its tokens, revoked ones included
	Tokens            int // expired, used or not
	Challenges        int // past their hard limit
	ChallengeCounters int // with a window that has ended
	Attempts          int // with a window that has closed
	PendingTOTP       int // authenticators that nobody confirmed in time
}

// dueRows deletes at most a limit of rows whose instant has passed.
type dueRows struct{ sqlite, postgres sqlkit.Query }

// sweepBy returns the statements for a table. key is one column, or several with commas
// between them, and at the column of the instant, with any other condition before it.
//
// On PostgreSQL the rows are locked as they are chosen, and one that somebody holds is
// left for the next run. A delete that waits for each row while it holds others keeps
// everybody waiting who wants those, and can end in a deadlock with a second sweep whose
// plan has another order, or with a unit that takes two of the rows (measured on
// PostgreSQL 15.20, 17.12 and 19.0). The common table expression is materialized so that
// it runs once and the limit holds. SQLite has one writer at a time.
func sweepBy(table, key, at string) dueRows {
	of := key
	if strings.Contains(key, ",") {
		of = "(" + key + ")"
	}
	chosen := `SELECT ` + key + ` FROM ` + table + ` WHERE ` + at + ` <= ? LIMIT ?`
	return dueRows{
		sqlite: sqlkit.Q(`DELETE FROM ` + table + ` WHERE ` + of + ` IN (` + chosen + `) AND ` + at + ` <= ?`),
		postgres: sqlkit.Q(`WITH due AS MATERIALIZED (` + chosen + ` FOR UPDATE SKIP LOCKED)
DELETE FROM ` + table + ` WHERE ` + of + ` IN (SELECT ` + key + ` FROM due) AND ` + at + ` <= ?`),
	}
}

// run deletes at most limit rows whose instant is before or at the given one, and
// returns how many.
func (d dueRows) run(ctx context.Context, h Handle, q DBTX, before int64, limit int) (int, error) {
	statement := d.sqlite
	if h.d == Postgres {
		statement = d.postgres
	}
	return h.changedRows(ctx, q, statement, before, int64(limit), before)
}

var (
	dueFlows      = sweepBy("goauth_flows", "id", "expires_at")
	dueTokens     = sweepBy("goauth_tokens", "digest", "expires_at")
	dueChallenges = sweepBy("goauth_challenges", "id", "hard_expires_at")
	dueCounters   = sweepBy("goauth_challenge_counters", "subject, class, session", "window_ends")
	dueAttempts   = sweepBy("goauth_attempts", "k", "reset_at")
	// The slot is asked too: a confirmed record keeps what Insert was given as its expiry.
	duePendingTOTP = sweepBy("goauth_totp", "subject, slot", "slot = 1 AND expires_at")

	dueFamilies   = sqlkit.Q(`SELECT family FROM goauth_families WHERE expires_at <= ? LIMIT ?`)
	lockDueFamily = sqlkit.Q(`UPDATE goauth_families SET generation = generation WHERE family = ? AND expires_at <= ?`)
	dropTokens    = sqlkit.Q(`DELETE FROM goauth_session_tokens WHERE family = ?`)
	dropFamily    = sqlkit.Q(`DELETE FROM goauth_families WHERE family = ?`)
)

// Sweep deletes what ended at or before the instant, at most limit of each kind, and
// says how many of each. Run it on a schedule until it deletes nothing: nothing else
// deletes an expired row. The instant is the present one, less the difference tolerated
// between the clocks of the instances: a later one deletes live records, frees the ids
// of flows, ends sessions and enrolments early and forgets ended ones. A session goes with
// all its tokens or stays with all of them, and an authenticator that was confirmed stays,
// whatever the instant is.
//
// It is refused on a handle bound to a transaction and for a limit below 1. Several may
// run at once, and beside requests: it leaves a row that somebody holds for the next
// run, and waits only for a family, holding nothing else then. Beside an error the
// counts say what was deleted before it.
func Sweep(ctx context.Context, h Handle, before time.Time, limit int) (Swept, error) {
	const method = "Sweep"
	var swept Swept
	q, at, err := h.durableAt(method, "before", before)
	if err != nil {
		return swept, err
	}
	if limit < 1 {
		return swept, failed(method, errors.New("a limit below 1"))
	}
	due := func(rows dueRows) func() (int, error) {
		return func() (int, error) { return rows.run(ctx, h, q, at, limit) }
	}
	for _, kind := range []struct {
		count *int
		run   func() (int, error)
	}{
		{&swept.Flows, due(dueFlows)},
		{&swept.Sessions, func() (int, error) { return h.sweepFamilies(ctx, q, at, limit) }},
		{&swept.Tokens, due(dueTokens)},
		{&swept.Challenges, due(dueChallenges)},
		{&swept.ChallengeCounters, due(dueCounters)},
		{&swept.Attempts, due(dueAttempts)},
		{&swept.PendingTOTP, due(duePendingTOTP)},
	} {
		if *kind.count, err = kind.run(); err != nil {
			return swept, failed(method, err)
		}
	}
	return swept, nil
}

// sweepFamilies deletes each family in a unit of its own, so that it holds one at a time.
// A token goes only with its family: a rotated one is what a reuse is recognized by.
func (h Handle) sweepFamilies(ctx context.Context, q DBTX, before int64, limit int) (int, error) {
	families, err := h.idsOf(ctx, q, dueFamilies, before, int64(limit))
	if err != nil {
		return 0, err
	}
	gone := 0
	for _, id := range families {
		err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
			if lockErr := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(lockDueFamily), id, before); lockErr != nil {
				return lockErr
			}
			if _, dropErr := h.changedRows(ctx, q, dropTokens, id); dropErr != nil {
				return dropErr
			}
			return sqlkit.ChangeOne(ctx, q, errGone, h.text(dropFamily), id)
		})
		switch {
		case err == nil:
			gone++
		case !errors.Is(err, errUnchanged): // else another sweep or a Purge was faster
			return gone, err
		}
	}
	return gone, nil
}
