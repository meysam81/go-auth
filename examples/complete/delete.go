package main

import (
	"context"
	"database/sql"
	"errors"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// deleteAccount erases the account behind a step-up. From the first commit on it serves
// nobody; what comes after can fail and be repeated, and the worker does.
func (a *app) deleteAccount(ctx context.Context, q *request[stepUpBody]) (any, error) {
	p, err := a.stepUp(ctx, &q.session, actionDelete, &q.in.Proofs)
	if err != nil {
		return nil, err
	}
	err = a.change(ctx, q.session.Subject, p.epoch, "", func(ctx context.Context, u *unit) error {
		return one(changed(ctx, u.tx, `UPDATE users SET disabled = $1 WHERE id = $2`, erasing, q.session.Subject))
	})
	if err != nil {
		return nil, verdict(err, "step_up", textStepUp)
	}
	a.clear(q.w, q.r)
	ctx, cancel := a.detached(ctx)
	defer cancel()
	err = a.erase(ctx, q.session.Subject)
	if err != nil {
		return nil, err
	}
	return done{Done: true}, nil
}

// eraseAll goes on with the erasures that broke off.
func (a *app) eraseAll(ctx context.Context) error {
	subjects, err := texts(ctx, a.db, `SELECT id FROM users WHERE disabled = $1`, erasing)
	for _, s := range subjects {
		err = errors.Join(err, a.erase(ctx, s))
	}
	return err
}

// erase keeps the order of package sqlstore: the account is served no longer, then its
// sessions go and leave the tombstone that refuses a sign-in still under way, then its
// credentials, then the rows of the application. Each step can be made again.
func (a *app) erase(ctx context.Context, subject string) error {
	if err := a.sessions.Purge(ctx, a.sessionStore, subject, a.now()); err != nil {
		return err
	}
	return a.inTx(ctx, func(tx *sql.Tx, _ stores) error {
		// The user's row first, as in every change.
		mine, err := changed(ctx, tx, `UPDATE users SET disabled = $1 WHERE id = $2 AND disabled = $1`, erasing, subject)
		if err != nil || !mine {
			return err // another worker was here
		}
		u, err := userByID(ctx, tx, subject)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		h, err := sqlstore.NewTx(tx, a.dialect)
		if err != nil {
			return err
		}
		err = sqlstore.DeleteSubject(ctx, h, subject)
		if err != nil {
			return err
		}
		for _, statement := range []string{
			`DELETE FROM links WHERE subject = $1`,
			`DELETE FROM opened WHERE subject = $1`,
			`DELETE FROM owed_revokes WHERE subject = $1`,
			`DELETE FROM mail_queue WHERE subject = $1`,
			`DELETE FROM users WHERE id = $1`,
		} {
			if _, err = changed(ctx, tx, statement, subject); err != nil {
				return err
			}
		}
		if _, err = changed(ctx, tx, `DELETE FROM mail_queue WHERE address = $1`, u.Address); err != nil {
			return err
		}
		// The last message. It names no account, and its row goes when it is sent.
		return a.enqueue(ctx, tx, letter{Kind: mailNotice, Address: u.Address, Send: true}, facts{Notice: noticeDeleted})
	})
}
