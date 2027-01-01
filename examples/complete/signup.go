package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"

	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

// The least length of a password: longer where it is the only factor (NIST SP 800-63B-4,
// section 3.1.1.2).
const (
	minAlone     = 15
	minOneOfTwo  = 8
	textMailSent = "If the address can be used, a message is on its way."
	textBadLink  = "This link does not work, or no longer does. Ask for a new one."
	textNotYours = "This address was not signed up with that password. If you do not know it, or somebody else signed up with your address, reset the password: that verifies the address too."
)

type signUpBody struct {
	Address string `json:"address"`
	Typed   string `json:"password"`
}

type addressBody struct {
	Address string `json:"address"`
}

type linkBody struct {
	Link string `json:"link"` // the token from the fragment of a mailed link
}

type verifyBody struct {
	Link  string `json:"link"`
	Typed string `json:"password"` // the one of the sign-up
}

type done struct {
	Done bool `json:"done"`
}

// signUp answers an address that is taken like a new one, in words, in statements and in
// the one key derivation (CWE-204). Who has an account is told to its owner, by mail.
func (a *app) signUp(ctx context.Context, q *request[signUpBody]) (any, error) {
	_, source, err := a.client(q.r)
	if err != nil {
		return nil, err
	}
	// Before the key derivation: a stranger reaches it here without a password to guess.
	err = a.hit(ctx, a.signUps, source)
	if err != nil {
		return nil, err
	}
	address, ok := normalize(q.in.Address)
	if !ok {
		return nil, refuse(http.StatusUnprocessableEntity, "address", "This is no mail address.")
	}
	// From the request alone. Words of the stored account would refuse a password on a taken
	// address that a new one accepts.
	encoded, err := a.hashing.Hash(ctx, hash.NewPassword{Password: []byte(q.in.Typed), MinRunes: minAlone, Words: []string{address}})
	if err != nil {
		return nil, rejected(err)
	}
	mayMail, _, err := a.spend(ctx, a.linkRecipient, address)
	if err != nil {
		return nil, err
	}
	err = a.inTx(ctx, func(tx *sql.Tx, _ stores) error {
		added, txErr := addUser(ctx, tx, &user{ID: rand.Text(), Address: address, Encoded: encoded, Version: 1})
		if txErr != nil {
			return txErr
		}
		kind := mailSignup
		if added {
			kind = mailVerify
		}
		return a.enqueue(ctx, tx, letter{Kind: kind, Address: address, Send: mayMail}, facts{})
	})
	if err != nil {
		return nil, err
	}
	return accepted{Mailed: true, Text: textMailSent}, nil
}

// rejected tells a person what is wrong with the password they chose.
func rejected(err error) error {
	var no *hash.RejectedError
	if !errors.As(err, &no) {
		return err
	}
	text := "Choose another password: this one is known to attackers."
	switch no.Reason {
	case hash.TooShort:
		text = "Choose a longer password."
		if no.MinRunes == minAlone {
			text = "Choose a password of at least 15 characters."
		}
	case hash.TooLong:
		text = "Choose a shorter password."
	case hash.ContainsNUL:
		text = "The password holds a character that cannot be used."
	default:
	}
	return &refusal{status: http.StatusUnprocessableEntity, code: "password", text: text, cause: err}
}

// requestLink answers a request for a mailed link. Every address is budgeted, queued and
// answered alike; the worker finds out whether there is an account. Over a budget the
// answer stays the same, nothing is queued, and the link mailed before still works.
func (a *app) requestLink(kind string) func(ctx context.Context, q *request[addressBody]) (any, error) {
	return func(ctx context.Context, q *request[addressBody]) (any, error) {
		_, source, err := a.client(q.r)
		if err != nil {
			return nil, err
		}
		address, ok := normalize(q.in.Address)
		if !ok {
			return nil, refuse(http.StatusUnprocessableEntity, "address", "This is no mail address.")
		}
		err = a.queueLink(ctx, source, kind, address)
		if err != nil {
			return nil, err
		}
		return accepted{Mailed: true, Text: textMailSent}, nil
	}
}

// queueLink queues a mailed link within the budgets of the network that asks and of the
// address. Over one of them it queues nothing and says nothing.
func (a *app) queueLink(ctx context.Context, source, kind, address string) error {
	ok, _, err := a.spend(ctx, a.linkSource, source)
	if err != nil || !ok { // a source over its budget must not use up the one of an address
		return err
	}
	ok, _, err = a.spend(ctx, a.linkRecipient, address)
	if err != nil || !ok {
		return err
	}
	return a.enqueue(ctx, a.db, letter{Kind: kind, Address: address, Send: true}, facts{})
}

// verifyAddress marks the address that the link was mailed to. The write names it, so an
// address that changed in between stays unverified.
//
// The link proves the mailbox and not who chose the password. Somebody can sign up with the
// address of another person, whose click would then make that password a way into an account
// in their name (account pre-hijacking, CWE-287). So it takes the password too, and the write
// names its version. Whoever does not know it resets it, which verifies the address as well.
func (a *app) verifyAddress(ctx context.Context, q *request[verifyBody]) (any, error) {
	u, _, err := a.grantOf(ctx, a.verifies, q.in.Link)
	if err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	if u.Encoded != "" {
		// The budget of a step-up: an account that is not verified has no session to make one.
		if _, err = a.proveFirst(ctx, &u, q.in.Typed); err != nil {
			return nil, verdict(err, "not_yours", textNotYours)
		}
	}
	err = a.inTx(ctx, func(tx *sql.Tx, st stores) error {
		// First, since it also takes the user's row, which every change of the account takes
		// before anything else.
		marked, txErr := changed(ctx, tx, `UPDATE users SET verified = 1 WHERE id = $1 AND address = $2 AND password_version = $3`, u.ID, u.Address, int64(u.Version))
		if txErr != nil {
			return txErr
		}
		if !marked {
			return token.ErrInvalidToken
		}
		_, txErr = a.verifies.Consume(ctx, st.tokens, keyring.NewSecret(q.in.Link), a.now())
		return txErr
	})
	if err != nil {
		return nil, verdict(err, "link", textBadLink)
	}
	return done{Done: true}, nil
}
