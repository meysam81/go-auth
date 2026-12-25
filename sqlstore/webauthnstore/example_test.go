package webauthnstore_test

import (
	"context"
	"database/sql"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/webauthnstore"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// The three stores a sign-in with a passkey needs, on one database.
func ExampleNewCredentialStore() {
	signIn := func(ctx context.Context, db *sql.DB, rp *webauthn.RP, e webauthn.Expect, response []byte) (webauthn.Verified, error) {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return webauthn.Verified{}, err
		}
		flows, err := sqlstore.NewFlowStore(h)
		if err != nil {
			return webauthn.Verified{}, err
		}
		creds, err := webauthnstore.NewCredentialStore(h)
		if err != nil {
			return webauthn.Verified{}, err
		}
		handles, err := webauthnstore.NewHandleStore(h)
		if err != nil {
			return webauthn.Verified{}, err
		}
		return rp.FinishPasskey(ctx, flows, creds, handles, e, response)
	}
	_ = signIn
}
