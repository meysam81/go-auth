// Package webauthnstore keeps WebAuthn credentials and user handles in SQLite or
// PostgreSQL, on the schema of [sqlstore]. It is a package of its own so that an
// application without passkeys does not compile a WebAuthn library.
//
// Every method runs on a handle bound to a transaction too, and commits with it or
// not at all. Commit a transaction in which [CredentialStore.MarkCloneSuspected]
// ran also when the ceremony failed, and begin it with a context that outlives the
// request ([context.WithoutCancel]): database/sql rolls a transaction back when its
// context ends, and a mark that is rolled back is a clone that signs in again.
//
// A subject is 1 to 255 bytes of UTF-8 without a NUL byte. Any other one is
// refused before a statement runs, and so is a zero instant; neither error matches
// a sentinel. An RP ID that is not UTF-8 or holds a NUL byte is refused in the same
// way. Beside an error, every other result is the zero value.
//
// When an account is deleted, stop serving it first, or an enrolment that begins after
// the deletion writes new rows. Then follow "Erasing an account" of [sqlstore]:
// session.Manager.Purge, then sqlstore.DeleteSubject, which deletes its passkeys and
// user handle.
package webauthnstore
