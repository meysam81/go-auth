package session_test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// A confirming request with a cookie that names no session, one that names another
// family, and one of an ended family answer with one error, before the ticket is opened.
func TestConfirm_FoundAndMissingCookiesAnswerAlike(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	mine := w.mint()
	other, ended := w.mint(), w.mint()
	w.endNow(ended.Session.Family)
	good := w.confirm(mine, w.firstPasskey(mine))

	raw := make([]byte, 32)
	rand.Read(raw)
	seen := map[string]string{}
	for name, held := range map[string]keyring.Secret{
		"missing":           keyring.NewSecret(base64.RawURLEncoding.EncodeToString(raw)),
		"another family's":  other.Token,
		"an ended family's": ended.Token,
		"no token at all":   keyring.NewSecret("short"),
	} {
		req := good
		req.Token = held
		got, err := w.reauth(req, base)
		var no *session.RefusedError
		if !errors.As(err, &no) || !got.Token.IsZero() {
			t.Fatalf("%s: %v", name, err)
		}
		seen[err.Error()+" / "+no.Code] += name + "; "
	}
	if len(seen) != 1 {
		t.Errorf("answers differ: %v", seen)
	}
	if _, err := w.reauth(good, base); err != nil {
		t.Errorf("the refusals spent something: %v", err)
	}
}

// Adopt refuses a stamp under a key the ring lacks before it looks the value up, so the
// error is the same for a value that the store holds and one that it does not.
func TestAdopt_UnheldStampSaysNothingAboutTheValue(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	other := newWorld(t, func(c *session.Config) { c.Ring = newRing(t, newKey(t, "k9", keyring.Active)) })
	found, missing := w.carried(), w.carried()
	w.adopted(found)
	found.Since, missing.Since = other.since(), other.since()
	moved, a := w.adopt(found, base)
	movedToo, b := w.adopt(missing, base)
	if moved || movedToo || a == nil || b == nil || a.Error() != b.Error() {
		t.Errorf("a held value answers %t %v, a new one %t %v", moved, a, movedToo, b)
	}
}
