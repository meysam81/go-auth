package oidcrp_test

import (
	"crypto/ecdsa"
	"net/http"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// A key endpoint that fails once, during a rotation, is an outage for every sign-in it
// keeps from being judged: none of them may read as a forged signature.
func TestKeys_FailedRefetchIsNoAnswer_CWE755(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)

	// The provider rotates, and its key endpoint fails once.
	next := newKey(t)
	w.reply("/keys", http.StatusServiceUnavailable, "")
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err) // holds: the sign-in that made the request

	// The endpoint is back, inside the same minute. This honest sign-in cannot be judged
	// yet, and no request more is made for it. It is not answered as an invalid callback.
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	w.clock.move(time.Minute - time.Microsecond)
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err)
	if n := w.seen("/keys"); n != 2 {
		t.Errorf("the key set was asked for %d times, want 2", n)
	}
	w.clock.move(time.Microsecond)
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.accepted(t, res, err)
}

// The outage hides no forgery that can be seen without the key set: a token that names a
// key which is held was not signed by it, whatever else the provider publishes by now.
func TestKeys_AHeldKeyRefusesDuringTheOutage(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	w.reply("/keys", http.StatusServiceUnavailable, "")
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err)
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"k1"}`)
	w.invalid(t, res, err, audit.ReasonSignature)
}

// The outage is over with the first set that is read after it, also when another request
// than that of the floor read it: a key which is not in that set is not published.
func TestKeys_ASetReadAfterTheFailureRefuses(t *testing.T) {
	t.Parallel()
	w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.MetadataTTL = time.Minute }, boundsOf(0, 1<<20))
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	w.clock.move(30 * time.Second)
	w.reply("/keys", http.StatusServiceUnavailable, "")
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.broken(t, res, err)
	w.clock.move(30 * time.Second) // the held set is too old by now, and the floor still closed
	w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1"`)))
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.invalid(t, res, err, audit.ReasonSignature)
	if n := w.seen("/keys"); n != 3 {
		t.Errorf("the key set was asked for %d times, want 3", n)
	}
}

// Two connections to one provider share the URL of its key set, as the tenants of a hosted
// identity provider do, and each has a floor of its own. A request that failed for one is an
// outage for the other too: its floor is closed by an earlier request that succeeded, and an
// honest token of a rotated key must not read as a forged signature (CWE-755).
func TestKeys_AFailedRefetchOfASharedURLIsNoAnswer_CWE755(t *testing.T) {
	t.Parallel()
	const second = "second"
	w := newWire(t, oidcrp.OIDC)
	w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.RedirectURI = second, callbackURI+"/"+second }))
	ofSecond := func(k *ecdsa.PrivateKey, header string) (oidcrp.Result, error) {
		b := w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = second })
		w.answerWith(signES256(t, k, header, w.claims(asked(t, b).Get("nonce"), nil)))
		return w.finish(w.back(b), func(c *oidcrp.Callback) { c.Route = second })
	}
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	// The first connection asks again, with success: its floor closes for a minute.
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.invalid(t, res, err, audit.ReasonSignature)

	// The provider rotates, and its key endpoint fails for the second connection.
	next := newKey(t)
	w.reply("/keys", http.StatusServiceUnavailable, "")
	w.clock.move(10 * time.Second)
	res, err = ofSecond(next, `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err)
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err)
	// A forgery under a key that is held is one for the first connection as well.
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k1"}`)
	w.invalid(t, res, err, audit.ReasonSignature)

	// The first asks again, in vain. Then the second reads a set, and the outage is over for
	// the first too, inside the minute of its own floor.
	w.clock.move(50 * time.Second)
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.broken(t, res, err)
	w.clock.move(10 * time.Second)
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	res, err = ofSecond(next, `{"alg":"ES256","kid":"k2"}`)
	w.accepted(t, res, err)
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.invalid(t, res, err, audit.ReasonSignature)
	if n := w.seen("/keys"); n != 5 {
		t.Errorf("the key set was asked for %d times, want 5", n)
	}
}
