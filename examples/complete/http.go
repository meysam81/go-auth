package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// maxBody is above the 64 KiB the library reads of a WebAuthn response.
const maxBody = 96 << 10

// refusal is an answer that is no fault: what the client is told, and why for the log.
type refusal struct {
	status int
	code   string // for the page to act on
	text   string
	again  time.Time // when to come back, on a full budget
	signal *unknownKey
	cause  error
}

func (e *refusal) Error() string {
	if e.cause == nil {
		return e.code + ": " + e.text
	}
	return e.code + ": " + e.cause.Error()
}

func (e *refusal) Unwrap() error { return e.cause }

func refuse(status int, code, text string) *refusal {
	return &refusal{status: status, code: code, text: text}
}

// refusalBody is what every refusal looks like.
type refusalBody struct {
	Error  string      `json:"error"`
	Code   string      `json:"code"`
	Again  *time.Time  `json:"retry_at,omitempty"`
	Signal *unknownKey `json:"unknown_credential,omitempty"`

	Unfinished bool     `json:"unfinished,omitempty"`     // the change is written, and its revoke is owed
	Codes      []string `json:"recovery_codes,omitempty"` // of that change: they are shown now or never
}

// unknownKey is the argument of the browser's PublicKeyCredential.signalUnknownCredential.
type unknownKey struct {
	RPID         string `json:"rpId"`
	CredentialID string `json:"credentialId"`
}

const codeFault = "fault"

// verdict turns what the library answers into one refusal with one text for the route. The
// reason stays in the log: told apart, it would help whoever is guessing. What is no
// refusal of a credential stays an error, which is answered as a fault: an outage never
// reads as "wrong password".
func verdict(err error, code, text string) error {
	var locked *challenge.LockedError
	var already *refusal
	var half *unfinished
	switch {
	case err == nil:
		return nil
	case errors.As(err, &half):
		return err // no refusal, whatever the revoke answered
	case errors.As(err, &already):
		return already
	case errors.As(err, &locked):
		return &refusal{status: http.StatusTooManyRequests, code: "too_many", text: "Too many attempts.", again: locked.RetryAt, cause: err}
	case errors.Is(err, errMoved):
		return &refusal{status: http.StatusConflict, code: "moved", text: "Your account changed meanwhile. Sign in again, or repeat this.", cause: err}
	}
	for _, sentinel := range []error{
		challenge.ErrInvalidChallenge, challenge.ErrProofRequired, hash.ErrMismatch, oidcrp.ErrInvalidCallback, recovery.ErrInvalidCode, session.ErrRefused,
		token.ErrInvalidToken, totp.ErrInvalidCode, totp.ErrLocked,
		webauthn.ErrInvalidCredentials, webauthn.ErrUnknownCredential, webauthn.ErrCloneSuspected,
	} {
		if errors.Is(err, sentinel) {
			return &refusal{status: http.StatusUnauthorized, code: code, text: text, cause: err}
		}
	}
	return err
}

// tooMany is the answer over a budget.
func tooMany(again time.Time) error {
	return &refusal{status: http.StatusTooManyRequests, code: "too_many", text: "Too many attempts.", again: again}
}

// hit spends one of a budget, or refuses.
func (a *app) hit(ctx context.Context, l *attempt.Limiter, parts ...string) error {
	ok, again, err := a.spend(ctx, l, parts...)
	if err == nil && !ok {
		return tooMany(again)
	}
	return err
}

// answer writes one JSON answer. None is cached: several carry a secret that is shown once.
func (a *app) answer(w http.ResponseWriter, r *http.Request, status int, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		a.log.Error("an answer could not be encoded", "path", r.URL.Path, "error", err)
		status, raw = http.StatusInternalServerError, []byte(`{}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err = w.Write(raw); err != nil {
		a.log.Info("a client left before its answer", "path", r.URL.Path)
	}
}

// fail answers an error: a refusal as it says, everything else as one fault without a word
// of what happened. Only a change that left recovery codes behind says that they are there.
func (a *app) fail(w http.ResponseWriter, r *http.Request, err error) {
	var half *unfinished
	var no *refusal
	switch {
	case errors.As(err, &half):
		a.log.Error("a change is written and its revoke is owed", "path", r.URL.Path, "error", err)
		a.answer(w, r, http.StatusInternalServerError, refusalBody{
			Error: "This was saved, but could not be finished. Write your new recovery codes down now, they are shown once, and sign in again.",
			Code:  codeFault, Unfinished: true, Codes: half.codes,
		})
		return
	case !errors.As(err, &no):
		a.log.Error("a request failed", "path", r.URL.Path, "error", err)
		a.answer(w, r, http.StatusInternalServerError, refusalBody{Error: "Something went wrong. Try again.", Code: codeFault})
		return
	}
	a.log.Info("a request was refused", "path", r.URL.Path, "status", no.status, "reason", no.Error())
	body := refusalBody{Error: no.text, Code: no.code, Signal: no.signal}
	if !no.again.IsZero() {
		body.Again = &no.again
	}
	a.answer(w, r, no.status, body)
}

// request is what a handler gets: a decoded body and, behind the session middleware, the
// verified session.
type request[In any] struct {
	w       http.ResponseWriter
	r       *http.Request
	in      In
	session session.Session
}

// accepted is a body answered with 202: something is to follow, by mail.
type accepted struct {
	Mailed bool   `json:"mailed"`
	Text   string `json:"text"`
}

// post makes a handler of fn. What fn returns is the answer.
func post[In any](a *app, fn func(ctx context.Context, q *request[In]) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// A wait for the connection of the pool ends only with the context.
		ctx, cancel := context.WithTimeout(r.Context(), a.cfg.Limits.Request)
		defer cancel()
		q := &request[In]{w: w, r: r.WithContext(ctx)}
		q.session, _ = httpmw.SessionFrom(ctx)
		if err := decode(w, r, &q.in); err != nil {
			a.fail(w, r, err)
			return
		}
		out, err := fn(ctx, q)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		status := http.StatusOK
		if _, later := out.(accepted); later {
			status = http.StatusAccepted
		}
		a.answer(w, r, status, out)
	}
}

// decode reads exactly one JSON object with known fields.
func decode(w http.ResponseWriter, r *http.Request, into any) error {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return refuse(http.StatusUnsupportedMediaType, "content_type", "Send JSON.")
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	err := d.Decode(into)
	if err == nil {
		if _, err = d.Token(); errors.Is(err, io.EOF) {
			return nil
		}
		if err == nil {
			err = errors.New("something follows the object")
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		return &refusal{status: http.StatusRequestEntityTooLarge, code: "too_large", text: "The request is too large.", cause: err}
	}
	return &refusal{status: http.StatusBadRequest, code: "malformed", text: "The request cannot be read.", cause: err}
}

// client is the address a budget is kept for. One that cannot be resolved is a fault: every
// such client would otherwise share one budget, or have none.
func (a *app) client(r *http.Request) (netip.Addr, string, error) {
	addr, err := a.addresses.Addr(r)
	if err != nil {
		return netip.Addr{}, "", err
	}
	narrow, _ := attempt.Network(addr).Strings()
	return addr, narrow, nil
}

// presented is the session the request still verifies with, for a sign-in that replaces it.
func (a *app) presented(ctx context.Context, r *http.Request) (session.Session, bool, error) {
	held, ok := a.cookie.Read(r)
	if !ok {
		return session.Session{}, false, nil
	}
	s, err := a.sessions.Verify(ctx, a.sessionStore, a, held, a.now())
	if errors.Is(err, session.ErrInvalidSession) {
		return session.Session{}, false, nil
	}
	return s, err == nil, err
}

// signIn mints the session of a finished sign-in and sets its cookie. The session the
// request arrived with ends: the mint replaces one of the same subject, and one of another
// subject is ended here (CWE-384; RFC 6265, section 8.4).
func (a *app) signIn(ctx context.Context, w http.ResponseWriter, r *http.Request, req session.MintRequest) error {
	return a.signInWith(ctx, w, r, a, req)
}

func (a *app) signInWith(ctx context.Context, w http.ResponseWriter, r *http.Request, check session.Admitter, req session.MintRequest) error {
	before, had, err := a.presented(ctx, r)
	if err != nil {
		return err
	}
	if had && before.Subject == req.Subject {
		req.Replaces = before.Family
	}
	if had && before.Subject != req.Subject {
		held, _ := a.cookie.Read(r)
		err = a.sessions.End(ctx, a.sessionStore, held, a.now())
		if err != nil {
			return err
		}
	}
	now := a.now()
	issued, err := a.sessions.Mint(ctx, a.sessionStore, a, check, req, now)
	if err != nil {
		return err
	}
	return a.cookie.Set(w, r, issued.Token, issued.Session.ExpiresAt, now)
}
