package oidcrp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	handoffKind      = "oidcrp.handoff.v1"
	handoffLabel     = "go-auth/oidcrp/handoff/v1"
	handoffSealLabel = "go-auth/oidcrp/handoff-key/v1"
	handoffKeySize   = 32
	maxPayload       = 8 << 10
)

// handoffID is where the record of a code is stored. A reader of the store
// cannot rebuild the code from it.
func handoffID(state, random string) string { return digest(handoffLabel, state, random) }

// handoffSeal is AES-256-GCM under a key made of the random part of the code,
// which is never stored.
func handoffSeal(state, random string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(random), nil, handoffSealLabel+"\x00"+state, handoffKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Handoff stores payload (at most 8 KiB) behind a single-use code that only the
// browser that began the flow can redeem. A Result that Complete did not return
// is refused. The payload is encrypted under the code, so a reader of the store
// learns nothing of it.
func (c *Client) Handoff(ctx context.Context, flows store.FlowStore, res Result, payload []byte, now time.Time) (keyring.Secret, error) {
	if err := c.ready(now); err != nil {
		return keyring.Secret{}, err
	}
	if flows == nil {
		return keyring.Secret{}, errNilDependency
	}
	if res.state == "" {
		return keyring.Secret{}, fail(ErrInvalidCallback, "a Result that Complete did not return")
	}
	if len(payload) > maxPayload {
		return keyring.Secret{}, fail(ErrInvalidCallback, "the payload is over 8 KiB")
	}
	random := draw()
	id := handoffID(res.state, random)
	seal, err := handoffSeal(res.state, random)
	if err != nil {
		return keyring.Secret{}, infra("encrypt the payload", err)
	}
	nonce := make([]byte, seal.NonceSize(), seal.NonceSize()+len(payload)+seal.Overhead())
	_, _ = rand.Read(nonce) //nolint:errcheck // it never fails: the runtime stops the program instead
	record := store.Flow{
		Kind: handoffKind, Payload: seal.Seal(nonce, nonce, payload, []byte(id)), ExpiresAt: now.Add(c.cfg.HandoffTTL),
	}
	if err = flows.Put(ctx, id, record, now); err != nil {
		return keyring.Secret{}, infra("write the hand-off", err)
	}
	return keyring.NewSecret(res.state + "." + random), nil
}

// Redeem returns the payload behind code to the browser that began the flow,
// once, and the cookie that clears the binding. It sits behind the application's
// origin guard. Every refusal matches [ErrInvalidCallback].
//
// Pass a store outside any transaction that may roll back.
func (c *Client) Redeem(ctx context.Context, flows store.FlowStore, code keyring.Secret, r *http.Request, now time.Time) (payload []byte, clear *http.Cookie, err error) { //nolint:gocritic,revive // the name says what the caller does with it
	err = c.ready(now)
	if err != nil {
		return nil, nil, err
	}
	if flows == nil {
		return nil, nil, errNilDependency
	}
	payload, cookie, err := c.redeem(ctx, flows, code.Reveal(), r, now)
	if err != nil {
		return nil, nil, c.settle(ctx, ErrInvalidCallback, "", err)
	}
	return payload, c.cfg.Cookie.clear(cookie), nil
}

func (c *Client) redeem(ctx context.Context, flows store.FlowStore, code string, r *http.Request, now time.Time) ([]byte, string, error) {
	state, random, ok := readCode(code)
	if r == nil || !ok {
		return nil, "", refuse(audit.ReasonInput, "hand-off code")
	}
	cookie, err := c.own(r, state)
	if err != nil {
		return nil, "", err
	}
	id := handoffID(state, random)
	sealed, err := take(ctx, flows, id, handoffKind, now)
	if err != nil {
		return nil, "", err
	}
	payload, err := openHandoff(state, random, id, sealed)
	if err != nil {
		return nil, "", refuse(audit.ReasonFlow, "hand-off record")
	}
	return payload, cookie, nil
}

// readCode splits a code into its two parts, each in the grammar of a flow id.
func readCode(code string) (state, random string, ok bool) {
	state, random, ok = strings.Cut(code, ".")
	return state, random, ok && store.ValidFlowID(state) && store.ValidFlowID(random)
}

func openHandoff(state, random, id string, sealed []byte) ([]byte, error) {
	seal, err := handoffSeal(state, random)
	if err != nil {
		return nil, err
	}
	if len(sealed) < seal.NonceSize() {
		return nil, errFlowRecord
	}
	return seal.Open(nil, sealed[:seal.NonceSize()], sealed[seal.NonceSize():], []byte(id))
}
