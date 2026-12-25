//nolint:misspell // Equalise is the published name of a method
package hash

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"slices"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// bcryptReads is how many bytes of its input bcrypt uses.
const bcryptReads = 72

// Hash runs Check and returns a new argon2id string with a fresh salt.
func (p *Policy) Hash(ctx context.Context, np NewPassword) (string, error) {
	if err := p.Check(ctx, np); err != nil {
		return "", err
	}
	written := p.fresh()
	results, err := p.runAll(ctx, np.Password, []stored{written})
	if err != nil {
		return "", err
	}
	written.tag = results[0].tag
	return written.encode(), nil
}

// Result of a successful Verify.
type Result struct {
	NeedsRehash bool
	NewEncoded  string // set iff NeedsRehash; write it by compare-and-swap on the string verified
}

const noString = "there is no stored string"

// Verify returns a nil error only if password matches encoded.
func (p *Policy) Verify(ctx context.Context, password []byte, encoded string) (Result, error) {
	if err := p.admit(password); err != nil {
		return Result{}, err
	}
	s, err := p.read(encoded)
	if err != nil {
		reason := noString
		if encoded != "" {
			reason = "unreadable stored string: " + err.Error()
		}
		return Result{}, p.refuse(ctx, password, reason)
	}
	all, at := p.attempt(&s)
	results, err := p.runAll(ctx, password, all)
	if err != nil {
		return Result{}, err
	}
	switch {
	case s.isBcrypt() && len(password) > bcryptReads:
		return Result{}, fail(ErrMismatch, "the input is longer than bcrypt reads")
	case s.isBcrypt() && repeatsShorter(password):
		return Result{}, fail(ErrMismatch, "to bcrypt the input is a shorter one repeated")
	case !results[at].matched:
		return Result{}, fail(ErrMismatch, "no match")
	case at == 0:
		return Result{}, nil
	case s.isBcrypt() && bytes.IndexByte(password, 0) >= 0:
		// Check sets no password that holds a NUL, so a rehash writes none either.
		return Result{}, nil
	}
	written := stored{cost: all[0].cost, salt: all[0].salt, tag: results[0].tag}
	return Result{NeedsRehash: true, NewEncoded: written.encode()}, nil
}

// Equalise does Verify's work where there is nothing to verify against and returns ErrMismatch.
func (p *Policy) Equalise(ctx context.Context, password []byte) error {
	if err := p.admit(password); err != nil {
		return err
	}
	return p.refuse(ctx, password, noString)
}

// admit refuses, before a slot is taken, input that no string is run for.
func (p *Policy) admit(password []byte) error {
	if err := p.usable(); err != nil {
		return err
	}
	if len(password) == 0 {
		return fail(ErrMismatch, "the input is empty")
	}
	if len(password) > p.cfg.MaxBytes {
		return fail(ErrMismatch, "the input is longer than MaxBytes")
	}
	return nil
}

// refuse runs every dummy, drops what they gave and answers ErrMismatch.
func (p *Policy) refuse(ctx context.Context, password []byte, reason string) error {
	if _, err := p.runAll(ctx, password, p.dummies); err != nil {
		return err
	}
	return fail(ErrMismatch, reason)
}

// attempt plans the runs of one Verify from the stored string alone, and returns
// the index of s among them. Every place is filled once: s takes the place that
// matches it, or one more run at the end; the others hold their dummy. Unless s
// is at Params, that place makes the string of a rehash, which costs the same.
func (p *Policy) attempt(s *stored) (all []stored, at int) {
	all = slices.Clone(p.dummies)
	if at = p.place(s); at < len(all) {
		all[at] = *s
	} else {
		all = append(all, *s)
	}
	if at != 0 {
		all[0] = p.fresh()
	}
	return all, at
}

// repeatsShorter reports whether a shorter input gives bcrypt the key that
// password, of at most bcryptReads bytes, gives it. Of the inputs with one key
// Verify reads the shortest only, so one input at most matches a bcrypt string.
// The longer ones all hold a NUL: the empty password's are NUL bytes alone.
func repeatsShorter(password []byte) bool {
	key := bcryptKey(password)
	for n, b := range password {
		if b == 0 && bcryptKey(password[:n]) == key {
			return true
		}
	}
	return false
}

// bcryptKey is what bcrypt makes of its input: the input and a NUL, repeated.
func bcryptKey(password []byte) (key [bcryptReads]byte) {
	for i := range key {
		if at := i % (len(password) + 1); at < len(password) {
			key[i] = password[at]
		}
	}
	return key
}

// place returns the index of the place s takes, or the number of places.
func (p *Policy) place(s *stored) int {
	none := len(p.dummies)
	if s.isBcrypt() {
		return none - 1 // read lets it through only where bcrypt has the last place
	}
	if s.cost == p.cfg.Params {
		if len(s.salt) == saltLen && len(s.tag) == tagLen {
			return 0
		}
		return none
	}
	if i := slices.Index(p.cfg.Other.sets, s.cost); i >= 0 {
		return i + 1
	}
	return none
}

// fresh returns a string at Params with a new salt, and no tag yet.
func (p *Policy) fresh() stored {
	return stored{cost: p.cfg.Params, salt: random(saltLen), tag: make([]byte, tagLen)}
}

// result is what one run gave. No result is read before the last run has ended.
type result struct {
	matched bool
	tag     []byte // argon2id only
}

// runAll runs the KDF of every string on password, one after another, under one
// slot. A run that has started is not abandoned.
func (p *Policy) runAll(ctx context.Context, password []byte, all []stored) ([]result, error) {
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("hash: the context ended while the call waited for a slot: %w", ctx.Err())
	}
	defer func() { <-p.slots }()
	// With a slot free and the context ended, select picks at random.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("hash: the context ended before the first run: %w", err)
	}
	results := make([]result, len(all))
	for i := range all {
		results[i] = p.derive(password, &all[i])
	}
	return results, nil
}

// derive is one run of a KDF.
func (p *Policy) derive(password []byte, s *stored) result {
	if s.isBcrypt() {
		password = password[:min(len(password), bcryptReads)]
		p.note(run{algorithm: "bcrypt", cost: s.bcryptCost, inputLen: len(password)})
		return result{matched: bcrypt.CompareHashAndPassword([]byte(s.encoded), password) == nil}
	}
	c := s.cost
	p.note(run{algorithm: "argon2id", memoryKiB: c.MemoryKiB, time: c.Time, threads: c.Threads, inputLen: len(password)})
	tag := argon2.IDKey(password, s.salt, c.Time, c.MemoryKiB, c.Threads, uint32(len(s.tag)))
	return result{matched: subtle.ConstantTimeCompare(tag, s.tag) == 1, tag: tag}
}

func (p *Policy) note(r run) {
	if p.onRun != nil {
		p.onRun(r)
	}
}

// run is one run of a KDF, as the hook of the tests sees it.
type run struct {
	algorithm       string // "argon2id" or "bcrypt"
	memoryKiB, time uint32
	threads         uint8
	cost, inputLen  int // inputLen: the bytes given to the KDF
}
