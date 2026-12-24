package hash

import (
	"context"
	"crypto/subtle"
	"fmt"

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
