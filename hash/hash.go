package hash

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"slices"
)

// Argon2id is the cost of the strings Hash writes; every field is required.
type Argon2id struct {
	MemoryKiB uint32 // required, 19456 to 1048576 (1 GiB)
	Time      uint32 // required, 2 to 10
	Threads   uint8  // required, 1 to 16, a constant of the deployment
}

// floor is the lowest cost New accepts for Params.
var floor = Argon2id{MemoryKiB: 19456, Time: 2, Threads: 1}

// The highest costs, for Params and for a stored string alike.
const (
	maxMemoryKiB = 1 << 20
	maxTime      = 10
	maxThreads   = 16
)

// RecommendedArgon2id is m=19456 KiB, t=2, p=1.
func RecommendedArgon2id() Argon2id { return floor }

// BcryptImport says whether bcrypt strings are verified; the zero value is refused.
type BcryptImport struct {
	none      bool
	dummyCost int
}

// NoBcrypt declares that no bcrypt string exists.
func NoBcrypt() BcryptImport { return BcryptImport{none: true} }

// ImportBcrypt verifies bcrypt up to cost 15. dummyCost, 4 to 15, is the cost
// of the stored population and is what equal work runs where there is no
// bcrypt string.
func ImportBcrypt(dummyCost int) BcryptImport { return BcryptImport{dummyCost: dummyCost} }

// OtherParams lists the argon2id parameters, other than Params, that stored
// strings still use; the zero value is refused.
type OtherParams struct {
	none bool
	sets []Argon2id
}

// NoOtherParams declares that every stored argon2id string is at Params.
func NoOtherParams() OtherParams { return OtherParams{none: true} }

// StoredAlso lists 1 to 3 other parameter sets. Every attempt runs each of them
// once, so that a row at one of them costs what any other attempt costs.
func StoredAlso(sets ...Argon2id) OtherParams { return OtherParams{sets: slices.Clone(sets)} }

// Config of a Policy. Every field is required.
type Config struct {
	Params             Argon2id
	MaxStoredMemoryKiB uint32 // Params.MemoryKiB to 1048576: a stored string asking for more is not run
	Bcrypt             BcryptImport
	Other              OtherParams
	Blocklist          Blocklist
	MaxBytes           int // 256 to 4096: longer input is refused unhashed
	Concurrency        int // at least 1: calls running a KDF at once
}

// Policy is the only way to hash or verify; there is no package-level Verify.
type Policy struct {
	cfg   Config
	slots chan struct{} // one element per call that runs a KDF

	// dummies holds a string for every place of an attempt, in the order of the
	// runs: Params, the listed sets, bcrypt. Salts and tags are random.
	dummies []stored

	onRun func(run) // set by tests before the first use; called before each run
}

// New validates cfg.
func New(cfg Config) (*Policy, error) { return newPolicy(cfg, floor) }

// newPolicy is New with the lowest cost it accepts for Params.
func newPolicy(cfg Config, lowest Argon2id) (*Policy, error) {
	if err := cfg.validate(lowest); err != nil {
		return nil, err
	}
	p := &Policy{cfg: cfg, slots: make(chan struct{}, cfg.Concurrency)}
	for _, cost := range append([]Argon2id{cfg.Params}, cfg.Other.sets...) {
		p.dummies = append(p.dummies, stored{cost: cost, salt: random(saltLen), tag: random(tagLen)})
	}
	if !cfg.Bcrypt.none {
		p.dummies = append(p.dummies, dummyBcrypt(cfg.Bcrypt.dummyCost))
	}
	return p, nil
}

func (c *Config) validate(lowest Argon2id) error {
	for _, f := range []struct {
		name          string
		value, lo, hi int64
	}{
		{"Params.MemoryKiB", int64(c.Params.MemoryKiB), int64(lowest.MemoryKiB), maxMemoryKiB},
		{"Params.Time", int64(c.Params.Time), int64(lowest.Time), maxTime},
		{"Params.Threads", int64(c.Params.Threads), int64(lowest.Threads), maxThreads},
		{"MaxStoredMemoryKiB", int64(c.MaxStoredMemoryKiB), int64(c.Params.MemoryKiB), maxMemoryKiB},
		{"MaxBytes", int64(c.MaxBytes), 256, 4096},
		{"Concurrency", int64(c.Concurrency), 1, math.MaxInt64},
	} {
		if f.value < f.lo || f.value > f.hi {
			return fmt.Errorf("hash: Config.%s is %d, want %d to %d", f.name, f.value, f.lo, f.hi)
		}
	}
	if cost := c.Bcrypt.dummyCost; !c.Bcrypt.none && (cost < minBcryptCost || cost > maxBcryptCost) {
		return fmt.Errorf("hash: Config.Bcrypt has dummyCost %d, want %d to %d, or NoBcrypt", cost, minBcryptCost, maxBcryptCost)
	}
	if missing(c.Blocklist) {
		return errors.New("hash: Config.Blocklist is nil; pass NoBlocklist() to refuse no password by list")
	}
	return c.validateOther()
}

func (c *Config) validateOther() error {
	if c.Other.none {
		return nil
	}
	if n := len(c.Other.sets); n < 1 || n > 3 {
		return fmt.Errorf("hash: Config.Other lists %d sets, want StoredAlso with 1 to 3, or NoOtherParams", n)
	}
	for i, set := range c.Other.sets {
		if reason := outOfBounds(set, c.MaxStoredMemoryKiB); reason != "" {
			return fmt.Errorf("hash: Config.Other, set %d: %s", i+1, reason)
		}
		if set == c.Params || slices.Contains(c.Other.sets[:i], set) {
			return fmt.Errorf("hash: Config.Other, set %d repeats Params or another set", i+1)
		}
	}
	return nil
}

// usable refuses a Policy that New did not make.
func (p *Policy) usable() error {
	if p == nil || p.slots == nil {
		return errors.New("hash: this Policy is nil or zero; build one with New")
	}
	return nil
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails: crypto/rand ends the program instead
	return b
}
