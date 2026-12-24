package hash

import "slices"

// Run is one run of a key derivation function, as a test sees it.
type Run = run

// CheapParams are the Params of [NewCheap].
var CheapParams = Argon2id{MemoryKiB: 64, Time: 1, Threads: 1}

// CheapListed are the listed sets of [NewCheap].
var CheapListed = []Argon2id{{MemoryKiB: 8, Time: 1, Threads: 1}, {MemoryKiB: 256, Time: 2, Threads: 1}}

// CheapConfig returns the configuration of [NewCheap], each edit applied.
func CheapConfig(edits ...func(*Config)) Config {
	cfg := Config{
		Params:             CheapParams,
		MaxStoredMemoryKiB: 1024,
		Bcrypt:             ImportBcrypt(4),
		Other:              StoredAlso(slices.Clone(CheapListed)...),
		Blocklist:          NoBlocklist(),
		MaxBytes:           256,
		Concurrency:        4,
	}
	for _, edit := range edits {
		edit(&cfg)
	}
	return cfg
}

// NewCheap is [New] with one difference: the lower bound of Params is m=8, t=1,
// p=1, so that a test runs the real functions in well under a millisecond.
func NewCheap(cfg Config) (*Policy, error) {
	return newPolicy(cfg, Argon2id{MemoryKiB: 8, Time: 1, Threads: 1})
}

// Record calls f immediately before each run of p. Call it before the first use.
func Record(p *Policy, f func(Run)) { p.onRun = f }

// ArgonRun is the record of an argon2id run.
func ArgonRun(cost Argon2id, inputLen int) Run {
	return Run{algorithm: "argon2id", memoryKiB: cost.MemoryKiB, time: cost.Time, threads: cost.Threads, inputLen: inputLen}
}

// BcryptRun is the record of a bcrypt run.
func BcryptRun(cost, inputLen int) Run {
	return Run{algorithm: "bcrypt", cost: cost, inputLen: inputLen}
}

// MadeString is the argon2id string of password at any cost, with a random salt
// and a tag of any length.
func MadeString(p *Policy, password string, cost Argon2id, saltBytes, tagBytes int) string {
	return madeString(p, password, cost, saltBytes, tagBytes)
}
