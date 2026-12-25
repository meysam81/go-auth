//nolint:misspell // Equalise is the published name of a method
package hash_test

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/meysam81/go-auth/v2/hash"
)

// examplePolicy is the policy of an application that never stored bcrypt.
func examplePolicy() *hash.Policy {
	policy, err := hash.New(hash.Config{
		Params:             hash.RecommendedArgon2id(),
		MaxStoredMemoryKiB: hash.RecommendedArgon2id().MemoryKiB,
		Bcrypt:             hash.NoBcrypt(),
		Other:              hash.NoOtherParams(),
		Blocklist:          hash.NoBlocklist(),
		MaxBytes:           256,
		Concurrency:        4,
	})
	if err != nil {
		panic(err)
	}
	return policy
}

func ExampleNew() {
	cfg := hash.Config{
		Params:             hash.RecommendedArgon2id(),
		MaxStoredMemoryKiB: 65536,
		Bcrypt:             hash.ImportBcrypt(10), // the rows of the old system are at cost 10
		Other:              hash.NoOtherParams(),
		MaxBytes:           256,
		Concurrency:        4,
	}
	_, err := hash.New(cfg)
	fmt.Println(err)
	cfg.Blocklist = hash.NoBlocklist()
	_, err = hash.New(cfg)
	fmt.Println(err)
	// Output:
	// hash: Config.Blocklist is nil; pass NoBlocklist() to refuse no password by list
	// <nil>
}

func ExamplePolicy_Hash() {
	ctx, policy := context.Background(), examplePolicy()
	short, long := []byte("too short"), []byte("fifteen characters or more")
	_, err := policy.Hash(ctx, hash.NewPassword{Password: short, MinRunes: 15})
	if rejected, ok := errors.AsType[*hash.RejectedError](err); ok && rejected.Reason == hash.TooShort {
		fmt.Println("use at least", rejected.MinRunes, "characters")
	}
	encoded, err := policy.Hash(ctx, hash.NewPassword{Password: long, MinRunes: 15})
	fmt.Println(strings.HasPrefix(encoded, "$argon2id$v=19$m=19456,t=2,p=1$"), err)
	// Output:
	// use at least 15 characters
	// true <nil>
}

func ExamplePolicy_Verify() {
	ctx, policy := context.Background(), examplePolicy()
	input := []byte("fifteen characters or more")
	encoded, err := policy.Hash(ctx, hash.NewPassword{Password: input, MinRunes: 15})
	if err != nil {
		fmt.Println(err)
		return
	}
	res, err := policy.Verify(ctx, input, encoded)
	fmt.Println("rehash:", res.NeedsRehash, err)
	_, err = policy.Verify(ctx, []byte("another password"), encoded)
	fmt.Println(errors.Is(err, hash.ErrMismatch))
	// Output:
	// rehash: false <nil>
	// true
}

// Where there is no account, do the work of a compare and give its answer.
func ExamplePolicy_Equalise() {
	err := examplePolicy().Equalise(context.Background(), []byte("a guess"))
	fmt.Println(errors.Is(err, hash.ErrMismatch))
	// Output: true
}

// Before an import, find the rows whose owners could never sign in.
func ExamplePolicy_ValidateImported() {
	err := examplePolicy().ValidateImported("a digest of the old system")
	fmt.Println(errors.Is(err, hash.ErrUnsupported), err)
	// Output: true hash: unsupported encoding: unknown format
}
