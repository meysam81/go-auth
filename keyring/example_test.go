package keyring_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/meysam81/go-auth/v2/keyring"
)

// newSecret stands for reading 32 random bytes from wherever the application
// keeps its secrets.
func newSecret() keyring.Secret {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return keyring.NewSecret(string(b))
}

// A rotation has two phases: every instance learns the new key before any
// instance uses it.
func ExampleNew() {
	first, second := newSecret(), newSecret()

	phase1, err := keyring.New(
		keyring.Key{ID: "2026-01", Secret: first, State: keyring.Active},
		keyring.Key{ID: "2026-07", Secret: second, State: keyring.VerifyOnly},
	)
	if err != nil {
		log.Fatal(err)
	}
	phase2, err := keyring.New(
		keyring.Key{ID: "2026-07", Secret: second, State: keyring.Active},
		keyring.Key{ID: "2026-01", Secret: first, State: keyring.VerifyOnly},
	)
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("presented token")
	before, err := phase1.Digest("app.invite", msg)
	if err != nil {
		log.Fatal(err)
	}
	after, err := phase2.Digest("app.invite", msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(phase2)
	fmt.Println(phase2.Verify("app.invite", msg, before), phase1.Verify("app.invite", msg, after))
	// Output:
	// keyring.Ring[2026-07:active 2026-01:verify-only]
	// true true
}

// A token carries no key id, so its row is looked up under every key.
func ExampleRing_Candidates() {
	first, second := newSecret(), newSecret()
	old, err := keyring.New(keyring.Key{ID: "k1", Secret: first, State: keyring.Active})
	if err != nil {
		log.Fatal(err)
	}
	stored, err := old.Digest("app.invite", []byte("presented token"))
	if err != nil {
		log.Fatal(err)
	}
	rows := map[string]string{string(stored): "invitation 7"}

	current, err := keyring.New(
		keyring.Key{ID: "k2", Secret: second, State: keyring.Active},
		keyring.Key{ID: "k1", Secret: first, State: keyring.VerifyOnly},
	)
	if err != nil {
		log.Fatal(err)
	}
	candidates, err := current.Candidates("app.invite", []byte("presented token"))
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range candidates {
		if row, ok := rows[string(d)]; ok {
			id, _ := d.KeyID()
			fmt.Println(row, "under", id)
		}
	}
	// Output: invitation 7 under k1
}

// The associated data names the owner, so a value copied to another row does
// not open there.
func ExampleRing_Seal() {
	ring, err := keyring.New(keyring.Key{ID: "k1", Secret: newSecret(), State: keyring.Active})
	if err != nil {
		log.Fatal(err)
	}
	sealed, err := ring.Seal("app.webhook", []byte("customer 1"), []byte("signing key"))
	if err != nil {
		log.Fatal(err)
	}

	plaintext, err := ring.Open("app.webhook", []byte("customer 1"), sealed)
	fmt.Printf("%s %v\n", plaintext, err)
	_, err = ring.Open("app.webhook", []byte("customer 2"), sealed)
	fmt.Println(errors.Is(err, keyring.ErrOpen))
	// Output:
	// signing key <nil>
	// true
}

func ExampleSecret() {
	config := struct {
		Name     string
		Password keyring.Secret
	}{"database", keyring.NewSecret("correct horse")}

	fmt.Printf("%+v\n", config)
	encoded, err := json.Marshal(config)
	fmt.Println(string(encoded), err)
	fmt.Println(config.Password.Reveal())
	// Output:
	// {Name:database Password:[redacted]}
	// {"Name":"database","Password":"[redacted]"} <nil>
	// correct horse
}

func ExampleFrame() {
	fmt.Printf("%x\n", keyring.Frame([]byte("a"), []byte("bc")))
	fmt.Printf("%x\n", keyring.Frame([]byte("ab"), []byte("c")))
	// Output:
	// 0000000161000000026263
	// 0000000261620000000163
}
