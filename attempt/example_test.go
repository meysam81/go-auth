package attempt_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/keyring"
)

// exampleRing stands in for the ring your application builds from its secret.
func exampleRing() *keyring.Ring {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "2100-02", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		log.Fatal(err)
	}
	return ring
}

// A budget for reset mails, by recipient. Over it nothing is sent, and the
// answer is the one of a mail that was: anything else tells a stranger what the
// owner did.
func ExampleLimiter_Hit() {
	mails, err := attempt.New(attempt.Config{
		Ring: exampleRing(), Audit: audit.Discard(), Name: "mail.reset",
		Limit: attempt.Limit{Max: 2, Window: time.Hour},
	})
	if err != nil {
		log.Fatal(err)
	}
	counters := attempttest.NewMemoryStore() // your table, in production

	requestReset := func(ctx context.Context, address string, now time.Time) (string, error) {
		key, err := mails.Key(address)
		if err != nil {
			return "", err
		}
		switch _, err := mails.Hit(ctx, counters, key, now); {
		case err == nil:
			fmt.Println("sent")
		case !errors.Is(err, attempt.ErrExceeded):
			return "", err // the store failed: a server error, never a send
		}
		return "If the address has an account, a mail is on its way.", nil
	}
	now := time.Now()
	for range 3 {
		answer, err := requestReset(context.Background(), "owner@example.com", now)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(answer)
	}
	// Output:
	// sent
	// If the address has an account, a mail is on its way.
	// sent
	// If the address has an account, a mail is on its way.
	// If the address has an account, a mail is on its way.
}

func exampleGuard() *attempt.PasswordGuard {
	guard, err := attempt.NewPasswordGuard(attempt.PasswordConfig{
		Ring: exampleRing(), Audit: audit.Discard(), Name: "sign-in",
		Pair:         attempt.Limit{Max: 3, Window: 15 * time.Minute},
		Identifier:   attempt.Thresholds{Friction: 5, Ceiling: 10, Stop: attempt.NoStop, Window: 24 * time.Hour},
		SourceNarrow: attempt.Limit{Max: 30, Window: time.Hour},
		SourceWide:   attempt.Limit{Max: 100, Window: time.Hour},
	})
	if err != nil {
		log.Fatal(err)
	}
	return guard
}

// The order around a compare: Begin first, then the compare, then ChargeSources
// for an attempt that did not sign in and Succeeded for one that did.
func ExamplePasswordGuard() {
	guard, store := exampleGuard(), attempttest.NewMemoryStore()
	client := netip.MustParseAddr("192.0.2.1")

	signIn := func(ctx context.Context, identifier string, matches bool, now time.Time) (string, error) {
		gate, err := guard.Begin(ctx, store, store, identifier, client, now)
		if err != nil {
			return "", err // a server error: an attempt that is not counted is not compared
		}
		switch gate.Decision {
		case attempt.Proceed, attempt.Friction, attempt.Ceiling, attempt.Closed:
		case attempt.Blocked:
			return "too many attempts, come back in " + gate.RetryAt.Sub(now).String(), nil
		default:
			return "", errors.New("unknown decision")
		}
		// Compare the password here: matches stands in for the outcome. At Closed
		// the same work is done without the stored password, so nothing matches.
		stepUp := gate.Decision == attempt.Ceiling || gate.Decision == attempt.Closed
		matched := matches && gate.Decision != attempt.Closed
		if stepUp || !matched {
			if err := guard.ChargeSources(ctx, store, client, gate.Decision, matched, now); err != nil {
				return "", err
			}
		}
		switch {
		case stepUp:
			return "check your mail", nil // whatever the outcome
		case !matched:
			return "wrong identifier or password", nil
		}
		return "signed in", guard.Succeeded(ctx, store, identifier, client)
	}

	now := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, matches := range []bool{false, true, false, false, false, true} {
		answer, err := signIn(context.Background(), "owner@example.com", matches, now)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(answer)
	}
	// Output:
	// wrong identifier or password
	// signed in
	// wrong identifier or password
	// wrong identifier or password
	// wrong identifier or password
	// too many attempts, come back in 15m0s
}

// Past the ceiling an identifier stays stepped up until Lift, which follows a
// completed step-up or password reset.
func ExamplePasswordGuard_Lift() {
	ctx, now := context.Background(), time.Now()
	guard, store := exampleGuard(), attempttest.NewMemoryStore()
	begin := func(host byte, now time.Time) attempt.Decision {
		client := netip.AddrFrom4([4]byte{192, 0, 2, host})
		gate, err := guard.Begin(ctx, store, store, "owner@example.com", client, now)
		if err != nil {
			log.Fatal(err)
		}
		return gate.Decision
	}
	for host := range byte(11) {
		begin(host, now)
	}
	nextMonth := now.AddDate(0, 1, 0)
	fmt.Println(begin(50, nextMonth) == attempt.Ceiling)

	// An operator who unlocks the account has no client address.
	if err := guard.Lift(ctx, store, store, "owner@example.com", netip.Addr{}); err != nil {
		log.Fatal(err)
	}
	fmt.Println(begin(51, nextMonth) == attempt.Proceed)
	// Output:
	// true
	// true
}

// The parts of a budget key that names a client. An IPv4 client has no wide
// network, and Key refuses the empty part.
func ExampleNetwork() {
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8:1:2::9"} {
		narrow, wide := attempt.Network(netip.MustParseAddr(s)).Strings()
		fmt.Printf("%q %q\n", narrow, wide)
	}
	// Output:
	// "192.0.2.1/32" ""
	// "192.0.2.1/32" ""
	// "2001:db8:1:2::/64" "2001:db8:1::/48"
}
