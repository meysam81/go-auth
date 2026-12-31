package session

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

func sampleTicket(t testing.TB) ticket {
	t.Helper()
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return ticket{generation: 7, expiry: 1 << 50, since: "fingerprint", added: []amr.Proof{
		{Kind: amr.PasskeyInput, ID: id}, {Kind: amr.RecoveryInput, ID: []byte("sheet")},
	}}
}

// One encoding has one meaning: what is cut, padded, of another version or of
// another shape is no ticket.
func TestParseTicket_RefusesEveryOtherShape(t *testing.T) {
	t.Parallel()
	want := sampleTicket(t)
	good := want.encode()
	if got, ok := parseTicket(good); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("the round trip: %+v, %v", got, ok)
	}
	for n := range good {
		if got, ok := parseTicket(good[:n]); ok && bytes.Equal(got.encode(), good) {
			t.Fatalf("a ticket cut to %d bytes parses as the whole", n)
		}
	}
	eight, version, since := make([]byte, 8), []byte{ticketVersion}, []byte("f")
	for name, b := range map[string][]byte{
		"empty":                    nil,
		"another version":          keyring.Frame([]byte{2}, eight, eight, since),
		"a longer version":         keyring.Frame([]byte{ticketVersion, 0}, eight, eight, since),
		"no version":               keyring.Frame(nil, eight, eight, since),
		"three parts":              keyring.Frame(version, eight, eight),
		"a short generation":       keyring.Frame(version, eight[:7], eight, since),
		"a long generation":        keyring.Frame(version, make([]byte, 9), eight, since),
		"a short expiry":           keyring.Frame(version, eight, eight[:7], since),
		"a long expiry":            keyring.Frame(version, eight, make([]byte, 9), since),
		"a kind without an id":     keyring.Frame(version, eight, eight, since, []byte{2}),
		"an empty kind":            keyring.Frame(version, eight, eight, since, nil, []byte("a")),
		"a kind of two bytes":      keyring.Frame(version, eight, eight, since, []byte{2, 2}, []byte("a")),
		"a byte behind it":         append(bytes.Clone(good), 0),
		"a length behind it":       append(bytes.Clone(good), 0, 0, 0),
		"a part that is not there": append(bytes.Clone(good), 0, 0, 0, 1),
		"a length of 4 GiB":        {0xff, 0xff, 0xff, 0xff, 1},
	} {
		if got, ok := parseTicket(b); ok {
			t.Errorf("%s parses as %+v", name, got)
		}
	}
	last := keyring.Frame(version, eight, eight, since, []byte{2}, nil)
	if got, ok := parseTicket(last); !ok || !bytes.Equal(got.encode(), last) {
		t.Errorf("a ticket that ends in an empty part: %+v, %v", got, ok)
	}
	if got, ok := parseTicket(keyring.Frame(version, eight, eight, since)); !ok || len(got.added) != 0 {
		t.Errorf("a ticket without an added proof: %+v, %v", got, ok)
	}
}

func FuzzParseTicket(f *testing.F) {
	good := sampleTicket(f)
	f.Add(good.encode())
	f.Add(good.encode()[:20])
	f.Add([]byte{0, 0, 0, 1, ticketVersion})
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, ok := parseTicket(b)
		if ok && !bytes.Equal(got.encode(), b) {
			t.Fatalf("% x parses, and encodes to % x", b, got.encode())
		}
	})
}

// A ticket holds as many proofs as were added: ConfirmTicket sets no limit.
func TestParseTicket_MoreProofsThanTwo(t *testing.T) {
	t.Parallel()
	want := sampleTicket(t)
	want.added = append(want.added, amr.Proof{Kind: amr.PasskeyInput, ID: []byte("another")})
	if got, ok := parseTicket(want.encode()); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("the round trip: %+v, %v", got, ok)
	}
}
