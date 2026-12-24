package authtest_test

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

var subjectSeq atomic.Int64

func TestMemoryStores_PassSuites(t *testing.T) {
	t.Parallel()
	webauthnSuite := authtest.WebAuthnStoreSuite(authtest.WebAuthnHarness{
		NewStores: func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
			m := authtest.NewMemoryWebAuthnStore()
			return m, m
		},
		NewSubject: func(*testing.T) string { return fmt.Sprintf("subject-%d", subjectSeq.Add(1)) },
	})
	t.Run("WebAuthnStore", func(t *testing.T) {
		t.Parallel()
		webauthnSuite(t)
	})
}

func TestMemoryWebAuthnStore_DeepCopies(t *testing.T) {
	t.Parallel()
	m := authtest.NewMemoryWebAuthnStore()
	ctx := t.Context()
	yes := true
	in := webauthn.Credential{
		ID: []byte{1, 2}, Subject: "s", RPID: "rp", PublicKey: []byte{3, 4},
		Transports: []string{"usb"}, Discoverable: &yes,
	}
	if err := m.Insert(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.ID[0], in.PublicKey[0], in.Transports[0], *in.Discoverable = 9, 9, "nfc", false // after Insert

	out, err := m.List(ctx, "s", "rp")
	if err != nil || len(out) != 1 {
		t.Fatalf("List = %v, %v", out, err)
	}
	if out[0].ID[0] != 1 || out[0].PublicKey[0] != 3 || out[0].Transports[0] != "usb" || !*out[0].Discoverable {
		t.Fatalf("Insert shared memory with the caller: %+v", out[0])
	}
	out[0].ID[0], out[0].PublicKey[0], out[0].Transports[0], *out[0].Discoverable = 7, 7, "ble", false // after List

	again, err := m.List(ctx, "s", "rp")
	if err != nil || len(again) != 1 {
		t.Fatalf("List = %v, %v", again, err)
	}
	if again[0].ID[0] != 1 || again[0].PublicKey[0] != 3 || again[0].Transports[0] != "usb" || !*again[0].Discoverable {
		t.Fatalf("List shared memory with the caller: %+v", again[0])
	}

	h := []byte{5, 6}
	got, err := m.Ensure(ctx, "s", h)
	if err != nil {
		t.Fatal(err)
	}
	h[0], got[1] = 0, 0
	handleAgain, err := m.Ensure(ctx, "s", []byte{1})
	if err != nil || handleAgain[0] != 5 || handleAgain[1] != 6 {
		t.Fatalf("Ensure shared memory with the caller: %v, %v", handleAgain, err)
	}
}

func TestMemoryWebAuthnStore_Delete(t *testing.T) {
	t.Parallel()
	m := authtest.NewMemoryWebAuthnStore()
	ctx := t.Context()
	c := webauthn.Credential{ID: []byte{1}, Subject: "s", RPID: "rp"}
	if err := m.Insert(ctx, c); err != nil {
		t.Fatal(err)
	}
	m.Delete("other", c.ID) // wrong subject: no effect
	got, err := m.List(ctx, "s", "rp")
	if err != nil || len(got) != 1 {
		t.Fatalf("Delete for another subject removed the credential: %v, %v", got, err)
	}
	m.Delete("s", c.ID)
	got, err = m.List(ctx, "s", "rp")
	if err != nil || len(got) != 0 {
		t.Fatalf("Delete left the credential: %v, %v", got, err)
	}
}

func TestMemoryWebAuthnStore_ZeroValueAndForeignPaths(t *testing.T) {
	t.Parallel()
	var m authtest.MemoryWebAuthnStore // the zero value is usable
	ctx := t.Context()
	if _, err := m.Subject(ctx, []byte{1}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Subject on a zero store error = %v, want store.ErrNotFound", err)
	}
	if _, err := m.Ensure(ctx, "a", []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Ensure(ctx, "b", []byte{1}); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("Ensure of a handle another subject holds error = %v, want store.ErrDuplicate", err)
	}
	if err := m.MarkCloneSuspected(ctx, "a", []byte{9}, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MarkCloneSuspected of an unknown credential error = %v, want store.ErrNotFound", err)
	}
}
