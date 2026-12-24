package keyring_test

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// phases are the rings of one rotation, in the order they are deployed.
type phases struct{ old, phase1, phase2, after *keyring.Ring }

func rotation(tb testing.TB) phases {
	tb.Helper()
	const a, v = keyring.Active, keyring.VerifyOnly
	return phases{
		old:    mustRing(tb, key("k1", 0, a)),
		phase1: mustRing(tb, key("k1", 0, a), key("k2", 40, v)),
		phase2: mustRing(tb, key("k2", 40, a), key("k1", 0, v)),
		after:  mustRing(tb, key("k2", 40, a)),
	}
}

// issued is one digest and one sealed value made by the same ring.
type issued struct {
	digest keyring.Digest
	sealed keyring.Sealed
}

const (
	rotatedDigest = "session.token"
	rotatedSeal   = "totp.secret"
)

func issue(tb testing.TB, r *keyring.Ring) issued {
	tb.Helper()
	return issued{
		digest: mustDigest(tb, r, rotatedDigest, []byte("token")),
		sealed: mustSeal(tb, r, rotatedSeal, []byte("owner"), []byte("plaintext")),
	}
}

// wantReads checks every way r can read v: all of them succeed or none does.
func wantReads(tb testing.TB, name string, r *keyring.Ring, v issued, want bool) {
	tb.Helper()
	if got := r.Verify(rotatedDigest, []byte("token"), v.digest); got != want {
		tb.Errorf("%s: Verify = %v", name, got)
	}
	id, _ := v.digest.KeyID()
	if got := r.VerifyTag(rotatedDigest, id, []byte("token"), v.digest.Tag()); got != want {
		tb.Errorf("%s: VerifyTag = %v", name, got)
	}
	candidates, err := r.Candidates(rotatedDigest, []byte("token"))
	if err != nil {
		tb.Fatal(err)
	}
	if got := slices.ContainsFunc(candidates, v.digest.Equal); got != want {
		tb.Errorf("%s: found among the candidates = %v", name, got)
	}
	plaintext, err := r.Open(rotatedSeal, []byte("owner"), v.sealed)
	if !want {
		wantRefused(tb, name, plaintext, err)
	} else if err != nil || string(plaintext) != "plaintext" {
		tb.Errorf("%s: Open = %q, %v", name, plaintext, err)
	}
}

// Values made before, during and after a rotation. Neighboring deployments
// read each other's values, so a promotion invalidates nothing and going back
// from phase 2 to phase 1 is safe.
func TestRotation_TwoPhase(t *testing.T) {
	t.Parallel()

	p := rotation(t)
	underK1 := map[string]bool{"old": true, "phase 1": true, "phase 2": true, "after": false}
	underK2 := map[string]bool{"old": false, "phase 1": true, "phase 2": true, "after": true}
	rings := map[string]*keyring.Ring{"old": p.old, "phase 1": p.phase1, "phase 2": p.phase2, "after": p.after}
	for maker, readers := range map[string]map[string]bool{
		"old": underK1, "phase 1": underK1, "phase 2": underK2, "after": underK2,
	} {
		v := issue(t, rings[maker])
		for reader, want := range readers {
			wantReads(t, fmt.Sprintf("made by %s, read by %s", maker, reader), rings[reader], v, want)
		}
	}
}

// Attack: keep using what a removed key made. A refusal must not destroy the
// value either: the same bytes pass once the key is back.
func TestRotation_KeyRemoval(t *testing.T) {
	t.Parallel()

	p := rotation(t)
	underK1, underK2 := issue(t, p.phase1), issue(t, p.phase2)
	compromised := mustRing(t, key("k3", 80, keyring.Active), key("k2", 40, keyring.VerifyOnly))
	lost := mustRing(t, key("k3", 80, keyring.Active), key("k4", 120, keyring.VerifyOnly))
	for _, step := range []struct {
		name   string
		ring   *keyring.Ring
		k1, k2 bool
	}{
		{"before", p.phase2, true, true},
		{"old key dropped", p.after, false, true},
		{"compromised key removed at once", compromised, false, true},
		{"every key lost", lost, false, false},
		{"keys back", p.phase2, true, true},
	} {
		wantReads(t, step.name+", value of k1", step.ring, underK1, step.k1)
		wantReads(t, step.name+", value of k2", step.ring, underK2, step.k2)
	}
}

// The procedure that moves sealed values to the new key: every row whose KeyID
// is not ActiveID.
func TestRotation_ResealFindsEveryOldRow(t *testing.T) {
	t.Parallel()

	p := rotation(t)
	type row struct {
		owner  []byte
		sealed keyring.Sealed
	}
	rows := make([]row, 10)
	for i := range rows {
		maker := p.phase1
		if i%3 == 0 {
			maker = p.phase2
		}
		rows[i].owner = []byte{'u', byte('0' + i)}
		rows[i].sealed = mustSeal(t, maker, rotatedSeal, rows[i].owner, []byte{byte(i)})
	}

	var resealed []int
	for i := range rows {
		if id, ok := rows[i].sealed.KeyID(); !ok || id == p.phase2.ActiveID() {
			continue
		}
		plaintext, err := p.phase2.Open(rotatedSeal, rows[i].owner, rows[i].sealed)
		if err != nil {
			t.Fatal(err)
		}
		rows[i].sealed = mustSeal(t, p.phase2, rotatedSeal, rows[i].owner, plaintext)
		resealed = append(resealed, i)
	}
	if want := []int{1, 2, 4, 5, 7, 8}; !slices.Equal(resealed, want) {
		t.Errorf("sealed again: rows %v, want %v", resealed, want)
	}
	for i := range rows {
		got, err := p.after.Open(rotatedSeal, rows[i].owner, rows[i].sealed)
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Errorf("row %d without the old key: Open = %x, %v", i, got, err)
		}
	}
}

// Nothing in a subkey names the deployment, so a secret of its own is what
// keeps two of them apart.
func TestRing_SharedSecretIsOneDeployment(t *testing.T) {
	t.Parallel()

	production := mustRing(t, key("k1", 0, keyring.Active))
	v := issue(t, production)
	wantReads(t, "same id and secret", mustRing(t, key("k1", 0, keyring.Active)), v, true)
	wantReads(t, "a secret of its own", mustRing(t, key("k1", 40, keyring.Active)), v, false)
}

func TestRing_ConcurrentUse(t *testing.T) {
	t.Parallel()

	p := rotation(t)
	r, underK1 := p.phase2, issue(t, p.old)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 20 {
				wantReads(t, "own value", r, issue(t, r), true)
				wantReads(t, "value of the old key", r, underK1, true)
				if got := r.ActiveID(); got != "k2" {
					t.Errorf("ActiveID() = %q", got)
				}
				if got := fmt.Sprint(r); got != "keyring.Ring[k2:active k1:verify-only]" {
					t.Errorf("the ring prints %q", got)
				}
			}
		})
	}
	wg.Wait()
}
