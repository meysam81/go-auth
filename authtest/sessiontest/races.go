package sessiontest

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// scenario is one forced interleaving: the second call of race runs inside the
// first, between two of its data accesses. It accepts what either order of the
// two allows and nothing else.
type scenario struct {
	name  string
	needs Capabilities
	run   func(t *testing.T, p *probe, race func(first, second func()))
}

// raced holds the raced methods of the contract, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each.
var raced = []struct {
	method    string
	needs     Capabilities
	scenarios []scenario
}{
	{"Create", everyStore, []scenario{
		{"SameFamily", everyStore, createInsideCreateOfOneFamily},
		{"SameDigest", everyStore, createInsideCreateOfOneDigest},
		{"Purge", purges, purgeInsideCreate},
	}},
	{"Activate", everyStore, []scenario{
		{"Activate", everyStore, activateInsideActivate},
		{"Revoke", everyStore, revokeInsideActivate},
		{"RevokeSubject", everyStore, revokeSubjectInsideActivate},
		{"Purge", purges, purgeInsideActivate},
		{"Rekey", rotates, rekeyInsideActivate},
	}},
	{"Rekey", everyStore, []scenario{
		{"Rekey", everyStore, rekeyInsideRekey},
		{"Rotate", rotates, rotateInsideRekey},
		{"Activate", rotates, activateInsideRekey},
		{"Revoke", everyStore, revokeInsideRekey},
	}},
	{"Revoke", everyStore, []scenario{
		{"Revoke", everyStore, revokeInsideRevoke},
		{"Activate", everyStore, activateInsideRevoke},
		{"Rotate", rotates, rotateInsideRevoke},
	}},
	{"RevokeSubject", everyStore, []scenario{
		{"Activate", everyStore, activateInsideRevokeSubject},
		{"Rotate", rotates, rotateInsideRevokeSubject},
		{"Revoke", everyStore, revokeInsideRevokeSubject},
	}},
	{"Lookup", everyStore, []scenario{
		{"Rekey", everyStore, rekeyInsideLookup},
	}},
	{"Rotate", rotates, []scenario{
		{"TwoFirstRotations", rotates, rotateInsideRotate},
		{"RevokeSubject", rotates, revokeSubjectInsideRotate},
		{"Purge", Capabilities{Rotate: true, Purge: true}, purgeInsideRotate},
		{"Activate", rotates, activateInsideRotate},
	}},
	{"EraseSuccessors", rotates, []scenario{
		{"Replay", rotates, replayInsideErase},
		{"Activate", rotates, activateInsideErase},
	}},
	{"Touch", touches, []scenario{
		{"Touch", touches, touchInsideTouch},
		{"Activate", Capabilities{Touch: true, Rotate: true}, activateInsideTouch},
	}},
	{"Purge", purges, []scenario{
		{"Rotate", Capabilities{Rotate: true, Purge: true}, rotateInsidePurge},
		{"Activate", purges, activateInsidePurge},
		{"Create", purges, createInsidePurge},
	}},
	{"SetAttrs", writes, []scenario{
		{"SetAttrs", writes, setAttrsInsideSetAttrs},
		{"Revoke", writes, revokeInsideSetAttrs},
	}},
}

// The calls the races are made of. Each records its answer; none ends its
// goroutine.

// answer is what one racing call answered.
type answer struct {
	ok  bool
	n   int
	res session.RotateResult
	err error
}

func (p *probe) activation(got *answer, a session.Activation, now time.Time) func() {
	return func() { got.ok, got.err = p.store.Activate(p.ctx, a, now) }
}

func (p *probe) rekeying(got *answer, k session.Rekey) func() {
	return func() { got.ok, got.err = p.store.Rekey(p.ctx, k, exact) }
}

func (p *probe) revocation(got *answer, f *fam) func() {
	return func() {
		got.ok, got.err = p.store.Revoke(p.ctx, f.rec.Subject, f.rec.Family, exact)
		if got.ok {
			got.n = 1
		}
	}
}

func (p *probe) subjectRevocation(got *answer) func() {
	return func() {
		got.n, got.err = p.store.RevokeSubject(p.ctx, p.subject, "", exact)
		got.ok = got.n > 0
	}
}

func (p *probe) purge(t *testing.T, got *answer) func() {
	t.Helper()
	purger := as[session.Purger](t, p)
	return func() { got.err = purger.Purge(p.ctx, p.subject, exact) }
}

func (p *probe) rotation(t *testing.T, got *answer, r session.Rotation, now time.Time) func() {
	t.Helper()
	rotator := as[session.Rotator](t, p)
	return func() { got.res, got.err = rotator.Rotate(p.ctx, r, now) }
}

func noErrors(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("one of the two calls failed: %v", err)
	}
}

// oneTrue requires that one of the two calls answered true, and returns which.
func oneTrue(t *testing.T, why string, got *[2]answer) int {
	t.Helper()
	noErrors(t, got[0].err, got[1].err)
	if got[0].ok == got[1].ok {
		t.Fatalf("%s answered %v and %v, want one true", why, got[0].ok, got[1].ok)
	}
	if got[1].ok {
		return 1
	}
	return 0
}

// mustEnd requires that the family has ended and that the digests no longer
// activate.
func (p *probe) mustEnd(t *testing.T, why string, f *fam, digests ...keyring.Digest) {
	t.Helper()
	if state := p.get(t, why, f.rec.Family).State; state != session.StateRevoked {
		t.Fatalf("%s: the family is in state %d after a revoke that reported it ended, want revoked", why, state)
	}
	for _, d := range digests {
		p.activatesNot(t, why, f, d)
	}
}

func (p *probe) activatesNot(t *testing.T, why string, f *fam, d keyring.Digest) {
	t.Helper()
	ok, err := p.store.Activate(p.ctx, session.Activation{Family: f.rec.Family, Digest: d, Fingerprint: p.fingerprint(t)}, exact)
	if ok || err != nil {
		t.Fatalf("%s: a token was activated afterwards: %v, %v", why, ok, err)
	}
}

// oneHead requires that exactly one of the tokens is current.
func (p *probe) oneHead(t *testing.T, why string, digests ...keyring.Digest) {
	t.Helper()
	heads := 0
	for i, d := range digests {
		if slices.ContainsFunc(digests[:i], func(seen keyring.Digest) bool { return bytes.Equal(seen, d) }) {
			continue
		}
		_, row, err := p.store.Lookup(p.ctx, []keyring.Digest{d})
		switch {
		case err == nil && row.State == session.TokenCurrent:
			heads++
		case err != nil && !errors.Is(err, store.ErrNotFound):
			t.Fatalf("%s: Lookup: %v", why, err)
		}
	}
	if heads != 1 {
		t.Fatalf("%s: the family has %d current tokens, want 1", why, heads)
	}
}

// twoCreates races two Creates and requires one family stored whole and nothing
// of the other.
func (p *probe) twoCreates(t *testing.T, fams [2]fam, race func(first, second func())) {
	t.Helper()
	var errs [2]error
	race(
		func() { errs[0] = p.store.Create(p.ctx, fams[0].rec, fams[0].rows[0], exact) },
		func() { errs[1] = p.store.Create(p.ctx, fams[1].rec, fams[1].rows[0], exact) },
	)
	won := mutant.OneWinner(t, "Create inside a Create", errs[:], store.ErrDuplicate)
	p.unchanged(t, "the family of the Create that answered nil", fams[won])
	lost := &fams[1-won]
	if lost.rec.Family != fams[won].rec.Family {
		p.noFamily(t, "the family of the Create that lost", lost.rec.Family)
	} else {
		p.noToken(t, "the token of the Create that lost", lost.rows[0].Digest)
	}
}

func createInsideCreateOfOneFamily(t *testing.T, p *probe, race func(first, second func())) {
	p.pending(t, exact)
	fams := [2]fam{p.build(t, exact), p.build(t, exact)}
	fams[1].rec.Family, fams[1].rows[0].Family = fams[0].rec.Family, fams[0].rec.Family
	p.twoCreates(t, fams, race)
}

func createInsideCreateOfOneDigest(t *testing.T, p *probe, race func(first, second func())) {
	p.pending(t, exact)
	fams := [2]fam{p.build(t, exact), p.build(t, exact)}
	fams[1].rows[0].Digest = fams[0].rows[0].Digest
	p.twoCreates(t, fams, race)
}

// createdOrPurged races a Create with a Purge of its subject. In either order
// nothing of the subject is left.
func (p *probe) createdOrPurged(t *testing.T, race func(create, purge func())) {
	t.Helper()
	p.pending(t, exact)
	f := p.build(t, exact)
	var created, purged answer
	race(func() { created.err = p.store.Create(p.ctx, f.rec, f.rows[0], exact) }, p.purge(t, &purged))
	noErrors(t, purged.err)
	if created.err != nil && !only(created.err, session.ErrPurged) {
		t.Fatalf("Create beside a Purge: error = %v, want nil or session.ErrPurged", created.err)
	}
	p.gone(t, "a family created beside a Purge of its subject", f)
}

func purgeInsideCreate(t *testing.T, p *probe, race func(first, second func())) {
	p.createdOrPurged(t, race)
}

func createInsidePurge(t *testing.T, p *probe, race func(first, second func())) {
	p.createdOrPurged(t, func(create, purge func()) { race(purge, create) })
}

// eachActivation runs what for the two paths of Activate: a mint and, where the
// store rotates, a rotation in flight.
func (p *probe) eachActivation(t *testing.T, what func(t *testing.T, path string, p *probe, f *fam, a session.Activation)) {
	t.Helper()
	mint := *p
	mint.subject = p.h.NewSubject(t)
	f := mint.pending(t, exact)
	what(t, "a mint", &mint, &f, session.Activation{Family: f.rec.Family, Digest: f.rows[0].Digest})
	if p.h.Capabilities.Rotate {
		rotation := *p
		rotation.subject = p.h.NewSubject(t)
		g := rotation.live(t, exact)
		r := rotation.startRotation(t, &g, exact)
		what(t, "a rotation", &rotation, &g, session.Activation{Family: g.rec.Family, Digest: r.Next.Digest, Fingerprint: p.fingerprint(t)})
	}
}

func activateInsideActivate(t *testing.T, p *probe, race func(first, second func())) {
	p.eachActivation(t, func(t *testing.T, path string, p *probe, f *fam, a session.Activation) {
		var got [2]answer
		race(p.activation(&got[0], a, exact), p.activation(&got[1], a, exact))
		oneTrue(t, path+" activated twice", &got)
		p.oneHead(t, path+" activated twice", a.Digest, f.rows[0].Digest)
	})
}

// activateAndRevoke races the activation of a mint, then of a rotation, with a
// revoke. The family was live or pending at the revoke in either order, so the
// revoke reports it, and it must stay ended (CWE-362).
func (p *probe) activateAndRevoke(t *testing.T, subjectWide bool, race func(activate, revoke func())) {
	t.Helper()
	p.eachActivation(t, func(t *testing.T, path string, p *probe, f *fam, a session.Activation) {
		var active, ended answer
		way := p.revocation(&ended, f)
		if subjectWide {
			way = p.subjectRevocation(&ended)
		}
		race(p.activation(&active, a, exact), way)
		noErrors(t, active.err, ended.err)
		if ended.n != 1 {
			t.Fatalf("%s beside a revoke: the revoke ended nothing", path)
		}
		p.mustEnd(t, path+" beside a revoke", f, a.Digest)
	})
}

func revokeInsideActivate(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndRevoke(t, false, race)
}

func revokeSubjectInsideActivate(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndRevoke(t, true, race)
}

func activateInsideRevoke(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndRevoke(t, false, func(activate, revoke func()) { race(revoke, activate) })
}

func activateInsideRevokeSubject(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndRevoke(t, true, func(activate, revoke func()) { race(revoke, activate) })
}

func (p *probe) activateAndPurge(t *testing.T, race func(activate, purge func())) {
	t.Helper()
	p.eachActivation(t, func(t *testing.T, path string, p *probe, f *fam, a session.Activation) {
		var active, purged answer
		race(p.activation(&active, a, exact), p.purge(t, &purged))
		noErrors(t, active.err, purged.err)
		p.gone(t, path+" beside a Purge", *f)
	})
}

func purgeInsideActivate(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndPurge(t, race)
}

func activateInsidePurge(t *testing.T, p *probe, race func(first, second func())) {
	p.activateAndPurge(t, func(activate, purge func()) { race(purge, activate) })
}

// rekeyAndActivate races a re-key with the activation of a rotation it should
// have deleted. Two of them that both succeed leave two live tokens.
func (p *probe) rekeyAndActivate(t *testing.T, race func(rekey, activate func())) {
	t.Helper()
	f := p.live(t, exact)
	r := p.startRotation(t, &f, exact)
	k := p.rekeyOf(t, &f, exact)
	var got [2]answer
	race(
		p.rekeying(&got[0], k),
		p.activation(&got[1], session.Activation{Family: f.rec.Family, Digest: r.Next.Digest, Fingerprint: p.fingerprint(t)}, exact),
	)
	oneTrue(t, "a re-key and an activation of one generation", &got)
	p.oneHead(t, "a re-key beside an activation", f.rows[0].Digest, r.Next.Digest, k.Next.Digest)
	if got[0].ok {
		p.activatesNot(t, "a successor written before a re-key", &f, r.Next.Digest)
	}
}

func rekeyInsideActivate(t *testing.T, p *probe, race func(first, second func())) {
	p.rekeyAndActivate(t, func(rekey, activate func()) { race(activate, rekey) })
}

func activateInsideRekey(t *testing.T, p *probe, race func(first, second func())) {
	p.rekeyAndActivate(t, race)
}

func rekeyInsideRekey(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	keys := [2]session.Rekey{p.rekeyOf(t, &f, exact), p.rekeyOf(t, &f, exact)}
	var got [2]answer
	race(p.rekeying(&got[0], keys[0]), p.rekeying(&got[1], keys[1]))
	won := oneTrue(t, "two re-keys of one generation", &got)
	rekeyed(&f, &keys[won], exact)
	p.unchanged(t, "after two re-keys of one generation", f)
	p.oneHead(t, "two re-keys of one generation", keys[0].Next.Digest, keys[1].Next.Digest)
}

func rotateInsideRekey(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	k, r := p.rekeyOf(t, &f, exact), p.rotationOf(t, &f, &f.rows[0], exact)
	var moved, got answer
	race(p.rekeying(&moved, k), p.rotation(t, &got, r, exact))
	noErrors(t, moved.err, got.err)
	if o := got.res.Outcome; !moved.ok || o != session.RotateRotated && o != session.RotateUnknown {
		t.Fatalf("a rotation inside a re-key: Rekey = %v, outcome %d, want true, and rotated or unknown", moved.ok, o)
	}
	p.oneHead(t, "a rotation inside a re-key", f.rows[0].Digest, k.Next.Digest, r.Next.Digest)
	p.activatesNot(t, "a successor written beside a re-key", &f, r.Next.Digest)
}

func revokeInsideRekey(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	k := p.rekeyOf(t, &f, exact)
	var moved, ended answer
	race(p.rekeying(&moved, k), p.revocation(&ended, &f))
	noErrors(t, moved.err, ended.err)
	if !ended.ok {
		t.Fatal("a revoke beside a re-key ended nothing")
	}
	p.mustEnd(t, "a re-key beside a revoke", &f)
}

func revokeInsideRevoke(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	var got [2]answer
	race(p.revocation(&got[0], &f), p.revocation(&got[1], &f))
	oneTrue(t, "two revokes of one family", &got)
	f.end(exact)
	p.unchanged(t, "after two revokes", f)
}

// rotateAndRevoke races a rotation with a revoke; a successor written behind the
// revoke never activates.
func (p *probe) rotateAndRevoke(t *testing.T, subjectWide bool, race func(rotate, revoke func())) {
	t.Helper()
	f := p.live(t, exact)
	r := p.rotationOf(t, &f, &f.rows[0], exact)
	var got, ended answer
	way := p.revocation(&ended, &f)
	if subjectWide {
		way = p.subjectRevocation(&ended)
	}
	race(p.rotation(t, &got, r, exact), way)
	noErrors(t, got.err, ended.err)
	if ended.n != 1 {
		t.Fatal("a revoke beside a rotation ended nothing")
	}
	if o := got.res.Outcome; o != session.RotateRotated && o != session.RotateRefused {
		t.Fatalf("a rotation beside a revoke: outcome %d, want rotated or refused", o)
	}
	p.mustEnd(t, "a rotation beside a revoke", &f, r.Next.Digest)
	if row, held := p.row(t, f.rows[0].Digest); held && len(row.Successor) > 0 {
		t.Fatal("a revoked family still holds a sealed successor")
	}
}

// row returns the token row of d, and false when there is none.
func (p *probe) row(t *testing.T, d keyring.Digest) (session.TokenRow, bool) {
	t.Helper()
	_, row, err := p.store.Lookup(p.ctx, []keyring.Digest{d})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Lookup: %v", err)
	}
	return row, err == nil
}

func rotateInsideRevoke(t *testing.T, p *probe, race func(first, second func())) {
	p.rotateAndRevoke(t, false, func(rotate, revoke func()) { race(revoke, rotate) })
}

func rotateInsideRevokeSubject(t *testing.T, p *probe, race func(first, second func())) {
	p.rotateAndRevoke(t, true, func(rotate, revoke func()) { race(revoke, rotate) })
}

func revokeSubjectInsideRotate(t *testing.T, p *probe, race func(first, second func())) {
	p.rotateAndRevoke(t, true, race)
}

func revokeInsideRevokeSubject(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	var got [2]answer
	race(p.subjectRevocation(&got[0]), p.revocation(&got[1], &f))
	oneTrue(t, "a revoke inside a subject-wide one", &got)
	if n := got[0].n + got[1].n; n != 1 {
		t.Fatalf("a revoke inside a subject-wide one ended %d families, want one, once", n)
	}
	f.end(exact)
	p.unchanged(t, "after both revokes", f)
}

// A token row of one moment beside the family of another lets the token a step-up
// has just replaced read the stepped-up session once (CWE-367).
func rekeyInsideLookup(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	old, k := f.clone(), p.rekeyOf(t, &f, exact)
	var (
		rec   session.Record
		row   session.TokenRow
		found error
		moved answer
	)
	race(func() { rec, row, found = p.store.Lookup(p.ctx, []keyring.Digest{old.rows[0].Digest}) }, p.rekeying(&moved, k))
	noErrors(t, moved.err)
	if !moved.ok {
		t.Fatal("a re-key beside a lookup answered false")
	}
	rekeyed(&f, &k, exact)
	p.unchanged(t, "after a re-key beside a lookup", f)
	if onlyNotFound(found) {
		return
	}
	noErrors(t, found)
	if field := roundtrip.Diff(row, old.rows[0]); field != "" {
		t.Fatalf("a lookup beside a re-key: field %s of the token is not what it was", field)
	}
	if field := roundtrip.Diff(rec, old.rec); field != "" {
		t.Fatalf("a lookup beside a re-key: field %s of the family is of another moment than the token", field)
	}
}

// The attack: one refresh token sent twice at once. Two successors would be two
// sessions of which the owner knows one (CWE-367).
func rotateInsideRotate(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	rotations := [2]session.Rotation{p.rotationOf(t, &f, &f.rows[0], exact), p.rotationOf(t, &f, &f.rows[0], exact)}
	var got [2]answer
	race(p.rotation(t, &got[0], rotations[0], exact), p.rotation(t, &got[1], rotations[1], exact))
	noErrors(t, got[0].err, got[1].err)
	won := 0
	if got[1].res.Outcome == session.RotateRotated {
		won = 1
	}
	if got[won].res.Outcome != session.RotateRotated || got[1-won].res.Outcome != session.RotateRetry {
		t.Fatalf("two first rotations answered %d and %d, want one rotated and one retry", got[0].res.Outcome, got[1].res.Outcome)
	}
	f.rows[0].Successor = rotations[won].Successor
	f.rows = append(f.rows, rotations[won].Next)
	p.unchanged(t, "after two first rotations", f)
	p.noToken(t, "the successor of the rotation that lost", rotations[1-won].Next.Digest)
}

func (p *probe) rotateAndPurge(t *testing.T, race func(rotate, purge func())) {
	t.Helper()
	f := p.live(t, exact)
	r := p.rotationOf(t, &f, &f.rows[0], exact)
	var got, purged answer
	race(p.rotation(t, &got, r, exact), p.purge(t, &purged))
	noErrors(t, got.err, purged.err)
	f.rows = append(f.rows, r.Next)
	p.gone(t, "a rotation beside a Purge", f)
}

func purgeInsideRotate(t *testing.T, p *probe, race func(first, second func())) {
	p.rotateAndPurge(t, race)
}

func rotateInsidePurge(t *testing.T, p *probe, race func(first, second func())) {
	p.rotateAndPurge(t, func(rotate, purge func()) { race(purge, rotate) })
}

// An earlier rotation that was slow activates while a later request replaces it.
func activateInsideRotate(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	slow := p.startRotation(t, &f, exact)
	now := exact.Add(pendingFor)
	r := p.rotationOf(t, &f, &f.rows[0], now)
	var got, active answer
	race(
		p.rotation(t, &got, r, now),
		p.activation(&active, session.Activation{Family: f.rec.Family, Digest: slow.Next.Digest, Fingerprint: p.fingerprint(t)}, now),
	)
	noErrors(t, got.err, active.err)
	want := session.RotateRotated // the slow one was deleted
	if active.ok {
		want = session.RotateReplayed // it came first, and is the head
	}
	if got.res.Outcome != want {
		t.Fatalf("a rotation beside the activation of an earlier one: activated %v, outcome %d, want %d", active.ok, got.res.Outcome, want)
	}
	p.oneHead(t, "a rotation beside the activation of an earlier one", f.rows[0].Digest, slow.Next.Digest, r.Next.Digest)
}

// A sweep that takes the successor a replay is about to read makes the client
// sign in again; it must never look like a theft.
func replayInsideErase(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	p.rotate(t, &f, exact)
	r := p.rotationOf(t, &f, &f.rows[0], exact)
	rotator := as[session.Rotator](t, p)
	var erased, got answer
	race(
		func() { erased.n, erased.err = rotator.EraseSuccessors(p.ctx, exact.Add(tick)) },
		p.rotation(t, &got, r, exact),
	)
	noErrors(t, erased.err, got.err)
	if o := got.res.Outcome; o != session.RotateReplayed && o != session.RotateRefused {
		t.Fatalf("a replay beside a sweep: outcome %d, want replayed or refused", o)
	}
	if state := p.get(t, "a replay beside a sweep", f.rec.Family).State; state != session.StateActive {
		t.Fatalf("a replay beside a sweep left the family in state %d, want active", state)
	}
}

// The family qualifies for the sweep by an older token. The one rotated
// meanwhile keeps its successor, or its window closes at once.
func activateInsideErase(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	p.rotate(t, &f, exact)
	later := exact.Add(time.Minute)
	r := p.startRotation(t, &f, later)
	a := session.Activation{Family: f.rec.Family, Digest: r.Next.Digest, Fingerprint: p.fingerprint(t)}
	rotator := as[session.Rotator](t, p)
	var erased, active answer
	race(
		func() { erased.n, erased.err = rotator.EraseSuccessors(p.ctx, exact.Add(tick)) },
		p.activation(&active, a, later),
	)
	noErrors(t, erased.err, active.err)
	if !active.ok {
		t.Fatal("an activation beside a sweep answered false")
	}
	if row, _ := p.row(t, f.rows[1].Digest); row.State != session.TokenRotated || len(row.Successor) == 0 {
		t.Fatal("a sweep took the successor of a token that was rotated after its instant")
	}
}

func touchInsideTouch(t *testing.T, p *probe, race func(first, second func())) {
	toucher := as[session.Toucher](t, p)
	early, late := exact.Add(time.Minute), exact.Add(time.Hour)
	for _, order := range [][2]time.Time{{early, late}, {late, early}} {
		f := p.live(t, exact)
		var errs [2]error
		race(
			func() { errs[0] = toucher.Touch(p.ctx, f.rec.Family, order[0]) },
			func() { errs[1] = toucher.Touch(p.ctx, f.rec.Family, order[1]) },
		)
		noErrors(t, errs[:]...)
		f.rec.LastSeenAt = late
		p.unchanged(t, "after two visits", f)
	}
}

func activateInsideTouch(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	late := exact.Add(time.Hour)
	r := p.startRotation(t, &f, late)
	a := session.Activation{Family: f.rec.Family, Digest: r.Next.Digest, Fingerprint: p.fingerprint(t)}
	toucher := as[session.Toucher](t, p)
	var seen, active answer
	race(
		func() { seen.err = toucher.Touch(p.ctx, f.rec.Family, exact.Add(time.Minute)) },
		p.activation(&active, a, late),
	)
	noErrors(t, seen.err, active.err)
	if last := p.get(t, "a visit beside a rotation", f.rec.Family).LastSeenAt; !active.ok || last.Sub(late).Abs() >= tick {
		t.Fatalf("a visit beside a rotation: activated %v, last seen %v, want %v", active.ok, last, late)
	}
}

func setAttrsInsideSetAttrs(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	writer := as[session.AttrsWriter](t, p)
	sealed := [2]keyring.Sealed{p.sealed(t), p.sealed(t)}
	var got [2]answer
	set := func(i int) func() {
		return func() {
			got[i].ok, got[i].err = writer.SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, sealed[i], uint16(i), exact) //nolint:gosec // G115: 0 or 1
		}
	}
	race(set(0), set(1))
	won := oneTrue(t, "two writes at one revision", &got)
	f.rec.Attrs, f.rec.AttrsVersion, f.rec.AttrsRev = sealed[won], uint16(won), f.rec.AttrsRev+1 //nolint:gosec // G115: 0 or 1
	p.unchanged(t, "after two writes at one revision", f)
}

// Attributes written behind a revoke would stay sealed on a dead family for as
// long as it is kept (CWE-362).
func revokeInsideSetAttrs(t *testing.T, p *probe, race func(first, second func())) {
	f := p.live(t, exact)
	writer := as[session.AttrsWriter](t, p)
	sealed := p.sealed(t)
	var set, ended answer
	race(
		func() { set.ok, set.err = writer.SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, sealed, 9, exact) },
		p.revocation(&ended, &f),
	)
	noErrors(t, set.err, ended.err)
	if !ended.ok {
		t.Fatal("a revoke beside a write of attributes ended nothing")
	}
	p.mustEnd(t, "a write of attributes beside a revoke", &f)
	if r := p.get(t, "a write of attributes beside a revoke", f.rec.Family); len(r.Attrs) > 0 {
		t.Fatal("a revoked family holds attributes")
	}
}

// raceCallers is how many callers the concurrency subtests start at once.
const raceCallers = 32

// concurrent are the rules real concurrency proves. A method that is declared
// atomic and is not fails here alone.
var concurrent = []subtest{
	{"ConcurrentCreate_OneWinner", everyStore, concurrentCreate},
	{"ConcurrentActivate_OneWinner", everyStore, concurrentActivate},
	{"ConcurrentRekey_OneWinner", everyStore, concurrentRekey},
	{"ConcurrentRevoke_OneWinner", everyStore, concurrentRevoke},
	{"ConcurrentRevokeSubject_LeavesNothingLive", everyStore, concurrentRevokeSubject},
	{"ConcurrentLookup_OneSnapshot", everyStore, concurrentLookup},
	{"ConcurrentRotate_OneSuccessor", rotates, concurrentRotate},
	{"ConcurrentReplays_SameSuccessor", rotates, concurrentReplays},
	{"ConcurrentEraseSuccessors_KeepsLaterOnes", rotates, concurrentErase},
	{"ConcurrentTouch_LatestWins", touches, concurrentTouch},
	{"ConcurrentPurge_LeavesNothing", purges, concurrentPurge},
	{"ConcurrentSetAttrs_OneWinner", writes, concurrentSetAttrs},
	{"RevokeWinsAgainstARotationLoop", rotates, revokeWins},
}

// together starts the callers at one moment and returns their errors.
func together(callers int, call func(caller int) error) []error {
	errs := make([]error, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return errs
}

func concurrentCreate(t *testing.T, p *probe) {
	fams := make([]fam, raceCallers)
	for i := range fams {
		fams[i] = p.build(t, exact)
		fams[i].rec.Family, fams[i].rows[0].Family = fams[0].rec.Family, fams[0].rec.Family
	}
	won := mutant.Concurrent(t, "Create", raceCallers, store.ErrDuplicate, func(i int) error {
		return p.store.Create(p.ctx, fams[i].rec, fams[i].rows[0], exact)
	})
	p.unchanged(t, "the family of the Create that answered nil", fams[won])
	for i := range fams {
		if i != won {
			p.noToken(t, "the token of a Create that lost", fams[i].rows[0].Digest)
		}
	}
}

// Both paths of Activate are raced: a store may guard one and not the other.
func concurrentActivate(t *testing.T, p *probe) {
	one := func(t *testing.T, p *probe, f *fam, digest keyring.Digest) {
		a := session.Activation{Family: f.rec.Family, Digest: digest, Fingerprint: p.fingerprint(t)}
		mutant.Concurrent(t, "Activate", raceCallers, errAnsweredFalse, func(int) error {
			return answered(p.store.Activate(p.ctx, a, exact))
		})
	}
	t.Run("Mint", func(t *testing.T) {
		f := p.pending(t, exact)
		one(t, p, &f, f.rows[0].Digest)
	})
	if p.h.Capabilities.Rotate {
		t.Run("Rotation", func(t *testing.T) {
			f := p.live(t, exact)
			r := p.startRotation(t, &f, exact)
			one(t, p, &f, r.Next.Digest)
			if got := p.get(t, "after the activations", f.rec.Family).Generation; got != 2 {
				t.Fatalf("generation = %d after one rotation, want 2", got)
			}
		})
	}
}

func concurrentRekey(t *testing.T, p *probe) {
	f := p.live(t, exact)
	keys := make([]session.Rekey, raceCallers)
	for i := range keys {
		keys[i] = p.rekeyOf(t, &f, exact)
	}
	won := mutant.Concurrent(t, "Rekey", raceCallers, errAnsweredFalse, func(i int) error {
		return answered(p.store.Rekey(p.ctx, keys[i], exact))
	})
	rekeyed(&f, &keys[won], exact)
	p.unchanged(t, "after the re-key that won", f)
	for i := range keys {
		if i != won {
			p.noToken(t, "the token of a re-key that lost", keys[i].Next.Digest)
		}
	}
}

func concurrentRevoke(t *testing.T, p *probe) {
	f := p.live(t, exact)
	mutant.Concurrent(t, "Revoke", raceCallers, errAnsweredFalse, func(int) error {
		return answered(p.store.Revoke(p.ctx, f.rec.Subject, f.rec.Family, exact))
	})
	f.end(exact)
	p.unchanged(t, "after the revokes", f)
}

// Sign-ins finish while the subject is signed out everywhere. Their families
// were created before the revoke, so it ends them all, whether they were active
// by then or not (CWE-362).
func concurrentRevokeSubject(t *testing.T, p *probe) {
	const each = 4
	fams := make([]fam, (raceCallers-1)*each)
	for i := range fams {
		fams[i] = p.pending(t, exact)
	}
	noErrors(t, together(raceCallers, func(caller int) error {
		if caller == raceCallers-1 {
			n, err := p.store.RevokeSubject(p.ctx, p.subject, "", exact)
			return answered(n == len(fams), err)
		}
		for i := range each {
			f := &fams[caller*each+i]
			a := session.Activation{Family: f.rec.Family, Digest: f.rows[0].Digest}
			if _, err := p.store.Activate(p.ctx, a, exact); err != nil {
				return err
			}
		}
		return nil
	})...)
	for i := range fams {
		if state := p.get(t, "after the revoke", fams[i].rec.Family).State; state != session.StateRevoked {
			t.Fatalf("a family created before the subject-wide revoke is in state %d after it, want revoked", state)
		}
	}
}

// Requests look the head up while the session is stepped up again and again. The
// token found is the head of the family beside it at every moment.
func concurrentLookup(t *testing.T, p *probe) {
	f := p.live(t, exact)
	keys, heads := make([]session.Rekey, raceCallers), make([]keyring.Digest, 0, raceCallers+1)
	heads = append(heads, f.rows[0].Digest)
	for i := range keys {
		keys[i] = p.rekeyOf(t, &f, exact)
		rekeyed(&f, &keys[i], exact)
		heads = append(heads, keys[i].Next.Digest)
	}
	var looking sync.WaitGroup
	looking.Add(raceCallers - 1)
	var over atomic.Bool
	noErrors(t, together(raceCallers, func(caller int) error {
		if caller == raceCallers-1 {
			defer over.Store(true)
			looking.Wait() // every reader has found the first head
			for i := range keys {
				if err := answered(p.store.Rekey(p.ctx, keys[i], exact)); err != nil {
					return err
				}
			}
			return nil
		}
		started := sync.OnceFunc(looking.Done)
		defer started()
		for at := 0; at < len(heads); {
			last := over.Load()
			rec, row, err := p.store.Lookup(p.ctx, heads[at:at+1])
			switch {
			case onlyNotFound(err):
				at++
				continue
			case err != nil:
				return err
			case row.State != session.TokenCurrent || row.Generation != rec.Generation:
				return fmt.Errorf("a token in state %d of generation %d beside a family of generation %d: Lookup must be one snapshot", row.State, row.Generation, rec.Generation)
			case last:
				return nil
			}
			started()
		}
		return errors.New("the last head of the family was not found")
	})...)
	p.unchanged(t, "after the re-keys", f)
}

func concurrentRotate(t *testing.T, p *probe) {
	f := p.live(t, exact)
	rotator := as[session.Rotator](t, p)
	rotations := make([]session.Rotation, raceCallers)
	for i := range rotations {
		rotations[i] = p.rotationOf(t, &f, &f.rows[0], exact)
	}
	errRetry := errors.New("it answered retry")
	won := mutant.Concurrent(t, "Rotate", raceCallers, errRetry, func(i int) error {
		got, err := rotator.Rotate(p.ctx, rotations[i], exact)
		switch {
		case err != nil || got.Outcome == session.RotateRotated:
			return err
		case got.Outcome == session.RotateRetry:
			return errRetry
		}
		return fmt.Errorf("outcome %d", got.Outcome)
	})
	f.rows[0].Successor = rotations[won].Successor
	f.rows = append(f.rows, rotations[won].Next)
	p.unchanged(t, "after the rotation that won", f)
}

// Several tabs lost the response of one refresh. Each gets the one successor.
func concurrentReplays(t *testing.T, p *probe) {
	f := p.live(t, exact)
	r := p.rotate(t, &f, exact)
	rotator := as[session.Rotator](t, p)
	for _, callers := range []int{3, raceCallers} {
		again := make([]session.Rotation, callers)
		for i := range again {
			again[i] = p.rotationOf(t, &f, &f.rows[0], exact)
		}
		noErrors(t, together(callers, func(i int) error {
			got, err := rotator.Rotate(p.ctx, again[i], exact)
			if err != nil {
				return err
			}
			if got.Outcome != session.RotateReplayed || string(got.SuccessorDigest) != string(r.Next.Digest) || string(got.Successor) != string(r.Successor) {
				return fmt.Errorf("outcome %d, or another successor than the head", got.Outcome)
			}
			return nil
		})...)
		p.unchanged(t, "after the replays", f)
	}
}

func concurrentErase(t *testing.T, p *probe) {
	later := exact.Add(time.Minute)
	rotator := as[session.Rotator](t, p)
	fams := make([]fam, raceCallers-1)
	activations := make([]session.Activation, len(fams))
	for i := range fams {
		fams[i] = p.live(t, exact)
		p.rotate(t, &fams[i], exact)
		r := p.startRotation(t, &fams[i], later)
		activations[i] = session.Activation{Family: r.Family, Digest: r.Next.Digest, Fingerprint: p.fingerprint(t)}
	}
	noErrors(t, together(raceCallers, func(i int) error {
		if i == len(fams) {
			_, err := rotator.EraseSuccessors(p.ctx, exact.Add(tick))
			return err
		}
		return answered(p.store.Activate(p.ctx, activations[i], later))
	})...)
	for i := range fams {
		if row, _ := p.row(t, fams[i].rows[1].Digest); row.State != session.TokenRotated || len(row.Successor) == 0 {
			t.Fatal("a sweep took the successor of a token that was rotated after its instant")
		}
	}
}

func concurrentTouch(t *testing.T, p *probe) {
	f := p.live(t, exact)
	toucher := as[session.Toucher](t, p)
	noErrors(t, together(raceCallers, func(i int) error {
		// The first callers carry the latest instants.
		return toucher.Touch(p.ctx, f.rec.Family, exact.Add(time.Duration(raceCallers-i)*time.Second))
	})...)
	f.rec.LastSeenAt = exact.Add(raceCallers * time.Second)
	p.unchanged(t, "after the visits", f)
}

func concurrentPurge(t *testing.T, p *probe) {
	purger := as[session.Purger](t, p)
	fams := make([]fam, raceCallers-1)
	calls := make([]func() error, len(fams))
	for i := range fams {
		if i%2 == 0 || !p.h.Capabilities.Rotate {
			fams[i] = p.build(t, exact)
			calls[i] = func() error {
				if err := p.store.Create(p.ctx, fams[i].rec, fams[i].rows[0], exact); !errors.Is(err, session.ErrPurged) {
					return err
				}
				return nil
			}
			continue
		}
		fams[i] = p.live(t, exact)
		r := p.rotationOf(t, &fams[i], &fams[i].rows[0], exact)
		fams[i].rows = append(fams[i].rows, r.Next)
		rotator := as[session.Rotator](t, p)
		calls[i] = func() error {
			_, err := rotator.Rotate(p.ctx, r, exact)
			return err
		}
	}
	noErrors(t, together(raceCallers, func(i int) error {
		if i == len(fams) {
			return purger.Purge(p.ctx, p.subject, exact)
		}
		return calls[i]()
	})...)
	for i := range fams {
		p.gone(t, "after a Purge beside rotations and creates", fams[i])
	}
}

func concurrentSetAttrs(t *testing.T, p *probe) {
	f := p.live(t, exact)
	writer := as[session.AttrsWriter](t, p)
	sealed := make([]keyring.Sealed, raceCallers)
	for i := range sealed {
		sealed[i] = p.sealed(t)
	}
	won := mutant.Concurrent(t, "SetAttrs", raceCallers, errAnsweredFalse, func(i int) error {
		return answered(writer.SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, sealed[i], 7, exact))
	})
	f.rec.Attrs, f.rec.AttrsRev = sealed[won], f.rec.AttrsRev+1
	p.unchanged(t, "after the write that won", f)
}

// The attack: whoever holds a token rotates it without pause so that no revoke
// ever finds the family at rest. Each way to end it wins at its first call.
func revokeWins(t *testing.T, p *probe) {
	ways := []struct {
		name  string
		needs Capabilities
		end   func(p *probe, f *fam) error
	}{
		{"LookupThenRevoke", everyStore, func(p *probe, f *fam) error {
			// What a logout does with the token the client first held.
			r, _, err := p.store.Lookup(p.ctx, []keyring.Digest{f.rows[0].Digest})
			if err != nil {
				return err
			}
			return answered(p.store.Revoke(p.ctx, r.Subject, r.Family, exact))
		}},
		{"Revoke", everyStore, func(p *probe, f *fam) error {
			return answered(p.store.Revoke(p.ctx, f.rec.Subject, f.rec.Family, exact))
		}},
		{"RevokeSubject", everyStore, func(p *probe, _ *fam) error {
			n, err := p.store.RevokeSubject(p.ctx, p.subject, "", exact)
			return answered(n == 1, err)
		}},
		{"Purge", purges, func(p *probe, _ *fam) error {
			purger, ok := p.store.(session.Purger)
			if !ok {
				return errAnsweredFalse
			}
			return purger.Purge(p.ctx, p.subject, exact)
		}},
	}
	for _, way := range ways {
		if !way.needs.within(p.h.Capabilities) {
			continue
		}
		sub := *p
		sub.subject = p.h.NewSubject(t)
		f := sub.live(t, exact)
		var ended atomic.Bool
		started, stopped := make(chan struct{}), make(chan error, 1)
		loop := sub.rotationLoop(t, &f, sync.OnceFunc(func() { close(started) }), &ended)
		go func() { stopped <- loop() }()
		<-started
		err := way.end(&sub, &f)
		ended.Store(true)
		if loopErr := <-stopped; err != nil || loopErr != nil {
			t.Fatalf("%s against a holder who rotates without pause: %v; the holder: %v", way.name, err, loopErr)
		}
		r, err := p.store.Get(p.ctx, f.rec.Family)
		if gone := err == nil && r.State == session.StateRevoked || errors.Is(err, store.ErrNotFound); !gone {
			t.Fatalf("%s against a holder who rotates without pause left the family in state %d, %v", way.name, r.State, err)
		}
	}
}

// rotationLoop returns a holder of f that rotates until it is refused. It calls
// started after its tenth rotation, and fails when a rotation it began after
// ended was set succeeds.
func (p *probe) rotationLoop(t *testing.T, f *fam, started func(), ended *atomic.Bool) func() error {
	t.Helper()
	const warm = 10
	r, stamp, rotator := p.rotationOf(t, f, &f.rows[0], exact), p.fingerprint(t), as[session.Rotator](t, p)
	return func() error {
		defer started()
		for i := 0; ; i++ {
			if i == warm {
				started()
			}
			over := ended.Load()
			got, err := rotator.Rotate(p.ctx, r, exact)
			if err != nil {
				return err
			}
			active := false
			if got.Outcome == session.RotateRotated {
				active, err = p.store.Activate(p.ctx, session.Activation{Family: r.Family, Digest: r.Next.Digest, Fingerprint: stamp}, exact)
				if err != nil {
					return err
				}
			}
			switch {
			case active && over:
				return errors.New("the family rotated after the call that ends it had returned")
			case !active && i < warm:
				return fmt.Errorf("rotation %d of a live family answered outcome %d", i, got.Outcome)
			case !active:
				return nil
			}
			next, err := p.ring.Digest("session.token", []byte(strconv.Itoa(i)+f.rec.Family))
			if err != nil {
				return err
			}
			r.Presented, r.Next.Digest = r.Next.Digest, next
			r.Next.Generation++
		}
	}
}
