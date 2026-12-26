package sessiontest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// The instants the subtests count from, far from the wall clock on both sides, so
// a store that reads its own clock fails. Both sit at an odd microsecond with a
// remainder below it, which a store may drop, and in a zone away from UTC.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.FixedZone("-12", -12*3600))
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.FixedZone("+14", 14*3600))
)

// exact is future at the microsecond, for the subtests that stand on a boundary:
// every store keeps it as it is.
var exact = future.Truncate(tick)

const (
	tick       = time.Microsecond
	lifetime   = 12 * time.Hour
	pendingFor = 5 * time.Second // the deadline of a mint or a rotation
	grace      = 10 * time.Second
	skew       = 2 * time.Second
)

// sentinels are the errors that answer a question about the data. A refusal of
// the arguments matches none.
var sentinels = []error{
	store.ErrNotFound, store.ErrDuplicate, session.ErrPurged,
	session.ErrInvalidSession, session.ErrRefused, session.ErrRetry, session.ErrConflict,
}

// subtest is one rule of the storage contract; a failure names the rule.
type subtest struct {
	name  string
	needs Capabilities
	run   func(t *testing.T, p *probe)
}

var (
	rotates    = Capabilities{Rotate: true}
	touches    = Capabilities{Touch: true}
	lists      = Capabilities{List: true}
	purges     = Capabilities{Purge: true}
	writes     = Capabilities{Attrs: true}
	transacts  = Capabilities{SharedTransaction: true}
	everyStore = Capabilities{}
)

// subtests are the rules one store proves alone, before the ones that race it.
var subtests = []subtest{
	{"CreateThenGetAndLookup", everyStore, createThenGetAndLookup},
	{"RoundTripsEveryField", everyStore, roundTripsEveryField},
	{"CreateDuplicateLeavesNothing", everyStore, createDuplicate},
	{"UnknownIsNotFound", everyStore, unknownIsNotFound},
	{"LookupComparesBytes", everyStore, lookupComparesBytes},
	{"LookupMatchesAnyDigest", everyStore, lookupMatchesAnyDigest},
	{"SubjectsCompareAsBytes", everyStore, subjectsCompareAsBytes},
	{"ZeroInstantRefused", everyStore, zeroInstantRefused},
	{"ActivateMint", everyStore, activateMint},
	{"ActivateMintDeadline", everyStore, activateMintDeadline},
	{"ActivateAfterRevoke", everyStore, activateAfterRevoke},
	{"ActivateMatchesDigest", rotates, activateMatchesDigest},
	{"ActivateRotation", rotates, activateRotation},
	{"Rekey", everyStore, rekey},
	{"RekeyRefused", everyStore, rekeyRefused},
	{"Revoke", everyStore, revoke},
	{"RevokeSubject", everyStore, revokeSubject},
	{"RotateTable", rotates, rotateTable},
	{"ReplayAnswersTheHead", rotates, replayAnswersTheHead},
	{"ReuseEndsTheFamily", rotates, reuseEndsTheFamily},
	{"EraseSuccessors", rotates, eraseSuccessors},
	{"EraseSuccessorsCountsWhatItDropped", rotates, eraseSuccessorsCounts},
	{"Touch", touches, touch},
	{"List", lists, list},
	{"PurgeLeavesTombstone", purges, purgeLeavesTombstone},
	{"SetAttrs", writes, setAttrs},
	{"InstantsDecideNotTheWallClock", everyStore, instantsDecide},
	{"SizeFloors", everyStore, sizeFloors},
}

// Suite returns a test that proves the [session.Store] of h and the capabilities
// h declares. Run it from your own test against your database-backed store:
//
//	func TestSessionStore(t *testing.T) {
//		sessiontest.Suite(sessiontest.Harness{
//			New:          func(t *testing.T) session.Store { return newSQLSessionStore(t) },
//			NewSubject:   func(t *testing.T) string { return newUserID(t) },
//			Capabilities: sessiontest.Capabilities{Rotate: true, Touch: true},
//			Seam:         func(t *testing.T, between func()) session.Store { return newSeamStore(t, between) },
//			Atomic:       []string{"Touch"},
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness and ends the suite.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(t, races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range slices.Concat(subtests, concurrent, transactions) {
			if tc.needs.within(h.Capabilities) {
				t.Run(tc.name, func(t *testing.T) { tc.run(t, newProbe(t, h.New(t), &h)) })
			}
		}
		for _, m := range raced {
			if !m.needs.within(h.Capabilities) {
				continue
			}
			var scenarios []mutant.Scenario
			for _, sc := range m.scenarios {
				if sc.needs.within(h.Capabilities) {
					scenarios = append(scenarios, mutant.Scenario{
						Name: sc.name,
						Run: func(t *testing.T, between func(), race func(first, second func())) {
							sc.run(t, newProbe(t, h.Seam(t, between), &h), race)
						},
					})
				}
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx     context.Context // the subtest's
	h       *Harness
	store   session.Store
	subject string // of every family a subtest does not name another for
	ring    *keyring.Ring
}

func newProbe(t *testing.T, s session.Store, h *Harness) *probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	ring, err := keyring.New(keyring.Key{ID: "suite", Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 64))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return &probe{ctx: t.Context(), h: h, store: s, subject: h.NewSubject(t), ring: ring}
}

// as returns the store as the interface a declared capability brings.
func as[T any](t *testing.T, p *probe) T {
	t.Helper()
	s, ok := p.store.(T)
	if !ok {
		t.Fatalf("the store %T lacks an interface that the store of New has", p.store)
	}
	return s
}

// digest returns the digest of a new token.
func (p *probe) digest(t *testing.T) keyring.Digest {
	t.Helper()
	d, err := p.ring.Digest("session.token", roundtrip.Bytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// sealed returns a new sealed value.
func (p *probe) sealed(t *testing.T) keyring.Sealed {
	t.Helper()
	return p.seal(t, roundtrip.Bytes(t, 43))
}

func (p *probe) seal(t *testing.T, plaintext []byte) keyring.Sealed {
	t.Helper()
	s, err := p.ring.Seal("session.successor", []byte("suite"), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (p *probe) fingerprint(t *testing.T) amr.Fingerprint {
	t.Helper()
	return amr.Fingerprint(base64.RawURLEncoding.EncodeToString(p.digest(t)))
}

// fam is a family and its token rows as the store must hold them.
type fam struct {
	rec  session.Record
	rows []session.TokenRow
}

func (f *fam) clone() fam {
	out := fam{rec: cloneRecord(f.rec)}
	for i := range f.rows {
		row := f.rows[i]
		out.rows = append(out.rows, cloneRow(row))
	}
	return out
}

// head returns the current row.
func (f *fam) head(t *testing.T) *session.TokenRow {
	t.Helper()
	for i := range f.rows {
		if f.rows[i].State == session.TokenCurrent {
			return &f.rows[i]
		}
	}
	t.Fatal("the fixture has no current token")
	return nil
}

// build returns a pending family of p.subject created at at, with one pending
// token and attributes.
func (p *probe) build(t *testing.T, at time.Time) fam {
	t.Helper()
	id := roundtrip.ID(t, "fam-")
	return fam{
		rec: session.Record{
			Family: id, Subject: p.subject, State: session.StatePending, Generation: 1,
			Methods: []amr.Method{amr.PWD, amr.OTP},
			Proofs: []amr.Proof{
				{Kind: amr.PasswordInput, ID: roundtrip.Bytes(t, 8)},
				{Kind: amr.TOTPInput, ID: roundtrip.Bytes(t, 16)},
			},
			Fingerprint: p.fingerprint(t), AuthTime: at.Add(-time.Minute), CreatedAt: at, ActivateBy: at.Add(pendingFor),
			LastSeenAt: at, ExpiresAt: at.Add(lifetime), Attrs: p.sealed(t), AttrsVersion: 7, AttrsRev: 1,
		},
		rows: []session.TokenRow{{Digest: p.digest(t), Family: id, Generation: 1, State: session.TokenPending, CreatedAt: at}},
	}
}

func (p *probe) create(t *testing.T, f fam, now time.Time) {
	t.Helper()
	if err := p.store.Create(p.ctx, f.rec, f.rows[0], now); err != nil {
		t.Fatalf("Create at %v: %v", now, err)
	}
}

func (p *probe) pending(t *testing.T, at time.Time) fam {
	t.Helper()
	f := p.build(t, at)
	p.create(t, f, at)
	return f
}

// live returns an active family.
func (p *probe) live(t *testing.T, at time.Time) fam {
	t.Helper()
	f := p.pending(t, at)
	p.activate(t, "a pending family", &f, f.rows[0].Digest, at, true)
	return f
}

// revoked returns a family that was active and has ended.
func (p *probe) revoked(t *testing.T, at time.Time) fam {
	t.Helper()
	f := p.live(t, at)
	p.revoke(t, "a live family", &f, at, true)
	return f
}

// activate requires Activate of the pending token to answer want, and applies
// it to f when it is true.
func (p *probe) activate(t *testing.T, why string, f *fam, digest keyring.Digest, now time.Time, want bool) {
	t.Helper()
	a := session.Activation{Family: f.rec.Family, Digest: digest}
	if f.rec.State == session.StateActive {
		a.Fingerprint = p.fingerprint(t)
	}
	got, err := p.store.Activate(p.ctx, a, now)
	if err != nil || got != want {
		t.Fatalf("%s: Activate at %v = %v, %v, want %v", why, now, got, err, want)
	}
	if !want {
		return
	}
	if f.rec.State == session.StatePending {
		f.rec.State = session.StateActive
	} else {
		f.rec.Generation++
		f.rec.LastSeenAt, f.rec.Fingerprint = now, a.Fingerprint
	}
	for i := range f.rows {
		switch row := &f.rows[i]; {
		case bytes.Equal(row.Digest, digest):
			row.State = session.TokenCurrent
		case row.State == session.TokenCurrent:
			row.State, row.RotatedAt = session.TokenRotated, now
		case row.State == session.TokenRotated:
			row.Successor = nil
		}
	}
}

// revoke requires Revoke to answer want, and applies it to f when it is true.
func (p *probe) revoke(t *testing.T, why string, f *fam, now time.Time, want bool) {
	t.Helper()
	got, err := p.store.Revoke(p.ctx, f.rec.Subject, f.rec.Family, now)
	if err != nil || got != want {
		t.Fatalf("%s: Revoke = %v, %v, want %v", why, got, err, want)
	}
	if want {
		f.end(now)
	}
}

// end is what a revoke leaves of a family.
func (f *fam) end(now time.Time) {
	f.rec.State, f.rec.RevokedAt, f.rec.Attrs = session.StateRevoked, now, nil
	for i := range f.rows {
		f.rows[i].Successor = nil
	}
}

// rotationOf returns the rotation of the token presented, with a grace window.
func (p *probe) rotationOf(t *testing.T, f *fam, presented *session.TokenRow, now time.Time) session.Rotation {
	t.Helper()
	return session.Rotation{
		Family: f.rec.Family, Presented: presented.Digest,
		Next: session.TokenRow{
			Digest: p.digest(t), Family: f.rec.Family, Generation: presented.Generation + 1,
			State: session.TokenPending, CreatedAt: now,
		},
		Successor: p.sealed(t), Grace: grace, Skew: skew, PendingFor: pendingFor,
	}
}

// rotates calls Rotate and requires the outcome want.
func (p *probe) rotates(t *testing.T, why string, r session.Rotation, now time.Time, want session.RotateOutcome) session.RotateResult {
	t.Helper()
	got, err := as[session.Rotator](t, p).Rotate(p.ctx, r, now)
	if err != nil || got.Outcome != want {
		t.Fatalf("%s: Rotate at %v = outcome %d, %v, want outcome %d", why, now, got.Outcome, err, want)
	}
	if want != session.RotateReplayed {
		if field := roundtrip.Diff(got, session.RotateResult{Outcome: want}); field != "" {
			t.Fatalf("%s: Rotate answered outcome %d with %s set: only a replay carries more", why, want, field)
		}
	}
	return got
}

// startRotation rotates the head of f and leaves the successor pending.
func (p *probe) startRotation(t *testing.T, f *fam, now time.Time) session.Rotation {
	t.Helper()
	r := p.rotationOf(t, f, f.head(t), now)
	p.rotates(t, "the current token", r, now, session.RotateRotated)
	f.head(t).Successor = r.Successor
	f.rows = slices.DeleteFunc(f.rows, func(row session.TokenRow) bool { return row.State == session.TokenPending })
	f.rows = append(f.rows, r.Next)
	return r
}

// rotate completes a rotation of the head of f.
func (p *probe) rotate(t *testing.T, f *fam, now time.Time) session.Rotation {
	t.Helper()
	r := p.startRotation(t, f, now)
	p.activate(t, "a pending rotation", f, r.Next.Digest, now, true)
	return r
}

// rekeyOf returns a re-key of f from its generation.
func (p *probe) rekeyOf(t *testing.T, f *fam, now time.Time) session.Rekey {
	t.Helper()
	return session.Rekey{
		Family: f.rec.Family, Subject: f.rec.Subject, Generation: f.rec.Generation,
		Next: session.TokenRow{
			Digest: p.digest(t), Family: f.rec.Family, Generation: f.rec.Generation + 1,
			State: session.TokenCurrent, CreatedAt: now,
		},
		Methods:     []amr.Method{amr.HWK, amr.MFA, amr.PWD},
		Proofs:      []amr.Proof{{Kind: amr.PasskeyInput, ID: roundtrip.Bytes(t, 32)}},
		Fingerprint: p.fingerprint(t), AuthTime: now.Add(-time.Second), DropRotatedSince: now.Add(-grace - skew),
	}
}

func (p *probe) get(t *testing.T, why, family string) session.Record {
	t.Helper()
	r, err := p.store.Get(p.ctx, family)
	if err != nil {
		t.Fatalf("%s: Get: %v", why, err)
	}
	return r
}

// unchanged requires the store to hold f, field for field, through Get and
// through Lookup of each of its tokens.
func (p *probe) unchanged(t *testing.T, why string, f fam) {
	t.Helper()
	if field := roundtrip.Diff(p.get(t, why, f.rec.Family), f.rec); field != "" {
		t.Fatalf("%s: field %s of the family is not what it must be (by Get)", why, field)
	}
	for i := range f.rows {
		want := &f.rows[i]
		rec, row, err := p.store.Lookup(p.ctx, []keyring.Digest{want.Digest})
		if err != nil {
			t.Fatalf("%s: Lookup of token %d: %v", why, i, err)
		}
		if field := roundtrip.Diff(row, *want); field != "" {
			t.Fatalf("%s: field %s of token %d is not what it must be", why, field, i)
		}
		if field := roundtrip.Diff(rec, f.rec); field != "" {
			t.Fatalf("%s: field %s of the family is not what it must be (by Lookup)", why, field)
		}
	}
}

// noToken requires that the digest names nothing.
func (p *probe) noToken(t *testing.T, why string, digests ...keyring.Digest) {
	t.Helper()
	if _, _, err := p.store.Lookup(p.ctx, digests); !onlyNotFound(err) {
		t.Fatalf("%s: Lookup error = %v, want store.ErrNotFound alone", why, err)
	}
}

func (p *probe) noFamily(t *testing.T, why, family string) {
	t.Helper()
	if _, err := p.store.Get(p.ctx, family); !onlyNotFound(err) {
		t.Fatalf("%s: Get error = %v, want store.ErrNotFound alone", why, err)
	}
}

func onlyNotFound(err error) bool { return only(err, store.ErrNotFound) }

// only reports whether err matches want and no other sentinel.
func only(err, want error) bool {
	for _, s := range sentinels {
		if errors.Is(err, s) != (s == want) { //nolint:errorlint // the identity of the sentinel
			return false
		}
	}
	return true
}

// refused fails unless err is a refusal of the arguments: an error a caller
// cannot mistake for an answer about the data.
func refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !only(err, nil) {
		t.Fatalf("%s: error = %v, want a refusal that matches no sentinel", what, err)
	}
}

// beside returns a live family of another subject. The caller requires it
// unchanged at the end.
func (p *probe) beside(t *testing.T, at time.Time) fam {
	t.Helper()
	other := *p
	other.subject = p.h.NewSubject(t)
	return other.live(t, at)
}

func createThenGetAndLookup(t *testing.T, p *probe) {
	other := p.beside(t, future)
	f := p.pending(t, future)
	p.unchanged(t, "a new pending family", f)
	p.unchanged(t, "a family of another subject", other)
}

func roundTripsEveryField(t *testing.T, p *probe) {
	for _, standIn := range []bool{true, false} {
		var f fam
		f.rows = make([]session.TokenRow, 1)
		roundtrip.Fill(t, &f.rec)
		roundtrip.Fill(t, &f.rows[0])
		row := &f.rows[0]
		f.rec.Family, f.rec.Subject = roundtrip.ID(t, "fam-"), p.subject
		f.rec.State, f.rec.FederatedStandIn = session.StatePending, standIn
		f.rec.Fingerprint, f.rec.Attrs = p.fingerprint(t), p.sealed(t)
		f.rec.Methods = []amr.Method{amr.FED, "app.recovery"}
		f.rec.Proofs[0].Kind, f.rec.Proofs[1].Kind = amr.FederatedInput, amr.OtherInput
		row.Digest, row.Family, row.State, row.Successor = p.digest(t), f.rec.Family, session.TokenPending, p.sealed(t)
		// Zones on both sides of UTC, so a store that drops the offset changes the
		// instant.
		f.rec.ExpiresAt = f.rec.ExpiresAt.In(past.Location())
		f.rec.LastSeenAt = f.rec.LastSeenAt.In(future.Location())
		row.CreatedAt = row.CreatedAt.In(past.Location())
		p.create(t, f, future)
		p.unchanged(t, "every field set", f)
	}
}

// A refused Create leaves neither half behind: a token without its family, or a
// family nobody holds a token for.
func createDuplicate(t *testing.T, p *probe) {
	held := p.live(t, future)
	for _, tc := range []struct {
		why  string
		edit func(*fam)
	}{
		{"a held family id", func(f *fam) { f.rec.Family = held.rec.Family; f.rows[0].Family = held.rec.Family }},
		{"a held digest", func(f *fam) { f.rows[0].Digest = held.rows[0].Digest }},
	} {
		f := p.build(t, future)
		tc.edit(&f)
		if err := p.store.Create(p.ctx, f.rec, f.rows[0], future); !only(err, store.ErrDuplicate) {
			t.Fatalf("Create with %s: error = %v, want store.ErrDuplicate alone", tc.why, err)
		}
		if f.rec.Family != held.rec.Family {
			p.noFamily(t, "the family of a refused Create", f.rec.Family)
		} else {
			p.noToken(t, "the token of a refused Create", f.rows[0].Digest)
		}
		p.unchanged(t, "the family that held it", held)
	}
}

func unknownIsNotFound(t *testing.T, p *probe) {
	f := p.live(t, future)
	for _, family := range []string{roundtrip.ID(t, "fam-"), strings.ToUpper(f.rec.Family), f.rec.Family + " ", f.rec.Family[:len(f.rec.Family)-1], "fam-%"} {
		p.noFamily(t, "an unknown family id", family)
	}
	p.noToken(t, "an unknown digest", p.digest(t))
	p.noToken(t, "an empty list of digests", []keyring.Digest{}...)
	if _, _, err := p.store.Lookup(p.ctx, nil); !onlyNotFound(err) {
		t.Fatalf("Lookup of no digest: error = %v, want store.ErrNotFound alone", err)
	}
}

// A collation that folds case, trims or matches a prefix finds the row of
// another token (CWE-178).
func lookupComparesBytes(t *testing.T, p *probe) {
	f := p.build(t, future)
	// The tag ends in letters, so that a folded comparison meets another value.
	d := f.rows[0].Digest
	copy(d[len(d)-4:], "aBcD")
	p.create(t, f, future)
	folded, flipped := bytes.Clone(d), bytes.Clone(d)
	copy(folded[len(d)-4:], "AbCd")
	flipped[len(d)-1] ^= 1
	for _, tc := range []struct {
		why    string
		digest keyring.Digest
	}{
		{"another letter case", folded},
		{"one bit", flipped},
		{"one byte more", append(bytes.Clone(d), 'x')},
		{"a space more", append(bytes.Clone(d), ' ')},
		{"one byte less", d[:len(d)-1]},
	} {
		p.noToken(t, "a digest that differs by "+tc.why, tc.digest)
	}
	p.unchanged(t, "after the digests that differ", f)
}

// A collation that folds case or pads with spaces makes two subjects one, so a
// revoke, a list or an erasure meant for one reaches the other (CWE-178,
// CWE-639).
func subjectsCompareAsBytes(t *testing.T, p *probe) {
	f := p.live(t, future)
	now := future.Add(time.Minute)
	variants := []string{f.rec.Subject + " "}
	for _, v := range []string{strings.ToUpper(f.rec.Subject), strings.ToLower(f.rec.Subject)} {
		if v != f.rec.Subject {
			variants = append(variants, v)
		}
	}
	for _, subject := range variants {
		if ended, err := p.store.Revoke(p.ctx, subject, f.rec.Family, now); ended || err != nil {
			t.Fatalf("Revoke under another spelling of the subject = %v, %v, want false", ended, err)
		}
		if n, err := p.store.RevokeSubject(p.ctx, subject, "", now); n != 0 || err != nil {
			t.Fatalf("RevokeSubject of another spelling = %d, %v, want 0", n, err)
		}
		if p.h.Capabilities.List {
			got, err := as[session.Lister](t, p).List(p.ctx, subject, now)
			if err != nil || len(got) != 0 {
				t.Fatalf("List of another spelling = %d families, %v, want none", len(got), err)
			}
		}
		if p.h.Capabilities.Purge {
			if err := as[session.Purger](t, p).Purge(p.ctx, subject, now); err != nil {
				t.Fatalf("Purge of another spelling: %v", err)
			}
		}
		k := p.rekeyOf(t, &f, now)
		k.Subject = subject
		p.rekeys(t, "a re-key under another spelling of the subject", k, now, false)
		p.unchanged(t, "after calls under another spelling of its subject", f)
	}
	g := p.live(t, future) // the tombstone of another spelling stops no mint
	// A family id to keep is compared as bytes too.
	if n, err := p.store.RevokeSubject(p.ctx, p.subject, strings.ToUpper(g.rec.Family), now); n != 2 || err != nil {
		t.Fatalf("RevokeSubject keeping another spelling of a family id = %d, %v, want 2", n, err)
	}
}

func lookupMatchesAnyDigest(t *testing.T, p *probe) {
	first, second := p.live(t, future), p.pending(t, future)
	for at := range 4 {
		fams := []fam{first, second}
		for i := range fams {
			f := &fams[i]
			digests := []keyring.Digest{p.digest(t), p.digest(t), p.digest(t), p.digest(t)}
			digests[at] = f.rows[0].Digest
			rec, row, err := p.store.Lookup(p.ctx, digests)
			if err != nil {
				t.Fatalf("the held digest at position %d of 4: %v", at, err)
			}
			if roundtrip.Diff(rec, f.rec) != "" || roundtrip.Diff(row, f.rows[0]) != "" {
				t.Fatalf("the held digest at position %d of 4: Lookup answered another row or family", at)
			}
		}
	}
}

// Every expired family is live against a zero instant (CWE-613).
func zeroInstantRefused(t *testing.T, p *probe) {
	var zero time.Time
	for _, tc := range zeroInstantCalls {
		if !tc.needs.within(p.h.Capabilities) {
			continue
		}
		t.Run(tc.method, func(t *testing.T) {
			sub := *p
			sub.subject = p.h.NewSubject(t)
			f := sub.pending(t, exact)
			if !tc.pending {
				sub.activate(t, "a pending family", &f, f.rows[0].Digest, exact, true)
			}
			call := tc.call(t, &sub, &f)
			err := call(zero)
			// A plain no is an answer about the session, which the caller acts on.
			if errors.Is(err, errAnsweredFalse) {
				t.Fatalf("%s at a zero instant answered no and no error, want an error", tc.method)
			}
			refused(t, tc.method+" at a zero instant", err)
			sub.unchanged(t, "after "+tc.method+" at a zero instant", f)
			if err := call(exact); err != nil {
				t.Fatalf("%s at a real instant: %v", tc.method, err)
			}
		})
	}
}

var errAnsweredFalse = errors.New("it answered false")

// zeroInstantCalls holds every method that takes an instant. call returns the
// method as a function of that instant, which must succeed at a real one.
var zeroInstantCalls = []struct {
	method  string
	needs   Capabilities
	pending bool // the fixture is not activated
	call    func(t *testing.T, p *probe, f *fam) func(now time.Time) error
}{
	{"Create", everyStore, false, func(t *testing.T, p *probe, _ *fam) func(time.Time) error {
		next := p.build(t, exact)
		return func(now time.Time) error { return p.store.Create(p.ctx, next.rec, next.rows[0], now) }
	}},
	{"Activate", everyStore, true, func(_ *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error {
			return answered(p.store.Activate(p.ctx, session.Activation{Family: f.rec.Family, Digest: f.rows[0].Digest}, now))
		}
	}},
	{"Rekey", everyStore, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		k := p.rekeyOf(t, f, exact)
		return func(now time.Time) error { return answered(p.store.Rekey(p.ctx, k, now)) }
	}},
	{"Revoke", everyStore, false, func(_ *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error { return answered(p.store.Revoke(p.ctx, f.rec.Subject, f.rec.Family, now)) }
	}},
	{"RevokeSubject", everyStore, false, func(_ *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error {
			n, err := p.store.RevokeSubject(p.ctx, f.rec.Subject, "", now)
			return answered(n == 1, err)
		}
	}},
	{"Rotate", rotates, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		r := p.rotationOf(t, f, &f.rows[0], exact)
		return func(now time.Time) error {
			got, err := as[session.Rotator](t, p).Rotate(p.ctx, r, now)
			return answered(got.Outcome == session.RotateRotated, err)
		}
	}},
	{"EraseSuccessors", rotates, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		p.rotate(t, f, exact)
		return func(now time.Time) error {
			_, err := as[session.Rotator](t, p).EraseSuccessors(p.ctx, now)
			return err
		}
	}},
	{"Touch", touches, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error { return as[session.Toucher](t, p).Touch(p.ctx, f.rec.Family, now) }
	}},
	{"List", lists, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error {
			got, err := as[session.Lister](t, p).List(p.ctx, f.rec.Subject, now)
			return answered(len(got) == 1, err)
		}
	}},
	{"Purge", purges, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error { return as[session.Purger](t, p).Purge(p.ctx, f.rec.Subject, now) }
	}},
	{"SetAttrs", writes, false, func(t *testing.T, p *probe, f *fam) func(time.Time) error {
		return func(now time.Time) error {
			return answered(as[session.AttrsWriter](t, p).SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, p.sealed(t), 9, now))
		}
	}},
}

// answered turns the false of a call into an error.
func answered(ok bool, err error) error {
	if err == nil && !ok {
		return errAnsweredFalse
	}
	return err
}

func activateMint(t *testing.T, p *probe) {
	f, other := p.pending(t, future), p.pending(t, future)
	p.activate(t, "an unknown digest", &f, p.digest(t), future, false)
	p.activate(t, "the token of another family", &f, other.rows[0].Digest, future, false)
	stranger := f.clone()
	stranger.rec.Family = roundtrip.ID(t, "fam-")
	p.activate(t, "an unknown family", &stranger, f.rows[0].Digest, future, false)
	p.unchanged(t, "after three activations that name nothing", f)
	p.activate(t, "a pending family", &f, f.rows[0].Digest, future, true)
	p.unchanged(t, "an activated family", f)
	p.activate(t, "a second activation", &f, f.rows[0].Digest, future, false)
	p.unchanged(t, "after a second activation", f)
	p.unchanged(t, "another pending family", other)
}

func activateMintDeadline(t *testing.T, p *probe) {
	for _, tc := range []struct {
		why string
		at  time.Duration
		ok  bool
	}{
		{"one microsecond before ActivateBy", -tick, true},
		{"at ActivateBy", 0, false},
		{"one microsecond after ActivateBy", tick, false},
	} {
		f := p.pending(t, exact)
		p.activate(t, tc.why, &f, f.rows[0].Digest, f.rec.ActivateBy.Add(tc.at), tc.ok)
		p.unchanged(t, tc.why, f)
	}
}

// The attack: a session is minted, or rotated, while the subject is being signed
// out everywhere, and becomes active behind the revoke (CWE-613).
func activateAfterRevoke(t *testing.T, p *probe) {
	ways := []struct {
		why    string
		revoke func(t *testing.T, sub *probe, f *fam)
	}{
		{"Revoke", func(t *testing.T, sub *probe, f *fam) { sub.revoke(t, "the family", f, future, true) }},
		{"RevokeSubject", func(t *testing.T, sub *probe, f *fam) {
			sub.revokesSubject(t, "", future, 1)
			f.end(future)
		}},
	}
	for _, way := range ways {
		sub := *p
		sub.subject = p.h.NewSubject(t)
		f := sub.pending(t, future)
		way.revoke(t, &sub, &f)
		sub.activate(t, "a mint behind "+way.why, &f, f.rows[0].Digest, future, false)
		sub.unchanged(t, "a mint revoked by "+way.why, f)
		if !p.h.Capabilities.Rotate {
			continue
		}
		g := sub.live(t, future)
		r := sub.startRotation(t, &g, future)
		way.revoke(t, &sub, &g)
		sub.activate(t, "a rotation behind "+way.why, &g, r.Next.Digest, future, false)
		sub.unchanged(t, "a rotation revoked by "+way.why, g)
	}
}

func (p *probe) revokesSubject(t *testing.T, except string, now time.Time, want int) {
	t.Helper()
	if got, err := p.store.RevokeSubject(p.ctx, p.subject, except, now); err != nil || got != want {
		t.Fatalf("RevokeSubject = %d, %v, want %d", got, err, want)
	}
}

// A first rotation that outlived its deadline was replaced by a second of the
// same generation. Activated by generation it would hand out a token whose
// digest is not the head.
func activateMatchesDigest(t *testing.T, p *probe) {
	f := p.live(t, exact)
	first := p.startRotation(t, &f, exact)
	second := p.startRotation(t, &f, exact.Add(pendingFor))
	at := exact.Add(pendingFor + time.Second)
	p.activate(t, "a successor that was replaced", &f, first.Next.Digest, at, false)
	p.unchanged(t, "after the activation of a replaced successor", f)
	p.activate(t, "the later successor", &f, second.Next.Digest, at, true)
	p.unchanged(t, "after the activation of the later successor", f)
}

func activateRotation(t *testing.T, p *probe) {
	f := p.live(t, exact)
	for i := 1; i <= 3; i++ {
		p.rotate(t, &f, exact.Add(time.Duration(i)*time.Minute))
		p.unchanged(t, "after a rotation", f)
	}
	if n := slices.IndexFunc(f.rows, func(r session.TokenRow) bool { return len(r.Successor) > 0 }); n != 2 {
		t.Fatalf("the fixture keeps the successor of token %d, want 2", n)
	}

	last, late := p.live(t, exact), p.live(t, exact)
	end := last.rec.ExpiresAt
	r, s := p.startRotation(t, &last, end.Add(-time.Second)), p.startRotation(t, &late, end.Add(-time.Second))
	p.activate(t, "one microsecond before the expiry of the family", &last, r.Next.Digest, end.Add(-tick), true)
	p.unchanged(t, "one microsecond before the expiry of the family", last)
	p.activate(t, "at the expiry of the family", &late, s.Next.Digest, end, false)
	p.unchanged(t, "at the expiry of the family", late)
}

// rekeyed applies k to f.
func rekeyed(f *fam, k *session.Rekey, now time.Time) (dropped []keyring.Digest) {
	f.rec.Generation, f.rec.LastSeenAt = f.rec.Generation+1, now
	f.rec.Methods, f.rec.Proofs, f.rec.Fingerprint, f.rec.AuthTime = k.Methods, k.Proofs, k.Fingerprint, k.AuthTime
	f.rows = slices.DeleteFunc(f.rows, func(row session.TokenRow) bool {
		gone := row.State != session.TokenRotated || !row.RotatedAt.Before(k.DropRotatedSince)
		if gone {
			dropped = append(dropped, bytes.Clone(row.Digest))
		}
		return gone
	})
	f.rows = append(f.rows, k.Next)
	return dropped
}

func (p *probe) rekeys(t *testing.T, why string, k session.Rekey, now time.Time, want bool) {
	t.Helper()
	if got, err := p.store.Rekey(p.ctx, k, now); err != nil || got != want {
		t.Fatalf("%s: Rekey = %v, %v, want %v", why, got, err, want)
	}
}

func rekey(t *testing.T, p *probe) {
	f := p.build(t, exact)
	f.rec.FederatedStandIn = true
	p.create(t, f, exact)
	p.activate(t, "a pending family", &f, f.rows[0].Digest, exact, true)
	now := exact.Add(time.Hour)
	if p.h.Capabilities.Rotate {
		// Rows rotated a microsecond before the cut, at it and after it, and one
		// rotation in flight.
		cut := now.Add(-grace - skew)
		p.rotate(t, &f, cut.Add(-tick))
		p.rotate(t, &f, cut)
		p.rotate(t, &f, now.Add(-time.Second))
		p.startRotation(t, &f, now)
	}
	k := p.rekeyOf(t, &f, now)
	p.rekeys(t, "a live family", k, now, true)
	want := 1
	if p.h.Capabilities.Rotate {
		want = 4
	}
	dropped := rekeyed(&f, &k, now)
	if len(dropped) != want {
		t.Fatalf("the fixture loses %d rows, want %d", len(dropped), want)
	}
	for _, d := range dropped {
		p.noToken(t, "a token the re-key drops", d)
	}
	p.unchanged(t, "after a re-key", f)
}

func rekeyRefused(t *testing.T, p *probe) {
	try := func(why string, f fam, now time.Time, edit func(*session.Rekey)) {
		t.Helper()
		k := p.rekeyOf(t, &f, now)
		edit(&k)
		p.rekeys(t, why, k, now, false)
		p.unchanged(t, why, f)
		p.noToken(t, why+": the new token", k.Next.Digest)
	}
	asIs := func(*session.Rekey) {}
	f, stranger := p.live(t, exact), p.h.NewSubject(t)
	try("a generation behind the head", f, exact, func(k *session.Rekey) { k.Generation-- })
	try("a generation ahead of the head", f, exact, func(k *session.Rekey) { k.Generation++ })
	try("another subject", f, exact, func(k *session.Rekey) { k.Subject = stranger })
	try("a pending family", p.pending(t, exact), exact, asIs)
	try("a revoked family", p.revoked(t, exact), exact, asIs)
	try("a family at its expiry", f, f.rec.ExpiresAt, asIs)
	unknown := p.rekeyOf(t, &f, exact)
	unknown.Family = roundtrip.ID(t, "fam-")
	unknown.Next.Family = unknown.Family
	p.rekeys(t, "an unknown family", unknown, exact, false)
	p.noFamily(t, "an unknown family after Rekey", unknown.Family)
	k := p.rekeyOf(t, &f, f.rec.ExpiresAt.Add(-tick))
	p.rekeys(t, "a family one microsecond before its expiry", k, f.rec.ExpiresAt.Add(-tick), true)
}

func revoke(t *testing.T, p *probe) {
	now := future.Add(time.Minute)
	pending, active := p.pending(t, future), p.live(t, future)
	if p.h.Capabilities.Rotate {
		p.rotate(t, &active, future)
		p.startRotation(t, &active, future)
	}
	// Another subject's session is not ended, and the answer is that of an
	// unknown one (CWE-639).
	stranger := active.clone()
	stranger.rec.Subject = p.h.NewSubject(t)
	p.revoke(t, "another subject's family", &stranger, now, false)
	p.unchanged(t, "after a revoke by another subject", active)
	unknown := active.clone()
	unknown.rec.Family = roundtrip.ID(t, "fam-")
	p.revoke(t, "an unknown family", &unknown, now, false)

	for _, f := range []*fam{&pending, &active} {
		p.revoke(t, "a pending or an active family", f, now, true)
		p.unchanged(t, "after the revoke", *f)
		p.revoke(t, "an ended family", f, now.Add(time.Minute), false)
		p.unchanged(t, "after a second revoke", *f)
	}
}

func revokeSubject(t *testing.T, p *probe) {
	now := future.Add(time.Minute)
	other := p.beside(t, future)
	p.revokesSubject(t, "", now, 0)
	pending, active, kept, before := p.pending(t, future), p.live(t, future), p.live(t, future), p.revoked(t, future)
	ends := []*fam{&pending, &active}
	var inFlight session.Rotation
	if p.h.Capabilities.Rotate {
		rotating := p.live(t, future)
		p.rotate(t, &rotating, future)
		inFlight = p.startRotation(t, &rotating, future)
		ends = append(ends, &rotating)
	}
	p.revokesSubject(t, kept.rec.Family, now, len(ends))
	for _, f := range ends {
		f.end(now)
		p.unchanged(t, "a family the subject-wide revoke ends", *f)
	}
	p.unchanged(t, "the family that is kept", kept)
	p.unchanged(t, "a family that had ended before", before)
	p.unchanged(t, "a family of another subject", other)
	p.activate(t, "a mint behind the revoke", &pending, pending.rows[0].Digest, now, false)
	if len(ends) == 3 {
		p.activate(t, "a rotation behind the revoke", ends[2], inFlight.Next.Digest, now, false)
	}
	p.revokesSubject(t, "", now, 1)
	kept.end(now)
	p.unchanged(t, "the family that was kept, after a revoke that keeps none", kept)
	p.revokesSubject(t, "", now, 0)
}

func eraseSuccessors(t *testing.T, p *probe) {
	at := exact.Add(time.Minute)
	before, on, after, inFlight := p.live(t, exact), p.live(t, exact), p.live(t, exact), p.live(t, exact)
	p.rotate(t, &before, at.Add(-tick))
	p.rotate(t, &on, at)
	p.rotate(t, &after, at.Add(tick))
	p.startRotation(t, &inFlight, exact)
	for _, want := range []int{1, 0} {
		got, err := as[session.Rotator](t, p).EraseSuccessors(p.ctx, at)
		if err != nil || got != want {
			t.Fatalf("EraseSuccessors = %d, %v, want %d", got, err, want)
		}
	}
	before.rows[0].Successor = nil
	p.unchanged(t, "a token rotated one microsecond before the instant", before)
	p.unchanged(t, "a token rotated at the instant", on)
	p.unchanged(t, "a token rotated one microsecond after the instant", after)
	p.unchanged(t, "a current token whose rotation is in flight", inFlight)
}

// A family keeps every token it rotated, and only the last of them can hold a
// successor. A store that clears the others again writes more with each rotation, and
// what it answers says nothing of what it dropped.
func eraseSuccessorsCounts(t *testing.T, p *probe) {
	often, twice, ended := p.live(t, exact), p.live(t, exact), p.live(t, exact)
	const rotations = 8
	at := exact
	for n := range rotations {
		at = at.Add(time.Minute)
		p.rotate(t, &often, at)
		p.rotate(t, &ended, at)
		if n < 2 {
			p.rotate(t, &twice, at)
		}
	}
	p.revoke(t, "a family rotated many times", &ended, at, true)
	p.unchanged(t, "a family revoked after many rotations", ended)
	for _, want := range []int{2, 0} {
		got, err := as[session.Rotator](t, p).EraseSuccessors(p.ctx, at.Add(tick))
		if err != nil || got != want {
			t.Fatalf("EraseSuccessors = %d, %v, want %d: one for each family that holds a successor", got, err, want)
		}
	}
	for _, f := range []*fam{&often, &twice} {
		for i := range f.rows {
			f.rows[i].Successor = nil
		}
	}
	p.unchanged(t, "a family rotated many times", often)
	p.unchanged(t, "a family rotated twice", twice)
	p.unchanged(t, "a family revoked before the call", ended)
}

// A visit that arrives late, or from a clock that runs behind, never shortens a
// session.
func touch(t *testing.T, p *probe) {
	seen := func(why string, f *fam, at time.Time, moves bool) {
		t.Helper()
		if err := as[session.Toucher](t, p).Touch(p.ctx, f.rec.Family, at); err != nil {
			t.Fatalf("%s: Touch: %v", why, err)
		}
		if moves {
			f.rec.LastSeenAt = at
		}
		p.unchanged(t, why, *f)
	}
	f := p.live(t, exact)
	seen("a later visit", &f, exact.Add(time.Minute), true)
	seen("the same instant", &f, exact.Add(time.Minute), false)
	seen("an earlier visit", &f, exact.Add(time.Minute-tick), false)
	seen("a visit one microsecond later", &f, exact.Add(time.Minute+tick), true)
	pending, revoked := p.pending(t, exact), p.revoked(t, exact)
	seen("a pending family", &pending, exact.Add(time.Minute), false)
	seen("a revoked family", &revoked, exact.Add(time.Minute), false)
	if err := as[session.Toucher](t, p).Touch(p.ctx, roundtrip.ID(t, "fam-"), exact); err != nil && !only(err, nil) {
		t.Fatalf("Touch of an unknown family: %v matches a sentinel", err)
	}
}

func list(t *testing.T, p *probe) {
	p.beside(t, exact)
	p.pending(t, exact)
	p.revoked(t, exact)
	first, second := p.live(t, exact), p.live(t, exact.Add(time.Hour))
	listed := func(why string, now time.Time, want ...fam) {
		t.Helper()
		got, err := as[session.Lister](t, p).List(p.ctx, p.subject, now)
		if err != nil {
			t.Fatalf("%s: List: %v", why, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %d families, want %d", why, len(got), len(want))
		}
		for at := range want {
			f := want[at]
			i := slices.IndexFunc(got, func(r session.Record) bool { return r.Family == f.rec.Family })
			if i < 0 {
				t.Fatalf("%s: a live family is missing", why)
			}
			f.rec.Attrs = nil
			// The version and the revision say nothing of the attributes.
			f.rec.AttrsVersion, f.rec.AttrsRev = got[i].AttrsVersion, got[i].AttrsRev
			if field := roundtrip.Diff(got[i], f.rec); field != "" {
				t.Fatalf("%s: field %s of a listed family is not what it must be", why, field)
			}
		}
	}
	listed("two live families", exact.Add(2*time.Hour), first, second)
	listed("one microsecond before the first expires", first.rec.ExpiresAt.Add(-tick), first, second)
	listed("at the expiry of the first", first.rec.ExpiresAt, second)
	listed("at the expiry of both", second.rec.ExpiresAt)
}

func purgeLeavesTombstone(t *testing.T, p *probe) {
	now := future.Add(time.Minute)
	other := p.beside(t, future)
	fams := []fam{p.pending(t, future), p.live(t, future), p.revoked(t, future)}
	if p.h.Capabilities.Rotate {
		f := p.live(t, future)
		p.rotate(t, &f, future)
		p.startRotation(t, &f, future)
		fams = append(fams, f)
	}
	purge := func(subject string) {
		t.Helper()
		if err := as[session.Purger](t, p).Purge(p.ctx, subject, now); err != nil {
			t.Fatalf("Purge: %v", err)
		}
	}
	purgedNow := func(why string, sub *probe) {
		t.Helper()
		f := sub.build(t, now)
		if err := p.store.Create(p.ctx, f.rec, f.rows[0], now); !only(err, session.ErrPurged) {
			t.Fatalf("%s: Create error = %v, want session.ErrPurged alone", why, err)
		}
		p.gone(t, why, f)
	}
	purge(p.subject)
	for i := range fams {
		f := fams[i]
		p.gone(t, "after a purge", f)
	}
	purgedNow("a purged subject", p)
	// A revoke takes the lock of the subject row by writing it, and must not
	// clear the tombstone.
	p.revokesSubject(t, "", now, 0)
	purgedNow("a purged subject after a subject-wide revoke", p)
	purge(p.subject)
	purgedNow("a subject purged twice", p)

	never := *p
	never.subject = p.h.NewSubject(t)
	purge(never.subject)
	purgedNow("a purged subject that never had a session", &never)
	p.unchanged(t, "a family of another subject", other)
}

// gone requires that nothing of f is left.
func (p *probe) gone(t *testing.T, why string, f fam) {
	t.Helper()
	p.noFamily(t, why, f.rec.Family)
	for i := range f.rows {
		p.noToken(t, why, f.rows[i].Digest)
	}
}

func setAttrs(t *testing.T, p *probe) {
	set := func(why string, f *fam, rev uint64, now time.Time, want bool) {
		t.Helper()
		sealed, version := p.sealed(t), f.rec.AttrsVersion+1
		got, err := as[session.AttrsWriter](t, p).SetAttrs(p.ctx, f.rec.Family, rev, sealed, version, now)
		if err != nil || got != want {
			t.Fatalf("%s: SetAttrs = %v, %v, want %v", why, got, err, want)
		}
		if want {
			f.rec.Attrs, f.rec.AttrsVersion, f.rec.AttrsRev = sealed, version, rev+1
		}
		p.unchanged(t, why, *f)
	}
	f := p.live(t, exact)
	set("the revision held", &f, 1, exact, true)
	set("a stale revision", &f, 1, exact, false)
	set("a future revision", &f, 3, exact, false)
	set("the revision held, one microsecond before the expiry", &f, 2, f.rec.ExpiresAt.Add(-tick), true)
	set("an expired family", &f, 3, f.rec.ExpiresAt, false)
	pending, revoked := p.pending(t, exact), p.revoked(t, exact)
	set("a pending family", &pending, 1, exact, false)
	set("a revoked family", &revoked, 1, exact, false)
	unknown := roundtrip.ID(t, "fam-")
	if got, err := as[session.AttrsWriter](t, p).SetAttrs(p.ctx, unknown, 0, p.sealed(t), 1, exact); got || err != nil {
		t.Fatalf("SetAttrs of an unknown family = %v, %v, want false", got, err)
	}
	p.noFamily(t, "an unknown family after SetAttrs", unknown)
}

// A store that reads its own clock sees everything of 2001 as expired and
// everything of 2100 as live; one that drops the zone of an instant is hours
// off (CWE-613).
func instantsDecide(t *testing.T, p *probe) {
	c := p.h.Capabilities
	for _, base := range []time.Time{past, future} {
		for _, zone := range []*time.Location{past.Location(), future.Location(), time.UTC} {
			now := base.In(zone)
			in := now.Add
			f, late := p.pending(t, now), p.pending(t, now)
			p.activate(t, "a second after ActivateBy", &late, late.rows[0].Digest, in(pendingFor+time.Second), false)
			p.activate(t, "a second before ActivateBy", &f, f.rows[0].Digest, in(pendingFor-time.Second), true)
			if c.Rotate {
				first := f.rows[0]
				p.rotate(t, &f, in(time.Minute))
				again := p.rotationOf(t, &f, &first, now)
				p.rotates(t, "a second before the end of the window", again, in(time.Minute+grace+skew-time.Second), session.RotateReplayed)
				if n, err := as[session.Rotator](t, p).EraseSuccessors(p.ctx, in(time.Minute-time.Second)); n != 0 || err != nil {
					t.Fatalf("EraseSuccessors a second before the rotation = %d, %v, want 0", n, err)
				}
				if n, err := as[session.Rotator](t, p).EraseSuccessors(p.ctx, in(time.Minute+time.Second)); n != 1 || err != nil {
					t.Fatalf("EraseSuccessors a second after the rotation = %d, %v, want 1", n, err)
				}
				f.rows[0].Successor = nil
				p.rotates(t, "past the expiry of the family", p.rotationOf(t, &f, f.head(t), now), in(lifetime+time.Second), session.RotateRefused)
			}
			if c.Touch {
				f.rec.LastSeenAt = in(time.Hour)
				if err := as[session.Toucher](t, p).Touch(p.ctx, f.rec.Family, f.rec.LastSeenAt); err != nil {
					t.Fatal(err)
				}
			}
			if c.List {
				for d, want := range map[time.Duration]int{lifetime - time.Second: 1, lifetime + time.Second: 0} {
					got, err := as[session.Lister](t, p).List(p.ctx, p.subject, in(d))
					if err != nil || len(got) != want {
						t.Fatalf("List %v after the start = %d families, %v, want %d", d, len(got), err, want)
					}
				}
			}
			if c.Attrs {
				writer, sealed := as[session.AttrsWriter](t, p), p.sealed(t)
				if got, err := writer.SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, sealed, 7, in(lifetime+time.Second)); got || err != nil {
					t.Fatalf("SetAttrs a second after the expiry = %v, %v, want false", got, err)
				}
				if got, err := writer.SetAttrs(p.ctx, f.rec.Family, f.rec.AttrsRev, sealed, 7, in(lifetime-time.Second)); !got || err != nil {
					t.Fatalf("SetAttrs a second before the expiry = %v, %v, want true", got, err)
				}
				f.rec.Attrs, f.rec.AttrsRev = sealed, f.rec.AttrsRev+1
			}
			k := p.rekeyOf(t, &f, in(2*time.Hour))
			p.rekeys(t, "a second after the expiry", k, in(lifetime+time.Second), false)
			p.rekeys(t, "a second before the expiry", k, in(lifetime-time.Second), true)
			rekeyed(&f, &k, in(lifetime-time.Second))
			p.unchanged(t, "after every method", f)
			p.revoke(t, "a live family", &f, in(3*time.Hour), true)
			p.unchanged(t, "after the revoke", f)
		}
	}
}

// A column sized for less truncates: a proof cut short is refused at the next
// request, and a revision that wraps lets a stale write through.
func sizeFloors(t *testing.T, p *probe) {
	f := p.build(t, future)
	f.rec.Family += strings.Repeat("f", maxID-len(f.rec.Family))
	f.rec.Subject = p.subject + strings.Repeat("s", maxID-len(p.subject))
	f.rec.Proofs = nil
	for range 16 {
		f.rec.Proofs = append(f.rec.Proofs, amr.Proof{Kind: amr.PasskeyInput, ID: roundtrip.Bytes(t, 1023)})
	}
	f.rec.Attrs = p.seal(t, roundtrip.Bytes(t, 4096))
	f.rec.AttrsVersion, f.rec.AttrsRev, f.rec.Generation = 65535, 1<<32+5, 1_000_001
	f.rows[0].Family, f.rows[0].Generation = f.rec.Family, f.rec.Generation
	p.create(t, f, future)
	p.unchanged(t, "the largest record a manager writes", f)
	next := p.build(t, future)
	next.rec.Family = f.rec.Family[:maxID-1] + "g"
	next.rows[0].Family = next.rec.Family
	p.create(t, next, future)
	p.unchanged(t, "a family id that differs in its last byte", next)
	p.unchanged(t, "the first of the two", f)
}
