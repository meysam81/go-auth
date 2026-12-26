package redisstore

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// While a revoke of the whole subject waits to see every family, a sign-in fails and
// says so. It is not told that the subject is purged or the id is taken.
func TestCreate_HeldSubjectIsAnInfrastructureError(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	s.hold(t, subject, at.Add(holdFor))
	r, row := record(t, subject, at)
	err := s.sessions.Create(t.Context(), r, row, at)
	infrastructure(t, "Create of a held subject", err)
	if err == nil || !strings.Contains(err.Error(), "HELD") {
		t.Errorf("the error does not say why: %v", err)
	}
	s.pending(t, name(t, "sub-"), at) // another subject signs in
}

// The hold ends with the caller's instant, not with the key.
func TestHold_EndsAtItsInstant(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	s.hold(t, subject, at)
	r, row := record(t, subject, at)
	infrastructure(t, "Create a microsecond before the end", s.sessions.Create(t.Context(), r, row, at.Add(-tick)))
	if err := s.sessions.Create(t.Context(), r, row, at); err != nil {
		t.Errorf("Create at the end: %v", err)
	}
	if n, err := s.admin.Exists(t.Context(), s.sessions.holdKey(subject)).Result(); n != 1 || err != nil {
		t.Errorf("the key of the hold: %d, %v; the test needs it to be there still", n, err)
	}
}

// An index key can outlive its row: the row of a lost rotation is replaced, and a
// purge erases the family alone.
func TestLookup_StaleIndexIsNotFound(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	lost := s.begin(t, f, at)
	s.begin(t, f, at.Add(5*time.Second)) // takes the place of the lost one
	key := s.sessions.indexKey(digestText(lost))
	if v, err := s.admin.Get(t.Context(), key).Result(); err != nil || v != f.rec.Family {
		t.Fatalf("the index of the replaced row: %q, %v", v, err)
	}
	if _, _, err := s.sessions.Lookup(t.Context(), digests{lost}); !only(err, store.ErrNotFound) {
		t.Errorf("Lookup of the replaced row: %v", err)
	}
	if err := s.sessions.Purge(t.Context(), f.rec.Subject, at); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.sessions.Lookup(t.Context(), digests{lost, f.head()}); !only(err, store.ErrNotFound) {
		t.Errorf("Lookup after a purge: %v", err)
	}
}

// A token under an older key of the ring is looked up by several digests. A stale
// index for the first one does not hide the second.
func TestLookup_LaterDigestAfterAStaleOne(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	gone, held := s.active(t, name(t, "sub-"), at), s.active(t, name(t, "sub-"), at)
	if err := s.sessions.Purge(t.Context(), gone.rec.Subject, at); err != nil {
		t.Fatal(err)
	}
	r, row, err := s.sessions.Lookup(t.Context(), digests{newDigest(t), gone.head(), held.head()})
	if err != nil || r.Family != held.rec.Family || !bytes.Equal(row.Digest, held.head()) {
		t.Errorf("Lookup = family %q, %v, want the family of the last digest", r.Family, err)
	}
}

func TestLookup_NoDigestSendsNothing(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	w := &watch{}
	if _, _, err := s.sessions.Lookup(w.in(t.Context()), nil); !only(err, store.ErrNotFound) || len(w.names()) != 0 {
		t.Errorf("Lookup of nothing: %v, sent %v", err, w.names())
	}
}

// The digest that Lookup answers is the caller's to keep: changing one does not
// change the other.
func TestLookup_AnswersACopyOfTheDigest(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	asked := slices.Clone(f.head())
	_, row, err := s.sessions.Lookup(t.Context(), digests{asked})
	if err != nil {
		t.Fatal(err)
	}
	asked[0]++
	if !bytes.Equal(row.Digest, f.head()) {
		t.Error("the digest of the row changed with the argument")
	}
}

func TestSetAttrs_EmptyDeletes(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	for i, value := range []keyring.Sealed{nil, {}} {
		rev := uint64(2*i + 1)
		if ok, err := s.sessions.SetAttrs(t.Context(), f.rec.Family, rev, value, 0, at); !ok || err != nil {
			t.Fatalf("SetAttrs of nothing = %v, %v", ok, err)
		}
		if _, held := s.hash(t, s.sessions.familyKey(f.rec.Family))["attrs"]; held {
			t.Error("the attributes are still stored")
		}
		if r := s.get(t, f.rec.Family); r.Attrs != nil || r.AttrsVersion != 0 || r.AttrsRev != rev+1 {
			t.Errorf("the family answers attributes %v, version %d, revision %d", r.Attrs, r.AttrsVersion, r.AttrsRev)
		}
		if ok, err := s.sessions.SetAttrs(t.Context(), f.rec.Family, rev+1, newSealed(t), 3, at); !ok || err != nil {
			t.Fatalf("SetAttrs = %v, %v", ok, err)
		}
	}
}

// The set of a subject forgets the families that expired more than the margin ago,
// and no other.
func TestSubjectSet_TrimsExpired(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	f := s.pending(t, subject, at)
	members := func() []string {
		t.Helper()
		v, err := s.admin.ZRange(t.Context(), s.sessions.subjectKey(subject), 0, -1).Result()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	gone := f.rec.ExpiresAt.Add(margin)
	s.pending(t, subject, gone.Add(tick))
	if m := members(); !slices.Contains(m, f.rec.Family) || len(m) != 2 {
		t.Errorf("the set holds %v while the server has the family, want it still there", m)
	}
	if err := s.admin.Del(t.Context(), s.sessions.familyKey(f.rec.Family)).Err(); err != nil { // as its lifetime does
		t.Fatal(err)
	}
	s.pending(t, subject, gone)
	if m := members(); !slices.Contains(m, f.rec.Family) || len(m) != 3 {
		t.Errorf("at the margin after its expiry the set holds %v, want the family still there", m)
	}
	s.pending(t, subject, gone.Add(tick))
	if m := members(); slices.Contains(m, f.rec.Family) || len(m) != 3 {
		t.Errorf("a microsecond later the set holds %v, want the family gone", m)
	}
}

// One sign-in forgets a batch, so its work has a bound however many are gone.
func TestSubjectSet_TrimsABatch(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	key := s.sessions.subjectKey(subject)
	const batch = 100 // the documentation of Create says so
	for i := range 2*batch + 1 {
		if err := s.admin.ZAdd(t.Context(), key, redis.Z{Score: float64(i), Member: name(t, "gone-")}).Err(); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []int64{batch + 2, 3, 3} {
		s.pending(t, subject, at)
		if n := s.admin.ZCard(t.Context(), key).Val(); n != want {
			t.Errorf("after sign-in %d the set holds %d, want %d", i+1, n, want)
		}
	}
}

// A short session that begins after a long one must not end the set early: a revoke
// of the whole subject would miss the long one (CWE-613).
func TestSubjectSet_ExpiryNeverShortens(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	s.pending(t, subject, at)
	key := s.sessions.subjectKey(subject)
	before := s.expiry(t, key)
	r, row := record(t, subject, at)
	r.ExpiresAt = at.Add(time.Minute)
	if err := s.sessions.Create(t.Context(), r, row, at); err != nil {
		t.Fatal(err)
	}
	if after := s.expiry(t, key); after != before {
		t.Errorf("the set expires at %v after the short family, and at %v before", after, before)
	}
	r, row = record(t, subject, at)
	r.ExpiresAt = at.Add(24 * time.Hour)
	if err := s.sessions.Create(t.Context(), r, row, at); err != nil {
		t.Fatal(err)
	}
	if after := s.expiry(t, key); after <= before {
		t.Errorf("the set expires at %v after a longer family, and at %v before", after, before)
	}
}

// What is stored, field by field: a later release reads it.
func TestEncodings_StoredFields(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "Subject {x}-")
	r, row := record(t, subject, at)
	r.Methods = []amr.Method{amr.PWD, amr.OTP}
	r.Proofs = []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{0xfb, 0xff}}, {Kind: amr.TOTPInput}}
	r.FederatedStandIn = true
	if err := s.sessions.Create(ctx, r, row, at); err != nil {
		t.Fatal(err)
	}
	const micros = 4105310706345679
	key, d := s.sessions.familyKey(r.Family), digestText(row.Digest)
	text := func(n int64) string { return strconv.FormatInt(n, 10) }
	want := map[string]string{
		"subject": subject, "state": "1", "gen": "1", "methods": `["pwd","otp"]`, "proofs": `[{"k":1,"id":"-_8"},{"k":3,"id":""}]`,
		"fp": string(r.Fingerprint), "stand_in": "1", "auth_time": text(micros), "created_at": text(micros),
		"activate_by": text(micros + 5_000_000), "last_seen_at": text(micros), "expires_at": text(micros + 12*3_600_000_000),
		"attrs": string(r.Attrs), "attrs_version": "7", "attrs_rev": "1", "pend": d, "g:" + d: "1", "c:" + d: text(micros),
	}
	same := func(why string) {
		t.Helper()
		got := s.hash(t, key)
		for _, k := range slices.Sorted(maps.Keys(got)) {
			if v, ok := want[k]; !ok || v != got[k] {
				t.Errorf("%s: the field %q holds %q, want %q (stated %v)", why, k, got[k], v, ok)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d fields, want %d", why, len(got), len(want))
		}
	}
	same("a pending family")
	if v, err := s.admin.Get(ctx, s.sessions.indexKey(d)).Result(); v != r.Family || err != nil {
		t.Errorf("the index key holds %q, %v", v, err)
	}
	if v, err := s.admin.ZScore(ctx, s.sessions.subjectKey(subject), r.Family).Result(); err != nil || int64(v) != micros+12*3_600_000_000 {
		t.Errorf("the score of the family is %v, %v", v, err)
	}

	f := &family{rec: r, digests: digests{row.Digest}}
	s.activate(t, f, at)
	want["state"], want["cur"] = "2", d
	delete(want, "pend")
	same("an active family")

	turn := func(now time.Time) (old, next string, r session.Rotation) {
		t.Helper()
		r = f.rotation(t, f.head(), s.get(t, f.rec.Family).Generation, now)
		s.rotates(t, "the head", r, now, session.RotateRotated)
		old = digestText(f.head())
		f.digests = append(f.digests, r.Next.Digest)
		return old, digestText(r.Next.Digest), r
	}
	one := at.Add(time.Second)
	old, next, rotation := turn(one)
	want["pend"], want["g:"+next], want["c:"+next], want["x:"+old] = next, "2", text(micros+1_000_000), string(rotation.Successor)
	same("a rotation in flight")
	s.activate(t, f, one)
	delete(want, "pend")
	want["cur"], want["prev"], want["r:"+old], want["gen"] = next, old, text(micros+1_000_000), "2"
	want["last_seen_at"], want["fp"] = text(micros+1_000_000), "fp"
	same("a rotated family")

	// The first re-key keeps the rotated row, and notes its cut and the epoch.
	two := at.Add(2 * time.Second)
	k := f.rekeying(t, 2, two, one.Add(tick))
	if ok, err := s.sessions.Rekey(ctx, k, two); !ok || err != nil {
		t.Fatalf("Rekey = %v, %v", ok, err)
	}
	f.digests = append(f.digests, k.Next.Digest)
	delete(want, "g:"+next)
	delete(want, "c:"+next)
	next = digestText(k.Next.Digest)
	want["cur"], want["gen"], want["g:"+next], want["c:"+next], want["epoch"], want["k:0"] = next, "3", "3", text(micros+2_000_000), "1", text(micros+1_000_001)
	want["methods"], want["proofs"], want["fp"] = `["pwd","otp"]`, `[{"k":3,"id":"`+digestText(k.Proofs[0].ID)+`"}]`, "restamped"
	want["auth_time"], want["last_seen_at"] = text(micros+2_000_000), text(micros+2_000_000)
	same("a re-keyed family")

	// A rotation after it notes its epoch, and drops the older successor.
	delete(want, "x:"+old)
	old, next, rotation = turn(two)
	s.activate(t, f, two)
	want["cur"], want["prev"], want["r:"+old], want["e:"+old], want["x:"+old] = next, old, text(micros+2_000_000), "1", string(rotation.Successor)
	want["gen"], want["g:"+next], want["c:"+next], want["fp"] = "4", "4", text(micros+2_000_000), "fp"
	same("a family rotated after a re-key")

	if ok, err := s.sessions.Revoke(ctx, subject, r.Family, two); !ok || err != nil {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	delete(want, "attrs")
	delete(want, "x:"+old)
	want["state"], want["revoked_at"] = "3", text(micros+2_000_000)
	same("a revoked family")
}

// A record that does not decode is a fault of the store. Reading it as "not found"
// or with a zero in place of the value would sign somebody out, or in.
func TestMalformedRecord_IsAStoreFault(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	type change struct{ field, value string } // the value "-" deletes the field
	var changes []change
	for _, field := range []string{"subject", "state", "gen", "methods", "proofs", "fp", "stand_in", "auth_time", "created_at", "activate_by", "last_seen_at", "expires_at", "attrs_version", "attrs_rev"} {
		changes = append(changes, change{field, "-"})
	}
	for field, values := range map[string][]string{
		"state": {"", "0", "4", "02", "x"}, "gen": {"", "x", "-1", "1.5", "9223372036854775808"}, "methods": {"", "null", "{", `[1]`},
		"proofs": {"", "null", `[{"k":7,"id":""}]`, `[{"k":300,"id":""}]`, `[{"k":1,"id":"*"}]`}, "stand_in": {"", "2", "true"},
		"auth_time": {"", "x", "1.5"}, "created_at": {"x"}, "activate_by": {"x"}, "last_seen_at": {"x"}, "expires_at": {"", "x"}, "revoked_at": {"", "x"},
		"attrs_version": {"", "x", "65536"}, "attrs_rev": {"", "x"},
	} {
		for _, v := range values {
			changes = append(changes, change{field, v})
		}
	}
	const read = `if ARGV[2] == '-' then redis.call('HDEL', KEYS[1], ARGV[1]) else redis.call('HSET', KEYS[1], ARGV[1], ARGV[2]) end return 1`
	reads := map[string]func(ctx context.Context, f *family) (any, error){
		"Get": func(ctx context.Context, f *family) (any, error) { return s.sessions.Get(ctx, f.rec.Family) },
		"Lookup": func(ctx context.Context, f *family) (any, error) {
			r, row, err := s.sessions.Lookup(ctx, f.digests[len(f.digests)-1:])
			return found{r, row}, err //nolint:nilnil // both are looked at
		},
		"List": func(ctx context.Context, f *family) (any, error) {
			return s.sessions.List(ctx, f.rec.Subject, at)
		},
	}
	for _, c := range changes {
		f := s.active(t, name(t, "sub-"), at)
		s.eval(t, read, []string{s.sessions.familyKey(f.rec.Family)}, c.field, c.value)
		for method, run := range reads {
			got, err := run(t.Context(), f)
			infrastructure(t, fmt.Sprintf("%s with %s = %q", method, c.field, c.value), err)
			if !nothing(got) {
				t.Errorf("%s with %s = %q answered %v", method, c.field, c.value, got)
			}
		}
	}
	// The fields of a row, of the current and of a rotated one.
	for _, c := range []struct {
		field, value string
		rotated      bool
	}{
		{"g:", "x", false}, {"c:", "-", false}, {"c:", "x", false}, {"r:", "x", false},
		{"g:", "x", true}, {"c:", "-", true}, {"r:", "-", true}, {"r:", "x", true},
	} {
		f := s.active(t, name(t, "sub-"), at)
		s.rotate(t, f, at)
		d := f.head()
		if c.rotated {
			d = f.digests[0]
		}
		s.eval(t, read, []string{s.sessions.familyKey(f.rec.Family)}, c.field+digestText(d), c.value)
		r, row, err := s.sessions.Lookup(t.Context(), digests{d})
		infrastructure(t, fmt.Sprintf("Lookup with %s = %q", c.field, c.value), err)
		if !nothing(found{r, row}) {
			t.Errorf("Lookup with %s = %q answered %v", c.field, c.value, row)
		}
	}
}

// persist takes the lifetime of a family's key away.
func (s *stores) persist(t testing.TB, f *family) *family {
	t.Helper()
	if ok, err := s.admin.Persist(t.Context(), s.sessions.familyKey(f.rec.Family)).Result(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	return f
}

// The store never writes a family key without a lifetime. A token that joined such a
// family would have none to take, so it is a fault and nothing is written. The family can
// still be ended: by a reuse, by its id and with its subject.
func TestFamilyWithoutALifetime_TakesNoTokenAndStillEnds(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	s.rotate(t, f, at)
	s.persist(t, f)
	before := s.image(t)
	for what, run := range map[string]func() (bool, error){
		"Rotate": func() (bool, error) {
			got, err := s.sessions.Rotate(t.Context(), f.rotation(t, f.head(), 2, at), at)
			return got.Outcome == session.RotateRotated, err
		},
		"Rekey": func() (bool, error) { return s.sessions.Rekey(t.Context(), f.rekeying(t, 2, at, at), at) },
	} {
		done, err := run()
		infrastructure(t, what, err)
		if done || err == nil || !strings.Contains(err.Error(), "MALFORMED the lifetime") {
			t.Errorf("%s = %v, %v, want an error that names the lifetime", what, done, err)
		}
		s.unchanged(t, what, before)
	}
	late := at.Add(time.Hour)
	s.rotates(t, "a reuse", f.rotation(t, f.digests[0], 1, late), late, session.RotateReuseDetected)
	for what, end := range map[string]func(f *family) (bool, error){
		"Revoke": func(f *family) (bool, error) { return s.sessions.Revoke(t.Context(), f.rec.Subject, f.rec.Family, at) },
		"RevokeSubject": func(f *family) (bool, error) {
			n, err := s.sessions.RevokeSubject(t.Context(), f.rec.Subject, "", at)
			return n == 1, err
		},
	} {
		if ok, err := end(s.persist(t, s.active(t, name(t, "sub-"), at))); !ok || err != nil {
			t.Errorf("%s = %v, %v", what, ok, err)
		}
	}
}

// A script that would write to a family whose record is broken fails before its
// first write.
func TestMalformedRecord_StopsAWriteBeforeItStarts(t *testing.T) {
	t.Parallel()
	open(t)
	rotated := func(t *testing.T, s *stores) *family {
		t.Helper()
		f := s.active(t, name(t, "sub-"), at)
		s.rotate(t, f, at)
		return f
	}
	for _, tc := range []struct {
		method, field, value string
		set                  func(t *testing.T, s *stores) (*family, func(ctx context.Context) (any, error))
	}{
		{"Activate of a mint", "activate_by", "-", func(t *testing.T, s *stores) (*family, func(context.Context) (any, error)) {
			t.Helper()
			f := s.pending(t, name(t, "sub-"), at)
			return f, func(ctx context.Context) (any, error) {
				return s.sessions.Activate(ctx, session.Activation{Family: f.rec.Family, Digest: f.head()}, at)
			}
		}},
		{"Activate", "cur", "-", nil}, {"Activate", "gen", "-", nil}, {"Activate", "gen", "x", nil}, {"Activate", "subject", "-", nil},
		{"Activate", "expires_at", "-", nil}, {"Activate", "expires_at", "x", nil}, {"Activate", "epoch", "x", nil},
		{"Rekey", "cur", "-", nil}, {"Rekey", "expires_at", "x", nil}, {"Rekey", "epoch", "x", nil}, {"Rekey", "epoch", "2", nil},
		{"Rekey", "r:prev", "-", nil}, {"Rekey", "r:prev", "x", nil}, {"Rekey", "e:prev", "x", nil},
		{"Rotate", "expires_at", "-", nil}, {"Rotate", "subject", "-", nil}, {"Rotate", "gen", "-", nil}, {"Rotate", "g:prev", "x", nil},
		{"Rotate", "r:prev", "-", nil}, {"Rotate", "cur", "-", nil},
		{"EraseSuccessors", "r:prev", "-", nil}, {"EraseSuccessors", "r:prev", "x", nil},
		{"Touch", "last_seen_at", "-", nil}, {"SetAttrs", "expires_at", "-", nil},
	} {
		t.Run(tc.method+"/"+tc.field+tc.value, func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			var f *family
			var run func(ctx context.Context) (any, error)
			if tc.set != nil {
				f, run = tc.set(t, s)
			} else {
				f = rotated(t, s)
				id := f.rec.Family
				late := at.Add(time.Hour) // past every window: a rotated token is a reuse
				switch tc.method {
				case "Activate":
					a := session.Activation{Family: id, Digest: s.begin(t, f, at), Fingerprint: "fp"}
					run = func(ctx context.Context) (any, error) { return s.sessions.Activate(ctx, a, at) }
				case "Rekey":
					k := f.rekeying(t, 2, at, at)
					run = func(ctx context.Context) (any, error) { return s.sessions.Rekey(ctx, k, at) }
				case "Rotate":
					r := f.rotation(t, f.digests[0], 1, late)
					run = func(ctx context.Context) (any, error) { return s.sessions.Rotate(ctx, r, late) }
				case "EraseSuccessors":
					run = func(ctx context.Context) (any, error) { return s.sessions.EraseSuccessors(ctx, late) }
				case "Touch":
					run = func(ctx context.Context) (any, error) { return nil, s.sessions.Touch(ctx, id, late) }
				case "SetAttrs":
					run = func(ctx context.Context) (any, error) { return s.sessions.SetAttrs(ctx, id, 1, newSealed(t), 1, at) }
				}
			}
			field := tc.field
			if kind, ok := strings.CutSuffix(field, "prev"); ok {
				field = kind + digestText(f.digests[0])
			}
			s.eval(t, `if ARGV[2] == '-' then redis.call('HDEL', KEYS[1], ARGV[1]) else redis.call('HSET', KEYS[1], ARGV[1], ARGV[2]) end return 1`,
				[]string{s.sessions.familyKey(f.rec.Family)}, field, tc.value)
			before := s.image(t)
			got, err := run(t.Context())
			infrastructure(t, tc.method, err)
			if !nothing(got) {
				t.Errorf("it answered %v", got)
			}
			s.unchanged(t, tc.method, before)
		})
	}
}
