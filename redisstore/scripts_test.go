package redisstore

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// flagsOf is what each script tells the server. A script that removes access or
// keeps somebody signed in runs on a full server; one that grants or counts does not
// start there.
var flagsOf = map[*script]string{
	takeScript: allowOOM, rotateScript: allowOOM, eraseScript: allowOOM, touchScript: allowOOM, revokeScript: allowOOM,
	revokeSubjectScript: allowOOM, purgeBeginScript: allowOOM, purgeEndScript: allowOOM,

	putScript: noFlags, hitScript: noFlags, createScript: noFlags, activateScript: noFlags, rekeyScript: noFlags, setAttrsScript: noFlags,

	peekScript: noWrites, getScript: noWrites, indexScript: noWrites, lookupScript: noWrites, membersScript: noWrites, oldScript: noWrites, listScript: noWrites,
}

// scripts lists every script of the package.
func scripts() []*script {
	out := make([]*script, 0, len(flagsOf))
	for s := range flagsOf {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *script) int { return strings.Compare(a.name, b.name) })
	return out
}

var madeScript = regexp.MustCompile(`newScript\("(\w+)"`)

func TestScripts_DeclareTheirFlags(t *testing.T) {
	t.Parallel()
	var declared []string
	listed := make([]string, 0, len(flagsOf))
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		b, err := os.ReadFile(file) //nolint:gosec // G304: a file of this package
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range madeScript.FindAllStringSubmatch(string(b), -1) {
			declared = append(declared, m[1])
		}
	}
	for s, flags := range flagsOf {
		listed = append(listed, s.name)
		first := "#!lua"
		if flags != "" {
			first += " flags=" + flags
		}
		if line, _, _ := strings.Cut(s.src, "\n"); line != first {
			t.Errorf("%s begins with %q, want %q", s.name, line, first)
		}
	}
	slices.Sort(declared)
	slices.Sort(listed)
	if !slices.Equal(declared, listed) {
		t.Errorf("the package has the scripts %v, and the table %v", declared, listed)
	}
}

// A script that asks the server for the time lets a server whose clock is wrong
// decide who is signed in.
func TestScripts_NeverReadTheServerClock(t *testing.T) {
	t.Parallel()
	for _, s := range scripts() {
		if strings.Contains(strings.ToUpper(s.body), "'TIME'") || strings.Contains(s.body, "os.") {
			t.Errorf("%s reads a clock", s.name)
		}
	}
}

// Lua writes a large number with 14 digits, which loses the microseconds.
func TestScripts_NeverStringifyANumber(t *testing.T) {
	t.Parallel()
	for _, s := range scripts() {
		if strings.Contains(s.body, "tostring") {
			t.Errorf("%s turns a number into text", s.name)
		}
	}
}

// A replica may be behind: a lookup it answers finds a session that was ended
// (CWE-613). A client that is told to read from replicas sends them only what the
// server calls readonly.
func TestCommands_OnlyNonReadOnlyOnes(t *testing.T) {
	t.Parallel()
	s := open(t)
	reader := s.stores(t, s.dial(t, func(set *settings) { set.readOnly = true }))
	var sent []string
	for _, c := range calls(t, reader, reader, at) {
		c.prepare(t)
		w := &watch{}
		got, err := c.run(w.in(t.Context()), at)
		if err != nil || !c.good(got) {
			t.Errorf("%s = %v, %v", c.name, got, err)
		}
		sent = append(sent, w.names()...)
	}
	slices.Sort(sent)
	sent = slices.Compact(sent)
	for _, cmd := range sent {
		if !slices.Contains([]string{"evalsha", "eval", "del", "scan"}, cmd) {
			t.Errorf("the stores send %s", cmd)
		}
		if cmd == "scan" {
			continue // sent to the master that holds the sessions, by name
		}
		info, err := s.admin.Command(t.Context()).Result()
		if err != nil {
			t.Fatal(err)
		}
		if c := info[cmd]; c == nil || slices.Contains(c.Flags, "readonly") {
			t.Errorf("the server calls %s readonly, or does not know it", cmd)
		}
	}
}

// The three stores have no method that these tables leave out.
func TestRefusals_EveryMethodIsListed(t *testing.T) {
	t.Parallel()
	s := &stores{}
	called, refused := map[string]bool{}, map[string]bool{}
	for _, c := range calls(t, nil, s, at) {
		called[c.name] = true
	}
	for _, r := range refusals() {
		refused[r.name] = true
	}
	for _, v := range []any{s.flows, s.sessions, s.counts} {
		typ := reflect.TypeOf(v)
		for i := range typ.NumMethod() {
			method := typ.Elem().Name() + "." + typ.Method(i).Name
			if !called[method] {
				t.Errorf("%s is missing from calls", method)
			}
			if !refused[method] {
				t.Errorf("%s is missing from refusals", method)
			}
		}
	}
}

// Redis does not undo what a script wrote before it failed or refused, so a refusal
// writes nothing: no value, no type, no lifetime.
func TestRefusals_LeaveKeyspaceUnchanged(t *testing.T) {
	t.Parallel()
	open(t)
	for _, r := range refusals() {
		t.Run(r.name+"/"+r.why, func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			run := r.set(t, s)
			before := s.image(t)
			got, err := run(t.Context())
			switch {
			case r.want == errAny: //nolint:errorlint // the marker itself
				infrastructure(t, r.why, err)
			case r.want != nil:
				if !only(err, r.want) {
					t.Errorf("%v, want %v and no other sentinel", err, r.want)
				}
			case err != nil:
				t.Error(err)
			case !reflect.DeepEqual(got, r.got):
				t.Errorf("the answer %v, want %v", got, r.got)
			}
			if err != nil && !nothing(got) {
				t.Errorf("a value beside the error: %v", got)
			}
			s.unchanged(t, r.why, before)
		})
	}
}

// only reports whether err matches want and no other sentinel.
func only(err, want error) bool {
	for _, s := range sentinels {
		if matches(err, s) != (s == want) { //nolint:errorlint // the sentinel itself
			return false
		}
	}
	return true
}

// Every method that takes an instant refuses the zero one before it sends anything:
// every expired family is live against it (CWE-613).
func TestZeroInstant_Refused(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	timed := 0
	for _, c := range calls(t, s, s, at) {
		if !c.timed {
			continue
		}
		timed++
		w := &watch{}
		got, err := c.run(w.in(t.Context()), time.Time{})
		infrastructure(t, c.name, err)
		if !nothing(got) || len(w.names()) != 0 {
			t.Errorf("%s with a zero instant answered %v and sent %v", c.name, got, w.names())
		}
	}
	if timed != 15 {
		t.Errorf("%d methods take an instant, want 15", timed)
	}
}

// A subject or a family id that one store takes and another refuses is a session
// that the wrong revoke misses.
func TestSubject_UnstorableRefused(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	bad := map[string]string{
		"empty": "", "of 256 bytes": strings.Repeat("a", 256), "that is not UTF-8": "a\xff", "with a NUL": "a\x00",
	}
	for why, id := range bad {
		byID := map[string]func(ctx context.Context, subject, family string) (any, error){
			"Create": func(ctx context.Context, subject, family string) (any, error) {
				r, row := record(t, subject, at)
				r.Family, row.Family = family, family
				return nil, s.sessions.Create(ctx, r, row, at)
			},
			"Rekey": func(ctx context.Context, subject, family string) (any, error) {
				k := f.rekeying(t, 1, at, at)
				k.Subject, k.Family = subject, family
				return s.sessions.Rekey(ctx, k, at)
			},
			"Revoke": func(ctx context.Context, subject, family string) (any, error) {
				return s.sessions.Revoke(ctx, subject, family, at)
			},
		}
		bySubject := map[string]func(ctx context.Context, subject string) (any, error){
			"RevokeSubject": func(ctx context.Context, subject string) (any, error) {
				return s.sessions.RevokeSubject(ctx, subject, "", at)
			},
			"List":  func(ctx context.Context, subject string) (any, error) { return s.sessions.List(ctx, subject, at) },
			"Purge": func(ctx context.Context, subject string) (any, error) { return nil, s.sessions.Purge(ctx, subject, at) },
		}
		check := func(what string, run func(ctx context.Context) (any, error)) {
			w := &watch{}
			got, err := run(w.in(t.Context()))
			infrastructure(t, what, err)
			if !nothing(got) || len(w.names()) != 0 {
				t.Errorf("%s: the answer %v, sent %v", what, got, w.names())
			}
		}
		for method, run := range byID {
			check(method+" of a subject "+why, func(ctx context.Context) (any, error) { return run(ctx, id, f.rec.Family) })
			check(method+" of a family id "+why, func(ctx context.Context) (any, error) { return run(ctx, f.rec.Subject, id) })
		}
		for method, run := range bySubject {
			check(method+" of a subject "+why, func(ctx context.Context) (any, error) { return run(ctx, id) })
		}
	}
}

// Every other argument that no family can have is refused before anything is sent.
func TestArguments_UnstorableRefused(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	const huge = 1 << 63
	create := func(change func(r *session.Record, row *session.TokenRow)) func(context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			r, row := record(t, name(t, "sub-"), at)
			change(&r, &row)
			return nil, s.sessions.Create(ctx, r, row, at)
		}
	}
	rekey := func(change func(k *session.Rekey)) func(context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			k := f.rekeying(t, 1, at, at)
			change(&k)
			return s.sessions.Rekey(ctx, k, at)
		}
	}
	rotate := func(change func(r *session.Rotation)) func(context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			r := f.rotation(t, f.head(), 1, at)
			change(&r)
			return s.sessions.Rotate(ctx, r, at)
		}
	}
	for why, run := range map[string]func(context.Context) (any, error){
		"a flow without a kind": func(ctx context.Context) (any, error) {
			return nil, s.flows.Put(ctx, "id", store.Flow{ExpiresAt: at.Add(time.Hour)}, at)
		},
		"a flow without an expiry": func(ctx context.Context) (any, error) {
			return nil, s.flows.Put(ctx, "id", store.Flow{Kind: "k"}, at)
		},
		"a window of nothing": func(ctx context.Context) (any, error) { return s.counts.Hit(ctx, "k", 0, at) },
		"a window below a microsecond": func(ctx context.Context) (any, error) {
			return s.counts.Hit(ctx, "k", tick-1, at)
		},
		"a window that closed":                func(ctx context.Context) (any, error) { return s.counts.Hit(ctx, "k", -time.Hour, at) },
		"Create without a digest":             create(func(_ *session.Record, row *session.TokenRow) { row.Digest = nil }),
		"Create without an expiry":            create(func(r *session.Record, _ *session.TokenRow) { r.ExpiresAt = time.Time{} }),
		"Create without a sign-in instant":    create(func(r *session.Record, _ *session.TokenRow) { r.AuthTime = time.Time{} }),
		"Create of a generation above 2^63-1": create(func(r *session.Record, _ *session.TokenRow) { r.Generation = huge }),
		"Create of a revision above 2^63-1":   create(func(r *session.Record, _ *session.TokenRow) { r.AttrsRev = huge }),
		"Rekey without a digest":              rekey(func(k *session.Rekey) { k.Next.Digest = nil }),
		"Rekey without a cut":                 rekey(func(k *session.Rekey) { k.DropRotatedSince = time.Time{} }),
		"Rekey without a proof instant":       rekey(func(k *session.Rekey) { k.AuthTime = time.Time{} }),
		"Rekey of a generation above 2^63-1":  rekey(func(k *session.Rekey) { k.Generation = huge }),
		"Rotate without a next digest":        rotate(func(r *session.Rotation) { r.Next.Digest = nil }),
		"Rotate with a negative grace":        rotate(func(r *session.Rotation) { r.Grace = -1 }),
		"Rotate with a negative skew":         rotate(func(r *session.Rotation) { r.Skew = -1 }),
		"Rotate with a negative pending time": rotate(func(r *session.Rotation) { r.PendingFor = -1 }),
		"SetAttrs of a revision above 2^63-1": func(ctx context.Context) (any, error) {
			return s.sessions.SetAttrs(ctx, f.rec.Family, huge, nil, 1, at)
		},
	} {
		w := &watch{}
		got, err := run(w.in(t.Context()))
		infrastructure(t, why, err)
		if !nothing(got) || len(w.names()) != 0 {
			t.Errorf("%s: the answer %v, sent %v", why, got, w.names())
		}
	}
}

// A microsecond that a script loses moves an expiry, a window or a cut. Each instant
// here is written and compared by every script that takes one, a microsecond on
// either side.
func TestInstants_SurviveScripts(t *testing.T) {
	t.Parallel()
	open(t)
	instants := append(make([]time.Time, 0, 1_002), early, at)
	seed := uint64(time.Now().UnixNano())
	r := rand.New(rand.NewPCG(seed, 1))
	for range 1_000 {
		instants = append(instants, time.UnixMicro(early.UnixMicro()+r.Int64N(at.UnixMicro()-early.UnixMicro())).UTC())
	}
	const parts = 8
	for part := range parts {
		t.Run(fmt.Sprint(part), func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			for i := part; i < len(instants); i += parts {
				s.survives(t, instants[i])
				if t.Failed() {
					t.Fatalf("at %v, seed %d", instants[i], seed)
				}
			}
		})
	}
}

// survives checks the instant x with every script.
func (s *stores) survives(t *testing.T, x time.Time) {
	t.Helper()
	ctx, id, before := t.Context(), name(t, "x-"), x.Add(-tick)
	must := func(what string, ok bool, err error) {
		t.Helper()
		if !ok || err != nil {
			t.Errorf("%s: %v, %v", what, ok, err)
		}
	}
	not := func(what string, ok bool, err error) {
		t.Helper()
		if ok || err != nil {
			t.Errorf("%s: %v, %v, want false", what, ok, err)
		}
	}
	f := flow(t, x)
	must("put", true, s.flows.Put(ctx, id, f, before))
	must("put a microsecond before the expiry", only(s.flows.Put(ctx, id, f, before), store.ErrDuplicate), nil)
	_, err := s.flows.Take(ctx, id, f.Kind, x)
	must("take at the expiry", only(err, store.ErrNotFound), nil)
	got, err := s.flows.Take(ctx, id, f.Kind, before)
	must("take a microsecond before it", got.ExpiresAt.Equal(x), err)
	must("put at the expiry", true, s.flows.Put(ctx, id, flow(t, x.Add(tick)), x))

	c, err := s.counts.Hit(ctx, id, time.Hour, x.Add(-time.Hour))
	must("the close of a window", c.N == 1 && c.ResetAt.Equal(x), err)
	c, err = s.counts.Hit(ctx, id, time.Hour, before)
	must("a hit a microsecond before the close", c.N == 2 && c.ResetAt.Equal(x), err)
	c, err = s.counts.Peek(ctx, id, before)
	must("a peek a microsecond before the close", c.N == 2 && c.ResetAt.Equal(x), err)
	c, err = s.counts.Peek(ctx, id, x)
	must("a peek at the close", c.N == 0, err)
	c, err = s.counts.Hit(ctx, id, time.Hour, x)
	must("a hit at the close", c.N == 1 && c.ResetAt.Equal(x.Add(time.Hour)), err)

	// The family expires at x; it is activated at x - 1h, rotated and re-keyed after.
	start := x.Add(-time.Hour)
	rec, row := record(t, id, start)
	rec.ExpiresAt, rec.ActivateBy = x, start.Add(tick)
	must("create", true, s.sessions.Create(ctx, rec, row, start))
	a := session.Activation{Family: rec.Family, Digest: row.Digest, Fingerprint: "fp"}
	ok, err := s.sessions.Activate(ctx, a, start.Add(tick))
	not("a mint at its deadline", ok, err)
	ok, err = s.sessions.Activate(ctx, a, start)
	must("a mint a microsecond before it", ok, err)
	fam := &family{rec: rec, digests: digests{row.Digest}}
	turn := start.Add(time.Minute)
	s.rotate(t, fam, turn)
	rec, last, err := s.sessions.Lookup(ctx, fam.digests[:1])
	must("the instants read back", last.RotatedAt.Equal(turn) && last.CreatedAt.Equal(start) && rec.LastSeenAt.Equal(turn) && rec.ExpiresAt.Equal(x) && rec.AuthTime.Equal(start), err)
	n, err := s.sessions.EraseSuccessors(ctx, turn)
	must("erase at the rotation", n == 0, err)
	replay := fam.rotation(t, fam.digests[0], 1, turn)
	s.rotates(t, "a replay a microsecond before the window closes", replay, turn.Add(12*time.Second-tick), session.RotateReplayed)
	s.rotates(t, "a replay at the first instant of the window", replay, turn.Add(-7*time.Second), session.RotateReplayed)
	s.rotates(t, "a microsecond before it", replay, turn.Add(-7*time.Second-tick), session.RotateRefused)
	s.begin(t, fam, turn)
	s.rotates(t, "beside a rotation in flight", fam.rotation(t, fam.head(), 2, turn), turn.Add(5*time.Second-tick), session.RotateRetry)
	must("touch", true, s.sessions.Touch(ctx, rec.Family, turn.Add(tick)))
	must("the visit", s.get(t, rec.Family).LastSeenAt.Equal(turn.Add(tick)), nil)
	s.rekey(t, fam, turn, turn.Add(tick))
	_, _, err = s.sessions.Lookup(ctx, fam.digests[:1])
	must("a row rotated a microsecond before the cut", err == nil, err)
	s.rekey(t, fam, turn, turn)
	_, _, err = s.sessions.Lookup(ctx, fam.digests[:1])
	must("a row rotated at the cut", only(err, store.ErrNotFound), nil)
	families, err := s.sessions.List(ctx, id, before)
	must("list a microsecond before the expiry", len(families) == 1 && families[0].ExpiresAt.Equal(x), err)
	families, err = s.sessions.List(ctx, id, x)
	must("list at the expiry", len(families) == 0, err)
	ok, err = s.sessions.SetAttrs(ctx, rec.Family, 1, newSealed(t), 1, x)
	not("write attributes at the expiry", ok, err)
	ok, err = s.sessions.SetAttrs(ctx, rec.Family, 1, newSealed(t), 1, before)
	must("write them a microsecond before it", ok, err)
	ok, err = s.sessions.Revoke(ctx, id, rec.Family, before)
	must("revoke", ok && s.get(t, rec.Family).RevokedAt.Equal(before), err)
	s.pending(t, id, start)
	n, err = s.sessions.RevokeSubject(ctx, id, "", before)
	must("revoke the subject", n == 1, err)
}

// instant returns the server's own instant. A key that a call gives a lifetime expires
// between the instants before and after the call, and that lifetime later: no speed of
// the machine decides.
func (s *stores) instant(t testing.TB) time.Duration {
	t.Helper()
	v, err := s.admin.Time(t.Context()).Result()
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(v.UnixMilli()) * time.Millisecond
}

// A family key ends no earlier than its record, as every instance reads it whose clock
// agrees within a minute with that of the one that opened the session. No index key
// ends before the family key. A clock that is behind does no harm.
func TestLifetimes_NeverPrecedeTheRecord(t *testing.T) {
	t.Parallel()
	for _, now := range []time.Time{early, at} {
		for _, off := range []time.Duration{-time.Hour, -time.Minute, -tick, 0, tick, time.Minute - time.Second, time.Minute} {
			s := newStores(t)
			before := s.instant(t)
			f := s.lasting(t, s.sessions, "u", now.Add(off), 12*time.Hour)
			record := before + f.rec.ExpiresAt.Sub(now) // the end of the record by the server's clock
			s.rotate(t, f, now)
			s.rekey(t, f, now, now)
			fam := s.expiry(t, s.sessions.familyKey(f.rec.Family))
			if fam < record {
				t.Errorf("at %v, opened by a clock %v off: the family key ends %v before the record", now, off, record-fam)
			}
			if set := s.expiry(t, s.sessions.subjectKey("u")); set < fam {
				t.Errorf("at %v, opened by a clock %v off: the subject's set ends %v before the family key", now, off, fam-set)
			}
			for i, d := range f.digests {
				if index := s.expiry(t, s.sessions.indexKey(digestText(d))); index < fam {
					t.Errorf("at %v, opened by a clock %v off: the index key of token %d ends %v before the family key", now, off, i, fam-index)
				}
			}
		}
	}
}

// The bound of the promise above. A session that is opened by a clock ahead by more
// than a minute ends before its record says, by the excess: nobody is let in.
func TestCreate_ByAClockBeyondTheMarginEndsTheSessionEarly(t *testing.T) {
	t.Parallel()
	for _, excess := range []time.Duration{time.Second, time.Hour} {
		s := newStores(t)
		before := s.instant(t)
		f := s.lasting(t, s.sessions, "u", at.Add(time.Minute+excess), 12*time.Hour)
		after := s.instant(t)
		left := f.rec.ExpiresAt.Sub(at)
		fam := s.expiry(t, s.sessions.familyKey(f.rec.Family))
		if fam < before+left-excess || fam > after+left-excess {
			t.Errorf("%v beyond the minute: the family key ends %v to %v before the record, want %v", excess, before+left-fam, after+left-fam, excess)
		}
	}
}

// Of a flow and a count, the lifetime is what is left at the caller's instant, and a
// minute. Of a hold it is five seconds, whatever that instant.
func TestLifetimes_OfFlowsCountsAndHolds(t *testing.T) {
	t.Parallel()
	for _, now := range []time.Time{early, at} {
		s := newStores(t)
		check := func(key string, life time.Duration, call func()) {
			t.Helper()
			before := s.instant(t)
			call()
			after := s.instant(t)
			if got := s.expiry(t, key); got < before+life || got > after+life {
				t.Errorf("at %v: %s ends %v to %v after the call, want %v", now, strings.TrimPrefix(key, s.prefix), got-after, got-before, life)
			}
		}
		check(s.flows.flowKey("f"), time.Hour+time.Minute, func() {
			if err := s.flows.Put(t.Context(), "f", flow(t, now.Add(time.Hour)), now); err != nil {
				t.Fatal(err)
			}
		})
		check(s.counts.attemptKey("k"), time.Hour+time.Minute, func() {
			if _, err := s.counts.Hit(t.Context(), "k", time.Hour, now); err != nil {
				t.Fatal(err)
			}
		})
		s.active(t, "u", now)
		check(s.sessions.holdKey("u"), 5*time.Second, func() {
			w := &watch{before: map[int]func(redis.Cmder){1: func(redis.Cmder) { s.active(t, "u", now) }}}
			if n, err := s.sessions.RevokeSubject(w.in(t.Context()), "u", "", now); n != 2 || err != nil {
				t.Fatalf("RevokeSubject = %d, %v", n, err)
			}
		})
	}
}

// What a token that joins a family is given: the lifetime of a key that has one, and
// nothing for one that has none or is not there.
func TestLeft_IsWhatTheServerSays(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	key := s.sessions.familyKey("f")
	ask := func() any {
		t.Helper()
		return s.eval(t, luaLeft+" return left(KEYS[1]) or 'none'", []string{key})
	}
	if got := ask(); got != "none" {
		t.Errorf("no key: %v", got)
	}
	s.eval(t, `return redis.call('HSET', KEYS[1], 'f', 'v')`, []string{key})
	if got := ask(); got != "none" {
		t.Errorf("a key without a lifetime: %v", got)
	}
	// A long one, 115 days, in plain digits.
	v := s.eval(t, luaLeft+" redis.call('PEXPIRE', KEYS[1], '10000000000') return left(KEYS[1])", []string{key})
	text, ok := v.(string)
	if n, err := strconv.ParseInt(text, 10, 64); !ok || err != nil || n < 1 || n > 10_000_000_000 {
		t.Errorf("a key with a lifetime: %v", v)
	}
}

// A key in its last millisecond answers PTTL 0, and the server refuses SET with PX 0:
// a script that took 0 for a lifetime would write the fields of the family and then
// fail. No test can hold a key there, so the call is answered by the test.
func TestLeft_NothingIsLeftOfAKeyInItsLastMillisecond(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	got := s.eval(t, "local redis = {call = function() return 0 end}"+luaLeft+" return left(KEYS[1]) or 'none'",
		[]string{s.sessions.familyKey("f")})
	if got != "none" {
		t.Errorf("a key with no millisecond left: %v", got)
	}
}

// The set of a subject takes what the server says the new family has left, and not what
// the caller asked for. Create has just set that lifetime, so on a real server the two are
// the same: the calls are answered by the test, which says two hours where one was asked.
func TestCreate_TheSetTakesWhatTheServerSaysTheFamilyHasLeft(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	hour, extra := time.Hour.Milliseconds(), int64(5)
	got := s.eval(t, `
local given
local redis = {call = function(command, key, value)
  if command == 'PTTL' then return key == KEYS[1] and 7200000 or -1 end
  if command == 'PEXPIRE' and key == KEYS[3] then given = value end
  return 0
end}
local function create() `+createScript.body+` end
return {create(), given}`,
		[]string{s.sessions.familyKey("f"), s.sessions.indexKey("d"), s.sessions.subjectKey("u"), s.sessions.purgedKey("u"), s.sessions.holdKey("u")},
		0, 0, hour, "f", extra, 0, "field", "value")
	if want := []any{"ok", strconv.FormatInt(2*hour+extra, 10)}; !reflect.DeepEqual(got, want) {
		t.Errorf("Create gives the set %v, want %v", got, want)
	}
}

// A key of another type, left by something else on the server, stops a script before
// its first write.
func TestWrongType_FailsBeforeTheFirstWrite(t *testing.T) {
	t.Parallel()
	open(t)
	// A script that only asks whether a key is there refuses for it, whatever its type.
	// One that replaces or removes a key needs no type, and a revoke that met no new
	// family neither reads nor writes the hold.
	replaced := map[string]bool{
		"SessionStore.RevokeSubject revokeSubject key 1": true,
		"SessionStore.Purge purgeBegin key 1":            true, "SessionStore.Purge purgeEnd key 0": true, "SessionStore.Purge purgeEnd key 2": true,
		"SessionStore.Purge purgeEnd key 3": true,
	}
	for _, c := range calls(t, nil, &stores{}, at) {
		for _, sc := range c.writes {
			for i := 0; ; i++ {
				s := newStores(t)
				again := calls(t, s, s, at)
				own := again[slices.IndexFunc(again, func(o call) bool { return o.name == c.name })]
				own.prepare(t)
				var before image
				seen, count := false, 0
				w := &watch{each: func(_ int, cmd redis.Cmder) {
					if scriptOf(cmd) != sc || seen {
						return
					}
					seen = true
					all := keysOf(cmd)
					if count = len(all); i < count {
						s.eval(t, `redis.call('DEL', KEYS[1]) return redis.call('XADD', KEYS[1], '*', 'f', 'v')`, all[i:i+1])
						before = s.image(t)
					}
				}}
				got, err := own.run(w.in(t.Context()), at)
				if !seen {
					t.Fatalf("%s never sent %s", c.name, sc.name)
				}
				if i >= count {
					break
				}
				what := fmt.Sprintf("%s %s key %d", c.name, sc.name, i)
				if replaced[what] {
					if err != nil {
						t.Errorf("%s: %v, want the call to succeed", what, err)
					}
					continue
				}
				if err == nil || !nothing(got) {
					t.Errorf("%s: %v, %v, want an error", what, got, err)
				}
				s.unchanged(t, what, before)
			}
		}
	}
}

// A key of another type in the place of the hold shuts out every sign-in, as the hold
// does. The revoke that needs a hold replaces it by one that ends.
func TestRevokeSubject_ReplacesAHoldOfAnotherType(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	s.active(t, subject, at)
	key := s.sessions.holdKey(subject)
	s.eval(t, `return redis.call('SADD', KEYS[1], 'x')`, []string{key})
	r, row := record(t, subject, at)
	infrastructure(t, "Create", s.sessions.Create(t.Context(), r, row, at))
	w := between(1, func() { s.member(t, subject, at) }) // written past Create
	if n, err := s.sessions.RevokeSubject(w.in(t.Context()), subject, "", at); n != 2 || err != nil {
		t.Errorf("RevokeSubject = %d, %v, want 2", n, err)
	}
	if left := s.ttl(t, key); left == -1 || left > holdFor.Milliseconds() {
		t.Errorf("the hold ends in %d ms", left)
	}
}
