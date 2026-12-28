package sqltest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// A list of calls is played on SQLite, on PostgreSQL and on the memory store that the
// other tests of the library use, and all of them must answer alike. A call that is not
// common to the three, because the memory store holds texts that a database cannot, is
// made on the two databases alone, which must refuse it alike and change nothing.

// call is one call in an input: what it is, and indices into the few values below.
type call struct{ op, subject, family, digest, at, x, y, z byte }

const callBytes, mostCalls = 8, 40

func encoded(calls []call) []byte {
	out := make([]byte, 0, callBytes*len(calls))
	for _, c := range calls {
		out = append(out, c.op, c.subject, c.family, c.digest, c.at, c.x, c.y, c.z)
	}
	return out
}

func decoded(input []byte) []call {
	var calls []call
	for len(input) >= callBytes && len(calls) < mostCalls {
		b := input[:callBytes]
		calls = append(calls, call{b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]})
		input = input[callBytes:]
	}
	return calls
}

func pick[T any](list []T, i byte) T { return list[int(i)%len(list)] }

// The values that calls name. Subjects and families differ in the case of a letter and in
// a space, and the last ones no store takes.
var (
	agreeSubjects = []string{"s", "S", "s ", "t", "", "a\xff", "a\x00b"}
	agreeFamilies = []string{"f", "F", "g", "h", "", "a\xff", "a\x00b"}
	agreeTexts    = []string{"", "a", "A", "é", "\xff", "a\x00"}
	agreeOffsets  = []time.Duration{
		0, time.Microsecond, -time.Microsecond, 5 * time.Second, 7 * time.Second, 12 * time.Second, -7 * time.Second, time.Minute, time.Hour, -time.Hour, 2 * time.Hour,
	}
)

// zeroAt is the index of the zero instant, behind the others.
var zeroAt = byte(len(agreeOffsets))

func agreeAt(i byte) time.Time {
	if i %= zeroAt + 1; i == zeroAt {
		return time.Time{}
	}
	return t0.Add(agreeOffsets[i])
}

func storable(texts ...string) bool {
	for _, s := range texts {
		if !utf8.ValidString(s) || strings.Contains(s, "\x00") {
			return false
		}
	}
	return true
}

func storableID(id string) bool { return id != "" && len(id) <= 255 && storable(id) }

// reply is what a store answered: which error, never its text, and the results.
type reply struct {
	class   string
	results []any
}

func replied(err error, results ...any) reply {
	r := reply{class: "answer", results: results}
	switch {
	case errors.Is(err, store.ErrNotFound):
		r.class = "not found"
	case errors.Is(err, store.ErrDuplicate):
		r.class = "duplicate"
	case errors.Is(err, session.ErrPurged):
		r.class = "purged"
	case err != nil:
		r.class = "error"
	}
	return r
}

// differs says where two replies differ, "" for nowhere.
func (r reply) differs(other reply) string {
	if r.class != other.class {
		return r.class + " and " + other.class
	}
	for i := range r.results {
		if at := roundtrip.Diff(r.results[i], other.results[i]); at != "" {
			return fmt.Sprintf("result %d, %s: %+v and %+v", i, at, r.results[i], other.results[i])
		}
	}
	return ""
}

// allSessions is a session store with every capability.
type allSessions interface {
	session.RotatingStore
	session.Toucher
	session.Lister
	session.Purger
	session.AttrsWriter
}

// sessionPlay knows what an input has made so far. Every new digest is a new one.
type sessionPlay struct {
	digests []keyring.Digest // the ones that a call was to store
	owners  []string         // the family of each
	held    func(d keyring.Digest) (family string)
	at      func(d keyring.Digest) (generation uint64) // 0 for a digest that no row holds
}

func (p *sessionPlay) made(family string) keyring.Digest {
	d := keyring.Digest(fmt.Sprintf("digest-%03d", len(p.digests)))
	p.digests, p.owners = append(p.digests, d), append(p.owners, family)
	return d
}

func (p *sessionPlay) presented(i byte) keyring.Digest {
	if n := len(p.digests); int(i) < n {
		return p.digests[i]
	}
	return keyring.Digest("nobody's")
}

// Whom a call is made on, and what is required.
type audience int

const (
	everybody audience = iota // the three answer alike
	databases                 // the two refuse it alike, and change nothing
	neverTrue                 // as databases, and the answer may be a false
)

// session makes the call that c names. It knows no store: whom to ask follows from the
// arguments alone, but for a digest that another family holds.
func (p *sessionPlay) session(c call) (name string, asked audience, on func(ctx context.Context, s allSessions) reply) {
	subject, family, at := pick(agreeSubjects, c.subject), pick(agreeFamilies, c.family), agreeAt(c.at)
	stamp := pick(agreeTexts, c.y)
	common := func(ok bool) audience {
		if ok {
			return everybody
		}
		return databases
	}
	grace := pick([]time.Duration{10 * time.Second, 0}, c.y)
	switch c.op % 13 {
	case 0:
		r := session.Record{
			Family: family, Subject: subject, State: session.StatePending, Generation: 1, Methods: []amr.Method{"pwd", amr.Method(stamp)}, Fingerprint: "stamp",
			Proofs: []amr.Proof{{Kind: amr.InputKind(c.z), ID: []byte{c.z}}}, FederatedStandIn: c.z%2 == 1, AuthTime: t0.Add(-time.Hour), CreatedAt: t0,
			ActivateBy: t0.Add(pick(agreeOffsets, c.x)), LastSeenAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Attrs: keyring.Sealed{c.z}, AttrsVersion: uint16(c.z), AttrsRev: 1,
		}
		row := session.TokenRow{Digest: p.made(family), Family: family, Generation: 1, State: session.TokenPending, CreatedAt: t0}
		return "Create", common(storableID(family) && utf8.ValidString(stamp)), func(ctx context.Context, s allSessions) reply { return replied(s.Create(ctx, r, row, at)) }
	case 1:
		a := session.Activation{Family: family, Digest: p.presented(c.digest), Fingerprint: amr.Fingerprint(stamp)}
		return "Activate", common(storable(stamp)), func(ctx context.Context, s allSessions) reply {
			ok, err := s.Activate(ctx, a, at)
			return replied(err, ok)
		}
	case 2:
		return "Get", everybody, func(ctx context.Context, s allSessions) reply { r, err := s.Get(ctx, family); return replied(err, r) }
	case 3:
		digests := []keyring.Digest{keyring.Digest("another"), p.presented(c.digest)}
		if c.x == 1 {
			digests = nil
		}
		return "Lookup", everybody, func(ctx context.Context, s allSessions) reply {
			r, row, err := s.Lookup(ctx, digests)
			return replied(err, r, row)
		}
	case 4:
		k := session.Rekey{
			Family: family, Subject: subject, Generation: uint64(c.x % 5), Methods: []amr.Method{amr.Method(stamp)}, Fingerprint: "again", AuthTime: t0,
			DropRotatedSince: t0.Add(pick(agreeOffsets, c.digest)), Next: session.TokenRow{Family: family, Generation: uint64(c.x%5) + 1, State: session.TokenCurrent, CreatedAt: t0},
		}
		asked = common(storableID(family) && utf8.ValidString(stamp))
		if d := p.presented(c.z); p.held(d) != "" && p.held(d) != family {
			k.Next.Digest = d
			if asked == everybody {
				asked = neverTrue
			}
		} else {
			k.Next.Digest = p.made(family)
		}
		return "Rekey", asked, func(ctx context.Context, s allSessions) reply {
			ok, err := s.Rekey(ctx, k, at)
			return replied(err, ok)
		}
	case 5:
		return "Revoke", common(storableID(family)), func(ctx context.Context, s allSessions) reply {
			ok, err := s.Revoke(ctx, subject, family, at)
			return replied(err, ok)
		}
	case 6:
		return "RevokeSubject", common(family == "" || storableID(family)), func(ctx context.Context, s allSessions) reply {
			n, err := s.RevokeSubject(ctx, subject, family, at)
			return replied(err, n)
		}
	case 7:
		r := session.Rotation{
			Family: family, Presented: p.presented(c.digest), Grace: grace, Skew: 2 * time.Second, PendingFor: 5 * time.Second, Successor: keyring.Sealed{1, c.z},
			Next: session.TokenRow{Digest: p.made(family), Family: family, Generation: p.at(p.presented(c.digest)) + 1, State: session.TokenPending, CreatedAt: t0.Add(pick(agreeOffsets, c.z))},
		}
		return "Rotate", everybody, func(ctx context.Context, s allSessions) reply {
			got, err := s.Rotate(ctx, r, at)
			return replied(err, got)
		}
	case 8:
		return "EraseSuccessors", everybody, func(ctx context.Context, s allSessions) reply {
			n, err := s.EraseSuccessors(ctx, at)
			return replied(err, n)
		}
	case 9:
		return "Touch", everybody, func(ctx context.Context, s allSessions) reply { return replied(s.Touch(ctx, family, at)) }
	case 10:
		return "List", everybody, func(ctx context.Context, s allSessions) reply {
			list, err := s.List(ctx, subject, at)
			byID(list, func(r session.Record) string { return r.Family }) // of one instant, in no order that is promised
			return replied(err, list)
		}
	case 11:
		return "Purge", everybody, func(ctx context.Context, s allSessions) reply { return replied(s.Purge(ctx, subject, at)) }
	default:
		sealed := keyring.Sealed{c.z}
		if c.y == 1 {
			sealed = nil
		}
		return "SetAttrs", everybody, func(ctx context.Context, s allSessions) reply {
			ok, err := s.SetAttrs(ctx, family, uint64(c.x%4), sealed, uint16(c.z), at)
			return replied(err, ok)
		}
	}
}

// byID sorts a list whose order is not compared.
func byID[T any](list []T, id func(v T) string) {
	for i := range list {
		for j := i; j > 0 && id(list[j]) < id(list[j-1]); j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// stage is the two databases, emptied for each input, and what they did last.
type stage struct {
	pools  []*pool
	stores []stores
}

func newStage(tb testing.TB) *stage {
	tb.Helper()
	g := &stage{pools: []*pool{onSQLite.migrated(tb, options{}), onPostgres.migrated(tb, options{})}}
	for _, p := range g.pools {
		g.stores = append(g.stores, newStores(tb, p.handle(tb)))
	}
	return g
}

func (g *stage) empty(t *testing.T) {
	t.Helper()
	for _, p := range g.pools {
		for _, table := range storeTables {
			mustExec(t, p, "DELETE FROM "+table)
		}
		p.w.forget()
	}
}

// play makes one call on whom it is for, and fails when they differ. It returns the
// answer.
func (g *stage) play(t *testing.T, what string, asked audience, on func(i int) reply) reply {
	t.Helper()
	var was []string
	if asked != everybody {
		for _, p := range g.pools {
			was = append(was, p.snapshot(t))
		}
	}
	first, second := on(0), on(1)
	if at := first.differs(second); at != "" {
		t.Fatalf("%s: sqlite and postgres differ: %s", what, at)
	}
	if asked == everybody {
		if at := first.differs(on(2)); at != "" {
			t.Fatalf("%s: the databases and the memory store differ: %s", what, at)
		}
		return first
	}
	applied := len(first.results) > 0 && first.results[0] == true
	if asked == databases && first.class != "error" && first.class != "answer" || applied {
		t.Fatalf("%s: a call that no database can hold = %+v, want an error of its own, or a false", what, first)
	}
	for i, p := range g.pools {
		p.requireUnchanged(t, what, was[i])
	}
	return first
}

func (g *stage) sessions(t *testing.T, calls []call) (last reply) {
	t.Helper()
	g.empty(t)
	ctx := t.Context()
	all := []allSessions{g.stores[0].sessions, g.stores[1].sessions, sessiontest.NewMemoryStore()}
	p := &sessionPlay{held: func(d keyring.Digest) string {
		_, row, err := all[0].Lookup(ctx, []keyring.Digest{d})
		if err != nil {
			return ""
		}
		return row.Family
	}}
	p.at = func(d keyring.Digest) uint64 {
		_, row, err := all[0].Lookup(ctx, []keyring.Digest{d})
		if err != nil {
			return 0
		}
		return row.Generation
	}
	for i, c := range calls {
		name, asked, on := p.session(c)
		last = g.play(t, fmt.Sprintf("call %d, %s %+v", i, name, c), asked, func(at int) reply { return on(ctx, all[at]) })
	}
	// What is stored is compared too, and not only what was answered.
	for _, family := range agreeFamilies {
		g.play(t, "Get at the end", everybody, func(at int) reply { r, err := all[at].Get(ctx, family); return replied(err, r) })
	}
	for _, d := range p.digests {
		g.play(t, "Lookup at the end", everybody, func(at int) reply {
			r, row, err := all[at].Lookup(ctx, []keyring.Digest{d})
			return replied(err, r, row)
		})
	}
	return last
}

// sessionSeeds are lists that reach what they are named for, with the last answer. A
// random list seldom rotates twice, so they are what the comparison rests on.
func sessionSeeds() map[string]struct {
	calls []call
	want  reply
} {
	const (
		creating, activating, getting, looking, rekeying, revoking, revokingAll, rotating = 0, 1, 2, 3, 4, 5, 6, 7
		erasing, touching, listing, purging, writing                                      = 8, 9, 10, 11, 12
	)
	type seed = struct {
		calls []call
		want  reply
	}
	const soon, inside, late, minute, hour = 3, 4, 5, 7, 8 // offsets: 5s, 7s, 12s, 1m, 1h
	// The digests are numbered as they are made: 0 by Create, and one by each Rotate.
	mint := []call{{op: creating, x: hour}, {op: activating, digest: 0}}
	then := func(base []call, more ...call) []call { return append(append([]call{}, base...), more...) }
	rotate := call{op: rotating, digest: 0, x: 1}
	once := then(mint, rotate, call{op: activating, digest: 1, y: 1})
	twice := then(once, call{op: rotating, digest: 1, x: 2}, call{op: activating, digest: 2, y: 1})
	outcome := func(o session.RotateOutcome) reply { return replied(nil, session.RotateResult{Outcome: o}) }
	refused := func(c call) reply { _ = c; return reply{class: "error", results: nil} }
	seeds := map[string]seed{
		"rotated":                    {then(mint, rotate), outcome(session.RotateRotated)},
		"retry":                      {then(mint, rotate, rotate), outcome(session.RotateRetry)},
		"a pending token":            {then(mint, rotate, call{op: rotating, digest: 1, x: 2}), outcome(session.RotateRefused)},
		"an abandoned rotation":      {then(mint, rotate, call{op: rotating, digest: 0, x: 1, at: soon}), outcome(session.RotateRotated)},
		"replayed":                   {then(once, call{op: rotating, digest: 0, x: 1, at: inside}), replied(nil, session.RotateResult{Outcome: session.RotateReplayed, Successor: keyring.Sealed{1, 0}, SuccessorDigest: keyring.Digest("digest-001"), Generation: 2})},
		"past the window":            {then(once, call{op: rotating, digest: 0, x: 1, at: late}), outcome(session.RotateReuseDetected)},
		"no grace":                   {then(once, call{op: rotating, digest: 0, x: 1, y: 1}), outcome(session.RotateReuseDetected)},
		"an older token":             {then(twice, call{op: rotating, digest: 0, x: 1}), outcome(session.RotateReuseDetected)},
		"an early clock":             {then(once, call{op: rotating, digest: 0, x: 1, at: 9}), outcome(session.RotateRefused)},
		"an erased successor":        {then(once, call{op: erasing, at: 1}, call{op: rotating, digest: 0, x: 1}), outcome(session.RotateRefused)},
		"an unknown token":           {then(mint, call{op: rotating, digest: 99}), outcome(session.RotateUnknown)},
		"an ended family":            {then(mint, call{op: revoking}, rotate), outcome(session.RotateRefused)},
		"erased, one":                {then(twice, call{op: erasing, at: 1}), replied(nil, 1)}, // the activation took the older one
		"erased, none":               {then(twice, call{op: erasing, at: 0}), replied(nil, 0)},
		"a purge before a create":    {then(mint, call{op: purging}, call{op: creating, family: 2, x: hour}), replied(session.ErrPurged)},
		"another spelling is purged": {then(mint, call{op: purging, subject: 1}, call{op: creating, family: 2, x: hour}), replied(nil)},
		"a held family":              {then(mint, call{op: creating, x: hour}), replied(store.ErrDuplicate)},
		"a re-key":                   {then(once, call{op: rekeying, x: 2, z: 99}), replied(nil, true)},
		"a re-key of a stale head":   {then(once, call{op: rekeying, x: 1, z: 99}), replied(nil, false)},
		"a re-key to a held digest":  {then(once, call{op: creating, family: 2, x: hour}, call{op: rekeying, x: 2, z: 2}), replied(store.ErrDuplicate, false)},
		"all but one":                {then(mint, call{op: creating, family: 2, x: hour}, call{op: revokingAll, family: 0}), replied(nil, 1)},
		"a visit":                    {then(mint, call{op: touching, at: minute}, call{op: looking, digest: 99}), replied(store.ErrNotFound, session.Record{}, session.TokenRow{})},
		"a list":                     {then(mint, call{op: listing, at: hour}), replied(nil, []session.Record(nil))},
		"attributes":                 {then(mint, call{op: writing, x: 1, z: 7}), replied(nil, true)},
		"attributes, stale":          {then(mint, call{op: writing, x: 2, z: 7}), replied(nil, false)},
		"an unknown family":          {[]call{{op: getting, family: 6}}, replied(store.ErrNotFound, session.Record{})},
		"a zero instant":             {then(mint, call{op: revoking, at: zeroAt}), refused(call{})},
	}
	// One text that PostgreSQL cannot hold, in each place that takes one, in a call that
	// is right otherwise.
	seeds["not storable: the family of a re-key"] = seed{then(mint, rotate, call{op: rekeying, family: 6, x: 1, z: 99}), replied(nil, false)}
	seeds["not storable: the family of a revoke"] = seed{then(mint, rotate, call{op: revoking, family: 6}), replied(nil, false)}
	for name, c := range map[string]call{
		"a family":                   {op: creating, family: 6, x: hour},
		"a family that is not UTF-8": {op: creating, family: 5, x: hour},
		"no family":                  {op: creating, family: 4, x: hour},
		"a subject":                  {op: creating, subject: 6, family: 2, x: hour},
		"a subject, not UTF-8":       {op: creating, subject: 5, family: 2, x: hour},
		"a method":                   {op: creating, family: 2, x: hour, y: 4},
		"a stamp":                    {op: activating, digest: 1, y: 5},
		"a stamp, not UTF-8":         {op: activating, digest: 1, y: 4},
		"the subject of a re-key":    {op: rekeying, subject: 6, x: 1, z: 99},
		"the method of a re-key":     {op: rekeying, x: 1, y: 4, z: 99},
		"the subject of a revoke":    {op: revoking, subject: 5},
		"a family to keep":           {op: revokingAll, family: 6},
		"a subject to list":          {op: listing, subject: 6},
		"a subject to purge":         {op: purging, subject: 5},
	} {
		seeds["not storable: "+name] = seed{then(mint, rotate, c), refused(c)}
	}
	return seeds
}

func FuzzSessionsAgree(f *testing.F) {
	for _, s := range sessionSeeds() {
		f.Add(encoded(s.calls))
	}
	g := newStage(f)
	f.Fuzz(func(t *testing.T, input []byte) { g.sessions(t, decoded(input)) })
}

// challengePlay knows what an input has made so far.
type challengePlay struct {
	records  []challenge.Record // as they were given to Create; the token is the last one
	digests  []keyring.Digest
	receipts []challenge.Receipt
}

func (p *challengePlay) digest() keyring.Digest {
	d := keyring.Digest(fmt.Sprintf("digest-%03d", len(p.digests)))
	p.digests = append(p.digests, d)
	return d
}

func (p *challengePlay) presented(i byte) keyring.Digest {
	if int(i) < len(p.digests) {
		return p.digests[i]
	}
	return keyring.Digest("nobody's")
}

func (p *challengePlay) record(i byte) challenge.Record {
	if int(i) < len(p.records) {
		return p.records[i]
	}
	return challenge.Record{ID: "nobody's", Subject: "s"}
}

// charges returns up to three charges of counters that x and y name. A limit below 1 is
// the databases' to refuse.
func (p *challengePlay) charges(c call) (list []challenge.Charge, held bool) {
	held = true
	for i := range c.x % 4 {
		counter := challenge.Counter{Subject: pick(agreeSubjects, c.subject), Class: challenge.StepUp, Session: pick(agreeTexts, c.y+i)}
		limit := int(c.z%5) - 1 + int(i)
		held = held && limit >= 1 && storable(counter.Session)
		list = append(list, challenge.Charge{Counter: counter, Limit: limit, Window: pick([]time.Duration{time.Minute, time.Hour}, i)})
	}
	return list, held
}

// refunds returns the last receipts, as many as n names, and one that is older.
func (p *challengePlay) refunds(n byte) []challenge.Receipt {
	at := max(0, len(p.receipts)-int(n%4))
	return append([]challenge.Receipt{}, p.receipts[at:]...)
}

// Whom an Advance names instead of the one who has the challenge.
const (
	ofAnotherSubject = 1
	ofAnotherSession = 2
)

func (p *challengePlay) challenge(c call) (name string, asked audience, on func(ctx context.Context, s challenge.Store) reply) {
	at, note := agreeAt(c.at), pick(agreeTexts, c.y)
	common := func(ok bool) audience {
		if ok {
			return everybody
		}
		return databases
	}
	switch c.op % 8 {
	case 0:
		r := challenge.Record{
			ID: fmt.Sprintf("challenge-%03d", len(p.records)), Token: p.digest(), Subject: pick(agreeSubjects, c.subject), Class: challenge.Class(c.family%4 + 1),
			Session: pick(agreeTexts, c.x), Methods: []amr.Method{"pwd"}, Proofs: []amr.Proof{{Kind: amr.InputKind(c.z), ID: []byte{c.z}}}, Attempts: int(c.z % 3),
			CreatedAt: t0, ExpiresAt: t0.Add(time.Minute), HardExpiresAt: t0.Add(time.Hour),
		}
		switch c.digest % 5 { // the text goes to one place
		case 0:
			r.Action = note
		case 1:
			r.Stage = note
		case 2:
			r.Since = amr.Fingerprint(note)
		case 3:
			r.Methods = append(r.Methods, amr.Method(note))
		case 4:
			r.Facts = []byte(note)
		}
		p.records = append(p.records, r)
		ok := storable(r.Session, r.Action, r.Stage, string(r.Since)) && utf8.ValidString(string(r.Methods[len(r.Methods)-1]))
		return "Create", common(ok), func(ctx context.Context, s challenge.Store) reply { return replied(s.Create(ctx, r, at)) }
	case 1:
		digests := []keyring.Digest{keyring.Digest("another"), p.presented(c.digest)}
		if c.x == 1 {
			digests = nil
		}
		return "Find", everybody, func(ctx context.Context, s challenge.Store) reply {
			r, err := s.Find(ctx, digests, at)
			return replied(err, r)
		}
	case 2:
		charges, ok := p.charges(c)
		req := challenge.SpendRequest{ID: p.record(c.family).ID, Token: p.presented(c.digest), PerChallenge: 3, Charges: charges}
		return "Spend", common(ok), func(ctx context.Context, s challenge.Store) reply {
			got, err := s.Spend(ctx, req, at)
			return replied(err, got)
		}
	case 3:
		r := p.record(c.family)
		a := challenge.Advance{
			ID: r.ID, Subject: r.Subject, Session: r.Session, Class: challenge.Class(c.x%4 + 1), Token: p.presented(c.digest), Next: p.digest(), Stage: note,
			ExpiresAt: t0.Add(pick([]time.Duration{time.Minute, time.Hour, time.Hour + time.Microsecond}, c.z)), ResetAttempts: c.z > 100, Refund: p.refunds(c.subject),
		}
		switch c.subject >> 2 % 4 { // the lowest two bits are the receipts
		case ofAnotherSubject:
			a.Subject = pick(agreeSubjects, c.subject>>4)
		case ofAnotherSession:
			a.Session = pick(agreeTexts, c.subject>>4)
		}
		return "Advance", common(storable(note, a.Session)), func(ctx context.Context, s challenge.Store) reply {
			ok, err := s.Advance(ctx, a, at)
			return replied(err, ok)
		}
	case 4:
		id, d, receipts := p.record(c.family).ID, p.presented(c.digest), p.refunds(c.subject)
		return "Consume", everybody, func(ctx context.Context, s challenge.Store) reply {
			ok, err := s.Consume(ctx, id, d, receipts, at)
			return replied(err, ok)
		}
	case 5:
		charges, ok := p.charges(c)
		return "Charge", common(ok), func(ctx context.Context, s challenge.Store) reply {
			got, err := s.Charge(ctx, charges, at)
			return replied(err, got)
		}
	case 6:
		receipts := p.refunds(c.subject)
		if c.z == 1 && len(receipts) > 0 {
			receipts[0].Counter.Session = note
		}
		ok := len(receipts) == 0 || storable(receipts[0].Counter.Session)
		return "Refund", common(ok), func(ctx context.Context, s challenge.Store) reply { return replied(s.Refund(ctx, receipts, at)) }
	default:
		subject := pick(agreeSubjects, c.subject)
		return "Discard", everybody, func(ctx context.Context, s challenge.Store) reply { return replied(s.Discard(ctx, subject, at)) }
	}
}

func (g *stage) challenges(t *testing.T, calls []call) (last reply) {
	t.Helper()
	g.empty(t)
	ctx, p := t.Context(), &challengePlay{}
	all := []challenge.Store{g.stores[0].challenges, g.stores[1].challenges, challengetest.NewMemoryStore()}
	counters := map[challenge.Counter]bool{}
	for i, c := range calls {
		name, asked, on := p.challenge(c)
		last = g.play(t, fmt.Sprintf("call %d, %s %+v", i, name, c), asked, func(at int) reply { return on(ctx, all[at]) })
		if len(last.results) > 0 {
			if got, ok := last.results[0].(challenge.SpendResult); ok {
				p.receipts = append(p.receipts, got.Receipts...)
				for _, r := range got.Receipts {
					counters[r.Counter] = true
				}
			}
		}
	}
	for _, d := range p.digests {
		g.play(t, "Find at the end", everybody, func(at int) reply {
			r, err := all[at].Find(ctx, []keyring.Digest{d}, longAgo)
			return replied(err, r)
		})
	}
	// A limit that rises until an attempt is taken tells the count.
	for counter := range counters {
		for limit := 1; ; limit++ {
			got := g.play(t, fmt.Sprintf("the count of %+v at the end", counter), everybody, func(at int) reply {
				res, err := all[at].Charge(ctx, []challenge.Charge{{Counter: counter, Limit: limit, Window: time.Hour}}, t0)
				return replied(err, res)
			})
			if got.results[0].(challenge.SpendResult).Outcome == challenge.OutcomeSpent { //nolint:errcheck // what the call above answers
				break
			}
		}
	}
	return last
}

func challengeSeeds() map[string]struct {
	calls []call
	want  reply
} {
	const creating, finding, spending, moving, ending, charging, refunding, discarding = 0, 1, 2, 3, 4, 5, 6, 7
	type seed = struct {
		calls []call
		want  reply
	}
	const minute, hour, limitOne, limitTwo = 7, 8, 2, 3
	then := func(base []call, more ...call) []call { return append(append([]call{}, base...), more...) }
	open := []call{{op: creating}} // the challenge 0 with the digest 0, a sign-in of "s"
	counter := challenge.Counter{Subject: "s", Class: challenge.StepUp}
	ends := t0.Add(time.Minute)
	taken := []challenge.Receipt{{Counter: counter, WindowEnds: ends}}
	charge := call{op: charging, x: 1, z: limitOne}
	refused := reply{class: "error"}
	seeds := map[string]seed{
		"spent": {then(open, call{op: spending, x: 1, z: limitOne}), replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: taken, Record: challenge.Record{
			ID: "challenge-000", Token: keyring.Digest("digest-000"), Subject: "s", Class: challenge.SignIn, Methods: []amr.Method{"pwd"}, Proofs: []amr.Proof{{ID: []byte{0}}}, Attempts: 1,
			CreatedAt: t0, ExpiresAt: ends, HardExpiresAt: t0.Add(time.Hour),
		}})},
		"exhausted":                 {then(open, call{op: spending}, call{op: spending}, call{op: spending}, call{op: spending}), replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeExhausted})},
		"locked":                    {then(open, charge, call{op: spending, x: 1, z: limitOne}), replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: ends})},
		"refused":                   {then(open, call{op: spending, at: minute}), replied(nil, challenge.SpendResult{})},
		"a stale digest":            {then(open, call{op: moving, x: 3}, call{op: spending}), replied(nil, challenge.SpendResult{})},
		"charged":                   {[]call{charge}, replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: taken})},
		"charged, locked":           {[]call{charge, charge}, replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: ends})},
		"charged, a new window":     {[]call{charge, {op: charging, x: 1, z: limitOne, at: minute}}, replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: []challenge.Receipt{{Counter: counter, WindowEnds: ends.Add(time.Minute)}}})},
		"charged, given back":       {[]call{charge, {op: refunding, subject: 1}, charge}, replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: taken})},
		"of three, one is full":     {[]call{charge, {op: charging, x: 3, z: limitOne}}, replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: ends})},
		"a held slot":               {then(open, call{op: creating, family: 3}, call{op: moving, x: 3}), replied(nil, true)},
		"a move that is refused":    {then(open, call{op: creating, family: 3}, call{op: moving, digest: 99, x: 3}), replied(nil, false)},
		"a move of another subject": {then(open, call{op: creating, subject: 3, family: 3}, call{op: moving, x: 3, subject: 3<<4 | ofAnotherSubject<<2}), replied(nil, false)},
		"a move of another session": {then(open, call{op: creating, x: 1, family: 3}, call{op: moving, x: 3, subject: 1<<4 | ofAnotherSession<<2}), replied(nil, false)},
		"past the hard limit":       {then(open, call{op: moving, z: 2}), replied(nil, false)},
		"a refund on the way":       {then(open, charge, call{op: moving, subject: 1}, charge), replied(nil, challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: taken})},
		"consumed":                  {then(open, call{op: ending}), replied(nil, true)},
		"consumed twice":            {then(open, call{op: ending}, call{op: ending}), replied(nil, false)},
		"discarded":                 {then(open, call{op: discarding}, call{op: finding}), replied(store.ErrNotFound, challenge.Record{})},
		"another is discarded":      {then(open, call{op: discarding, subject: 1}, call{op: ending}), replied(nil, true)},
		"a zero instant":            {then(open, call{op: ending, at: zeroAt}), refused},
		"a bad subject":             {then(open, call{op: charging, subject: 6, x: 1, z: limitTwo}), refused},
	}
	_ = hour
	for name, c := range map[string]call{
		"a session":                {op: creating, x: 5},
		"a session, not UTF-8":     {op: creating, x: 4},
		"an action":                {op: creating, y: 5},
		"a stage":                  {op: creating, digest: 1, y: 5},
		"a stamp":                  {op: creating, digest: 2, y: 4},
		"a method":                 {op: creating, digest: 3, y: 4},
		"the stage of a step":      {op: moving, y: 5},
		"the session of a charge":  {op: charging, x: 1, y: 5, z: limitOne},
		"the session of a spend":   {op: spending, x: 1, y: 4, z: limitOne},
		"a limit of 0":             {op: charging, x: 1, z: 1},
		"a limit of -1":            {op: spending, x: 1, z: 0},
		"the session of a receipt": {op: refunding, subject: 1, y: 5, z: 1},
	} {
		seeds["not storable: "+name] = seed{then(open, charge, c), refused}
	}
	return seeds
}

func FuzzChallengesAgree(f *testing.F) {
	for _, s := range challengeSeeds() {
		f.Add(encoded(s.calls))
	}
	g := newStage(f)
	f.Fuzz(func(t *testing.T, input []byte) { g.challenges(t, decoded(input)) })
}

func TestAgreement_SeedsReachWhatTheyName(t *testing.T) {
	t.Parallel()
	g := newStage(t)
	check := func(kind, name string, got, want reply) {
		t.Helper()
		if want.class == "error" && got.class == "error" {
			return // whatever stands beside it is the zero value, which play has compared
		}
		if at := got.differs(want); at != "" {
			t.Errorf("%s, %s: the last answer is not what the seed is named for: %s", kind, name, at)
		}
	}
	for name, s := range sessionSeeds() {
		if calls := decoded(encoded(s.calls)); len(calls) != len(s.calls) {
			t.Fatalf("%s: %d calls came back as %d", name, len(s.calls), len(calls))
		}
		check("sessions", name, g.sessions(t, s.calls), s.want)
	}
	for name, s := range challengeSeeds() {
		check("challenges", name, g.challenges(t, s.calls), s.want)
	}
}
