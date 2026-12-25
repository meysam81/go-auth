package challenge_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
)

func TestStart_RecordIsExact(t *testing.T) {
	t.Parallel()
	for _, class := range []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp} {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			p := w.person(alice)
			first := p.known()
			if class == challenge.FederatedSignIn {
				first = p.fed()
			}
			req := challenge.StartRequest{
				Subject: alice, Class: class, Proven: []challenge.Proven{first, p.presence()},
				Since: "since-9", Stage: "register", Facts: []byte("facts"),
			}
			if class == challenge.StepUp {
				req.Action, req.Session = action, session
			}
			given, ok := deepCopy(req).(challenge.StartRequest)
			if !ok {
				t.Fatal("no copy")
			}
			h := w.startWith(req)
			got := argument[challenge.Record](w, "Create")
			want := challenge.Record{
				ID: h.ID, Token: got.Token, Subject: alice, Class: class, Action: req.Action, Session: req.Session,
				Stage: "register", Methods: slices.Concat(first.Methods, []amr.Method{amr.HWK}),
				Proofs: []amr.Proof{first.Proof, p.presence().Proof}, Since: "since-9", Facts: []byte("facts"),
				CreatedAt: start, ExpiresAt: start.Add(ttl), HardExpiresAt: start.Add(hardTTL),
			}
			if at := roundtrip.Diff(got, want); at != "" {
				t.Errorf("%s: Create was given %+v, want %+v", at, got, want)
			}
			if h.Token.IsZero() || !h.ExpiresAt.Equal(want.ExpiresAt) {
				t.Errorf("hand-off %+v", h)
			}
			if r, ok := w.stored(h.Token); !ok || r.ID != h.ID {
				t.Error("the token does not find the record")
			}
			if at := roundtrip.Diff(req, given); at != "" {
				t.Errorf("Start changed %s of its request", at)
			}
			events := w.log.take()
			if want := (audit.ChallengeStarted{Subject: alice, Class: class.String(), Action: req.Action}); len(events) != 1 || events[0] != want {
				t.Errorf("events %+v, want %+v", events, want)
			}
		})
	}
}

// The store gets copies: what the caller does to its request later changes
// nothing that is stored.
func TestStart_KeepsNoAlias(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.request(alice, challenge.SignIn)
	req.Facts = []byte("facts")
	var given challenge.Record
	w.st.Store = capture{Store: w.st.Store, create: &given}
	w.startWith(req)
	req.Facts[0], req.Proven[0].Methods[0], req.Proven[0].Proof.ID[0] = 'X', amr.OTP, 0xff
	if string(given.Facts) != "facts" || given.Methods[0] != amr.PWD || given.Proofs[0].ID[0] == 0xff {
		t.Errorf("the record shares memory with the request: %+v", given)
	}
}

// capture keeps the record it was given, not a copy.
type capture struct {
	challenge.Store
	create *challenge.Record
}

func (c capture) Create(_ context.Context, r challenge.Record, _ time.Time) error {
	*c.create = r
	return nil
}

// provenRow is a Proven no application can mean.
type provenRow struct {
	name string
	of   func(p *person) []challenge.Proven
}

// badProven are the refusals every call that takes a Proven shares.
var badProven = []provenRow{
	{"no method", func(p *person) []challenge.Proven { return []challenge.Proven{proven(amr.TOTPInput, p.totp)} }},
	{"no proof id", func(*person) []challenge.Proven {
		return []challenge.Proven{proven(amr.TOTPInput, nil, amr.OTP)}
	}},
	{"empty proof id", func(*person) []challenge.Proven {
		return []challenge.Proven{proven(amr.TOTPInput, []byte{}, amr.OTP)}
	}},
	{"unknown method", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.TOTPInput, p.totp, "sms")}
	}},
	{"unknown method without a kind", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.NoInput, p.totp, "sms")}
	}},
	{"another kind", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.PasskeyInput, p.key, amr.OTP)}
	}},
	{"no kind", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.NoInput, p.totp, amr.OTP)}
	}},
	{"undefined kind", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(200, p.totp, amr.OTP)}
	}},
	{"one good and one bad method", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.TOTPInput, p.totp, amr.OTP, amr.HWK)}
	}},
	{"a lone mfa", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.PasskeyInput, p.key, amr.MFA)}
	}},
	{"mfa beside a code", func(p *person) []challenge.Proven {
		return []challenge.Proven{proven(amr.TOTPInput, p.totp, amr.OTP, amr.MFA)}
	}},
}

func TestStartRefusals(t *testing.T) {
	t.Parallel()
	type row struct {
		name  string
		class challenge.Class
		edit  func(w *world, r *challenge.StartRequest)
		cfg   func(*challenge.Config)
	}
	var rows []row
	add := func(name string, class challenge.Class, edit func(w *world, r *challenge.StartRequest)) {
		rows = append(rows, row{name: fmt.Sprintf("%v %s", class, name), class: class, edit: edit})
	}
	signIns := []challenge.Class{challenge.SignIn, challenge.FederatedSignIn}
	starts := append(slices.Clone(signIns), challenge.StepUp)
	for _, class := range starts {
		for name, subject := range unstorable() {
			add("subject "+name, class, func(_ *world, r *challenge.StartRequest) { r.Subject = subject })
		}
		add("facts over", class, func(_ *world, r *challenge.StartRequest) { r.Facts = make([]byte, 2049) })
		add("stage over", class, func(_ *world, r *challenge.StartRequest) { r.Stage = strings.Repeat("s", 65) })
		add("a method twice", class, func(w *world, r *challenge.StartRequest) {
			r.Proven = append(r.Proven, w.person(alice).code(), w.person(alice).code())
		})
		add("a method twice in one", class, func(w *world, r *challenge.StartRequest) {
			r.Proven = append(r.Proven, proven(amr.TOTPInput, w.person(alice).totp, amr.OTP, amr.OTP))
		})
		for _, bad := range badProven {
			add(bad.name, class, func(w *world, r *challenge.StartRequest) {
				r.Proven = append(r.Proven, bad.of(w.person(alice))...)
			})
		}
	}
	for _, class := range signIns {
		add("no Since", class, func(_ *world, r *challenge.StartRequest) { r.Since = "" })
		add("nothing proved", class, func(_ *world, r *challenge.StartRequest) { r.Proven = nil })
		add("an action", class, func(_ *world, r *challenge.StartRequest) { r.Action = action })
		add("a session", class, func(_ *world, r *challenge.StartRequest) { r.Session = session })
	}
	add("no action", challenge.StepUp, func(_ *world, r *challenge.StartRequest) { r.Action = "" })
	add("action over", challenge.StepUp, func(_ *world, r *challenge.StartRequest) { r.Action = strings.Repeat("a", 129) })
	for name, id := range unstorable() {
		add("session "+name, challenge.StepUp, func(_ *world, r *challenge.StartRequest) { r.Session = id })
	}
	add("a federated method", challenge.SignIn, func(w *world, r *challenge.StartRequest) {
		r.Proven = append(r.Proven, w.person(alice).fed())
	})
	add("only a federated method", challenge.SignIn, func(w *world, r *challenge.StartRequest) {
		r.Proven = []challenge.Proven{w.person(alice).fed()}
	})
	add("no federated method", challenge.FederatedSignIn, func(w *world, r *challenge.StartRequest) {
		r.Proven = []challenge.Proven{w.person(alice).known()}
	})
	add("a federated method", challenge.StepUp, func(w *world, r *challenge.StartRequest) {
		r.Proven = []challenge.Proven{w.person(alice).fed()}
	})
	for _, class := range []challenge.Class{challenge.ClassUnset, challenge.Recovery, 5, 255} {
		rows = append(rows, row{name: fmt.Sprintf("class %d", uint8(class)), class: challenge.SignIn, edit: func(_ *world, r *challenge.StartRequest) { r.Class = class }})
	}
	unusedRows := map[challenge.Class]func(*challenge.Config){
		challenge.SignIn:          func(c *challenge.Config) { c.SignIn = challenge.Unused() },
		challenge.FederatedSignIn: func(c *challenge.Config) { c.FederatedSignIn = challenge.Unused() },
		challenge.StepUp:          func(c *challenge.Config) { c.StepUp = challenge.Unused() },
	}
	for class, cfg := range unusedRows {
		rows = append(rows, row{name: class.String() + " unused", class: class, cfg: cfg, edit: func(*world, *challenge.StartRequest) {}})
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if tc.cfg != nil {
				w = newWorld(t, tc.cfg)
			}
			req := w.request(alice, tc.class)
			tc.edit(w, &req)
			h, err := w.m.Start(w.ctx, w.st, req, w.now)
			w.wantUntouched(err)
			if !isZero(h) {
				t.Error("a hand-off beside an error")
			}
		})
	}
}

// unstorable are subjects and sessions that cannot be part of a unique key.
func unstorable() map[string]string {
	return map[string]string{
		"empty": "", "256 bytes": strings.Repeat("s", 256), "invalid UTF-8": "a\xff", "NUL": "a\x00b",
	}
}

func TestStart_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", 127) + "s" // 255 bytes
	rows := map[string]func(w *world, r *challenge.StartRequest){
		"facts":          func(_ *world, r *challenge.StartRequest) { r.Facts = make([]byte, 2048) },
		"action":         func(_ *world, r *challenge.StartRequest) { r.Action = strings.Repeat("a", 128) },
		"stage":          func(_ *world, r *challenge.StartRequest) { r.Stage = strings.Repeat("s", 64) },
		"subject":        func(_ *world, r *challenge.StartRequest) { r.Subject = long },
		"session":        func(_ *world, r *challenge.StartRequest) { r.Session = long },
		"nothing proved": func(*world, *challenge.StartRequest) {},
		"mfa beside hwk": func(w *world, r *challenge.StartRequest) { r.Proven = []challenge.Proven{w.person(alice).passkey()} },
		"mfa before swk": func(w *world, r *challenge.StartRequest) { r.Proven = []challenge.Proven{synced(w.person(alice))} },
		"mfa of two keys": func(w *world, r *challenge.StartRequest) {
			r.Proven = []challenge.Proven{w.person(alice).passkey(), synced(w.person(alice))}
		},
	}
	for name, edit := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			req := w.request(alice, challenge.StepUp)
			edit(w, &req)
			h := w.startWith(req)
			if a := w.open(h.Token, challenge.ExpectStepUp(req.Action, req.Session).At(req.Stage)); a.Record().Subject != req.Subject {
				t.Errorf("opened %+v", a.Record())
			}
			if name == "mfa of two keys" {
				if got := argument[challenge.SpendRequest](w, "Spend"); got.ID != h.ID {
					t.Fatal(got)
				}
				r, _ := w.stored(h.Token)
				if !slices.Equal(r.Methods, []amr.Method{amr.HWK, amr.MFA, amr.SWK}) || len(r.Proofs) != 2 {
					t.Errorf("mfa is recorded once: %v", r.Methods)
				}
			}
		})
	}
}

func synced(p *person) challenge.Proven {
	return proven(amr.PasskeyInput, p.key, amr.MFA, amr.SWK)
}

func TestStartRefusesRecoveryClass(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.request(alice, challenge.SignIn)
	req.Class = challenge.Recovery
	for _, with := range [][]challenge.Proven{req.Proven, {w.person(alice).sheetCode()}, {w.person(alice).known(), w.person(alice).sheetCode()}} {
		req.Proven = with
		_, err := w.m.Start(w.ctx, w.st, req, w.now)
		w.wantUntouched(err)
	}
}

func TestSupersededTokenIsDead(t *testing.T) {
	t.Parallel()
	for _, class := range []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp} {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			old, e := w.begin(alice, class)
			a := w.open(old.Token, e)
			otherSubject, _ := w.begin(bob, class)
			otherSession := w.request(alice, challenge.StepUp)
			otherSession.Session = other
			beside := w.startWith(otherSession)
			var otherClass challenge.Handoff
			for _, c := range classes[:3] {
				if c != class {
					otherClass = w.start(alice, c)
				}
			}
			next := w.start(alice, class)
			w.quiet()
			w.wantDead(old.Token, a, e, audit.ReasonUnknown)
			for name, h := range map[string]challenge.Handoff{"new": next, "other subject": otherSubject, "other session": beside, "other class": otherClass} {
				if _, ok := w.stored(h.Token); !ok {
					t.Errorf("the %s challenge is gone", name)
				}
			}
		})
	}
}

// wantDead requires every call on a token that no longer finds anything to be
// refused, and everything an old attempt could do.
func (w *world) wantDead(handle keyring.Secret, a challenge.Attempt, e challenge.Expect, why audit.Reason) {
	w.Helper()
	before := w.snapshot()
	_, err := w.m.Peek(w.ctx, w.st, handle, e, w.now)
	w.wantInvalid(err, why)
	_, err = w.m.Open(w.ctx, w.st, handle, e, w.now)
	w.wantInvalid(err, why)
	_, err = w.m.OpenRecovery(w.ctx, w.st, handle, e, w.now)
	w.wantInvalid(err, why)
	subject := a.Record().Subject
	w.wantInvalid(w.m.Recheck(w.ctx, w.st, w.person(subject).state(), a, w.now), audit.ReasonUnknown)
	_, err = w.m.Advance(w.ctx, w.st, a, challenge.Step{Stage: "after"}, w.now)
	w.wantInvalid(err, audit.ReasonUsed)
	proof := w.person(subject).passkey()
	_, err = w.complete(a, &proof)
	w.wantInvalid(err, audit.ReasonUsed)
	if after := w.snapshot(); after != before {
		w.Errorf("a dead token changed a counter:\n%s\n%s", before, after)
	}
}

var errSink = errors.New("sink down")

func TestStartLogFailureConsumesChallenge(t *testing.T) {
	t.Parallel()
	t.Run("the event fails", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.log.fail = errSink
		w.wantStartUndone(w.ctx)
	})
	t.Run("and the request is over", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.log.fail = errSink
		ctx, cancel := context.WithCancel(t.Context())
		w.st.after["Create"] = cancel
		w.wantStartUndone(ctx)
	})
	t.Run("and the undo fails", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.log.fail = errSink
		w.st.fail["Consume"] = challenge.ErrInvalidChallenge
		h, err := w.m.Start(w.ctx, w.st, w.request(alice, challenge.SignIn), w.now)
		wantOnly(t, err, audit.ErrNotRecorded)
		if !isZero(h) {
			t.Error("a hand-off was given out")
		}
		if !strings.Contains(err.Error(), "invalid challenge") {
			t.Errorf("error %q does not say that the undo failed", err)
		}
	})
}

func (w *world) wantStartUndone(ctx context.Context) {
	w.Helper()
	h, err := w.m.Start(ctx, w.st, w.request(alice, challenge.SignIn), w.now)
	wantOnly(w, err, audit.ErrNotRecorded)
	if !isZero(h) {
		w.Error("a hand-off was given out")
	}
	calls := w.st.take()
	if got := names(calls); got != "Create Consume" {
		w.Fatalf("calls %q", got)
	}
	created, ok := calls[0].arg.(challenge.Record)
	if !ok {
		w.Fatal("no record")
	}
	undo, ok := calls[1].arg.(consumeArgs)
	if !ok || undo.ID != created.ID || !undo.Token.Equal(created.Token) || undo.Refund != nil {
		w.Errorf("the undo consumed %+v", undo)
	}
	if calls[1].ctxErr != nil {
		w.Errorf("the undo ran on a context that is over: %v", calls[1].ctxErr)
	}
	if _, err := w.st.Store.Find(w.ctx, []keyring.Digest{created.Token}, w.now); err == nil { //nolint:contextcheck // ctx may be over; the look is the test's
		w.Error("the challenge is still open")
	}
}

func TestDiscardEndsOpenChallenges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	open := map[string]challenge.Handoff{}
	recovery, e := w.begin(alice, challenge.Recovery)
	open["recovery"] = recovery
	for _, class := range classes[:3] {
		open[class.String()] = w.start(alice, class)
	}
	second := w.request(alice, challenge.StepUp)
	second.Session = other
	open["second session"] = w.startWith(second)
	a := w.openRecovery(recovery.Token, e)
	w.open(open["sign_in"].Token, challenge.ExpectSignIn())
	kept := w.start(bob, challenge.SignIn)
	w.open(kept.Token, challenge.ExpectSignIn())
	for name, h := range open {
		if _, ok := w.stored(h.Token); !ok {
			t.Fatalf("%s was not open", name)
		}
	}
	before := w.snapshot(kept.Token)
	w.quiet()
	if err := w.m.Discard(w.ctx, w.st, alice, w.now); err != nil {
		t.Fatal(err)
	}
	if got := argument[string](w, "Discard"); got != alice {
		t.Errorf("discarded %q", got)
	}
	if events := w.log.take(); len(events) != 0 {
		t.Errorf("events %+v, want none", events)
	}
	for name, h := range open {
		if _, ok := w.stored(h.Token); ok {
			t.Errorf("%s is still open", name)
		}
	}
	if after := w.snapshot(kept.Token); after != before {
		t.Errorf("counters or another subject changed:\n%s\n%s", before, after)
	}
	w.wantInvalid(w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now), audit.ReasonUnknown)
}

func TestDiscard_RefusesASubjectNoStoreHolds(t *testing.T) {
	t.Parallel()
	for name, subject := range unstorable() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.wantUntouched(w.m.Discard(w.ctx, w.st, subject, w.now))
		})
	}
	w := newWorld(t)
	if err := w.m.Discard(w.ctx, w.st, strings.Repeat("s", 255), w.now); err != nil {
		t.Errorf("255 bytes: %v", err)
	}
}

// Both strings are purposes of a ceremony at another package: a changed one
// refuses every ceremony in flight, an ambiguous one would prove another action.
func TestBinding_KnownAnswer(t *testing.T) {
	t.Parallel()
	if got := (challenge.Record{ID: "some-id", Subject: alice}).Binding(); got != "challenge:some-id" {
		t.Errorf("Record.Binding = %q", got)
	}
	want := func(parts ...string) string {
		var framed []byte
		for _, part := range parts {
			framed = binary.BigEndian.AppendUint32(framed, uint32(len(part)))
			framed = append(framed, part...)
		}
		sum := sha256.Sum256(framed)
		return "step-up:" + base64.RawURLEncoding.EncodeToString(sum[:])
	}
	seen := map[string]string{}
	for _, tc := range [][2]string{{"ab", "c"}, {"a", "bc"}, {"c", "ab"}, {session, action}, {action, session}, {"", ""}} {
		got := challenge.OneShotRequest{Session: tc[0], Action: tc[1]}.Binding()
		if got != want(tc[0], tc[1]) {
			t.Errorf("Binding of %q = %q", tc, got)
		}
		if earlier, twice := seen[got]; twice {
			t.Errorf("%q and %s share a binding", tc, earlier)
		}
		seen[got] = fmt.Sprint(tc)
	}
	plain := challenge.OneShotRequest{Session: session, Action: action}
	if (challenge.OneShotRequest{Subject: alice, Session: session, Action: action, Since: "s"}).Binding() != plain.Binding() {
		t.Error("the subject or Since enters the binding")
	}
}

// A recovery code opens nothing: it would sit in the slot of the sign-in and
// never have met the budget of recovery.
func TestStartRefusesARecoveryProof(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:3] {
		for _, edit := range []func(*challenge.Config){func(*challenge.Config) {}, possession} {
			w := newWorld(t, edit)
			beside := w.request(alice, class)
			beside.Proven = append(beside.Proven, w.person(alice).sheetCode())
			alone := beside
			alone.Proven = beside.Proven[len(beside.Proven)-1:]
			for name, req := range map[string]challenge.StartRequest{"beside another": beside, "alone": alone} {
				w.quiet()
				_, err := w.m.Start(w.ctx, w.st, req, w.now)
				if err == nil {
					t.Fatalf("%v started on a recovery code %s", class, name)
				}
				w.wantUntouched(err)
			}
		}
	}
}
