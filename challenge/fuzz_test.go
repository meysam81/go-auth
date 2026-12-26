package challenge_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// tokenShaped is a second statement of the shape of a token: 43 letters of the
// URL alphabet whose last one leaves no bit over.
func tokenShaped(s string) bool {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(s) != 43 {
		return false
	}
	for _, c := range []byte(s) {
		if strings.IndexByte(alphabet, c) < 0 {
			return false
		}
	}
	return strings.IndexByte(alphabet, s[42])%4 == 0
}

func FuzzHandoffToken(f *testing.F) {
	w := newWorld(f)
	h := w.start(alice, challenge.SignIn)
	issued := h.Token.Reveal()
	raw, err := base64.RawURLEncoding.DecodeString(issued)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		"", issued, issued + "=", issued[:42], issued[:42] + "\n", issued + "A", string(raw),
		strings.Repeat("A", 43), strings.Repeat("A", 42) + "B", strings.Repeat("/", 43), "\n" + issued[1:],
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		handle := keyring.NewSecret(text)
		for name, call := range map[string]func(challenge.Expect) (any, error){
			"Peek":         func(e challenge.Expect) (any, error) { return w.m.Peek(t.Context(), w.st, handle, e, w.now) },
			"Open":         func(e challenge.Expect) (any, error) { return w.m.Open(t.Context(), w.st, handle, e, w.now) },
			"OpenRecovery": func(e challenge.Expect) (any, error) { return w.m.OpenRecovery(t.Context(), w.st, handle, e, w.now) },
		} {
			w.st.take()
			w.log.take()
			// The stage keeps the issued token from being spent.
			got, err := call(challenge.ExpectSignIn().At("never"))
			if !errors.Is(err, challenge.ErrInvalidChallenge) || !isZero(got) {
				t.Fatalf("%s(%q) = %+v, %v", name, text, got, err)
			}
			want := ""
			if tokenShaped(text) {
				want = "Find"
			}
			if calls := names(w.st.take()); calls != want {
				t.Fatalf("%s(%q) called %q, want %q", name, text, calls, want)
			}
			if len(w.log.take()) != 1 {
				t.Fatalf("%s(%q) is no single event", name, text)
			}
		}
		if _, err := w.m.Peek(t.Context(), w.st, handle, challenge.ExpectSignIn(), w.now); (err == nil) != (text == issued) {
			t.Fatalf("Peek(%q): %v", text, err)
		}
	})
}

// model is a plain statement of the exchange, without a store and without a
// digest: a list of challenges and a list of counters.
type model struct {
	open  []*modelChallenge
	spent map[challenge.Counter]*modelWindow
}

type modelChallenge struct {
	class         challenge.Class
	subject       string
	stage         string
	methods       []amr.Method
	attempts      int
	expires, hard time.Time
	handle        int // the number of the hand-off that opens it
}

type modelWindow struct {
	used int
	ends time.Time
}

type modelAttempt struct {
	handle   int
	from     *modelChallenge
	seen     modelChallenge
	attempt  challenge.Attempt
	recovery bool
	charged  []challenge.Counter
	windows  []time.Time
}

func (m *model) live(handle int, now time.Time) *modelChallenge {
	for _, c := range m.open {
		if c.handle == handle && c.expires.After(now) {
			return c
		}
	}
	return nil
}

func (m *model) drop(gone func(c *modelChallenge) bool) { m.open = slices.DeleteFunc(m.open, gone) }

// charge returns "spent" or "locked", and until when.
func (m *model) charge(counters []challenge.Counter, now time.Time) (string, time.Time) {
	var until time.Time
	for _, c := range counters {
		if w := m.spent[c]; w != nil && w.ends.After(now) && w.used >= chargeOf(c).Limit && w.ends.After(until) {
			until = w.ends
		}
	}
	if !until.IsZero() {
		return "locked", until
	}
	for _, c := range counters {
		if w := m.spent[c]; w == nil || !w.ends.After(now) {
			m.spent[c] = &modelWindow{ends: now.Add(budgetOf(c.Class).Window)}
		}
		m.spent[c].used++
	}
	return "spent", until
}

func (m *model) refund(counters []challenge.Counter, windows []time.Time) {
	for i, c := range counters {
		if w := m.spent[c]; w.ends.Equal(windows[i]) && w.used > 0 {
			w.used--
		}
	}
}

func (m *model) ends(counters []challenge.Counter) []time.Time {
	out := make([]time.Time, len(counters))
	for i, c := range counters {
		out[i] = m.spent[c].ends
	}
	return out
}

// answer names what a call answered.
func answer(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, challenge.ErrInvalidChallenge):
		return "invalid"
	case errors.Is(err, challenge.ErrLocked):
		return "locked"
	case errors.Is(err, challenge.ErrProofRequired):
		return "proof required"
	}
	return "plain"
}

// multi reports whether a set is enough for alice and bob, who both hold a
// password, an authenticator, a passkey, a sheet that counts for nothing and a
// federated link.
func multi(methods []amr.Method) bool {
	has := func(m amr.Method) bool { return slices.Contains(methods, m) }
	first := has(amr.PWD) || has(amr.FED)
	key := has(amr.HWK) || has(amr.SWK)
	return first && (has(amr.OTP) || key) || key && has(amr.MFA)
}

// FuzzExchange_NeverOverBudget drives a Manager beside the model. Each step is
// three bytes: what to do, on which challenge or attempt, and with what.
func FuzzExchange_NeverOverBudget(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0, 0, 4, 0, 1})
	f.Add([]byte{0, 1, 0, 2, 0, 0, 3, 0, 4, 2, 1, 1, 4, 1, 1})
	f.Add([]byte{0, 2, 0, 1, 0, 0, 3, 0, 0, 1, 1, 0, 4, 1, 1, 5, 0, 0, 6, 0, 2})
	f.Add(bytes.Repeat([]byte{0, 0, 0, 1, 255, 0}, 14))
	f.Add(bytes.Repeat([]byte{5, 0, 0, 5, 0, 1, 8, 0, 9}, 8))
	f.Add([]byte{0, 0, 0, 1, 0, 0, 8, 0, 200, 9, 0, 0, 3, 0, 5, 1, 255, 1, 7, 0, 0})
	oldKey, newKey := keyOf(f, "old"), keyOf(f, "new")
	f.Fuzz(func(t *testing.T, script []byte) {
		script = script[:min(len(script), 3*400)]
		w := newWorld(t, func(c *challenge.Config) { c.Ring = ringOf(t, oldKey, newKey) })
		m := &model{spent: map[challenge.Counter]*modelWindow{}}
		subjects := []string{alice, bob}
		stages := []string{"", "one", "two"}
		var handed []challenge.Handoff
		var attempts []*modelAttempt
		type shot struct {
			o       challenge.OneShot
			subject string
			used    bool
			charged []challenge.Counter
			windows []time.Time
		}
		var shots []*shot
		completions := map[*modelChallenge]int{}
		pick := func(n int, b byte) int { return max(0, n-1-int(b)%max(n, 1)) } // 0 is the newest
		for ; len(script) >= 3; script = script[3:] {
			op, at, with := script[0]%10, script[1], script[2]
			now := w.now.Truncate(tick)
			subject := subjects[at&1]
			p := w.person(subject)
			proofs := make([]*challenge.Proven, 1, 7) // the first is none
			for _, one := range []challenge.Proven{p.known(), p.code(), p.presence(), p.passkey(), p.sheetCode(), p.fed()} {
				proofs = append(proofs, &one)
			}
			proof := proofs[int(with)%len(proofs)]
			stage := stages[int(with/16)%len(stages)]
			switch op {
			case 0: // start
				class := classes[int(at/2)%3]
				req := w.request(subject, class)
				h, err := w.m.Start(w.ctx, w.st, req, w.now)
				if err != nil {
					t.Fatal(err)
				}
				m.drop(func(c *modelChallenge) bool { return c.subject == subject && c.class == class })
				c := &modelChallenge{class: class, subject: subject, expires: now.Add(ttl), hard: now.Add(hardTTL), handle: len(handed)}
				for _, one := range req.Proven {
					c.methods = append(c.methods, one.Methods...)
				}
				m.open, handed = append(m.open, c), append(handed, h)
			case 1, 2: // open, open for recovery
				if len(handed) == 0 {
					continue
				}
				n := pick(len(handed), at)
				e := challenge.ExpectSignIn().At(stage)
				if with&1 == 1 {
					e = challenge.ExpectStepUp(action, session).At(stage)
				}
				call := w.m.Open
				if op == 2 {
					call = w.m.OpenRecovery
				}
				got, err := call(w.ctx, w.st, handed[n].Token, e, w.now)
				want, until := "invalid", time.Time{}
				c := m.live(n, now)
				if c != nil {
					budget := c.class
					if op == 2 {
						budget = challenge.Recovery
					}
					serves := c.stage == stage && (c.class == challenge.StepUp) == (with&1 == 1) &&
						(op != 2 || c.class != challenge.StepUp) && (op != 1 || c.class != challenge.Recovery)
					if serves && c.attempts < budgetOf(budget).PerChallenge {
						counters := []challenge.Counter{whole(c.subject, budget)}
						if budget == challenge.StepUp {
							counters = []challenge.Counter{perSession(c.subject, session), counters[0]}
						}
						if want, until = m.charge(counters, now); want == "spent" {
							want = "ok"
							c.attempts++
							attempts = append(attempts, &modelAttempt{
								handle: n, from: c, seen: *c, attempt: got, recovery: op == 2,
								charged: counters, windows: m.ends(counters),
							})
						}
					}
				}
				var full *challenge.LockedError
				if answer(err) != want || errors.As(err, &full) && !full.RetryAt.Equal(until) {
					t.Fatalf("open = %v, want %s until %v", err, want, until)
				}
			case 3, 4: // advance, complete
				if len(attempts) == 0 {
					continue
				}
				a := attempts[pick(len(attempts), at)]
				owner := w.person(a.seen.subject)
				if proof != nil { // of the subject of the challenge
					own := []challenge.Proven{owner.known(), owner.code(), owner.presence(), owner.passkey(), owner.sheetCode(), owner.fed()}
					proof = &own[int(with)%len(proofs)-1]
				}
				signIn := a.seen.class == challenge.SignIn || a.seen.class == challenge.FederatedSignIn
				want, methods := "", slices.Clone(a.seen.methods)
				if proof != nil {
					sheet := proof.Methods[0] == codeSheet
					switch {
					case signIn && sheet != a.recovery,
						proof.Methods[0] == amr.FED && (a.seen.class == challenge.SignIn || a.seen.class == challenge.StepUp):
						want = "plain"
					case slices.Contains(methods, proof.Methods[0]):
						want = "proof required"
					}
					for _, one := range proof.Methods {
						if !slices.Contains(methods, one) {
							methods = append(methods, one)
						}
					}
				}
				c := m.live(a.handle, now)
				var err error
				if op == 3 {
					var h challenge.Handoff
					h, err = w.m.Advance(w.ctx, w.st, a.attempt, challenge.Step{Proven: proof, Stage: stage}, w.now)
					if want == "" && proof == nil && (stage == "" || stage == a.seen.stage) {
						want = "plain"
					}
					if want == "" && c == nil {
						want = "invalid"
					}
					if want == "" {
						want = "ok"
						if proof != nil {
							m.refund(a.charged, a.windows)
							c.attempts = 0
							if proof.Methods[0] == codeSheet && signIn {
								m.drop(func(o *modelChallenge) bool { return o.subject == c.subject && o.class == challenge.Recovery })
								c.class = challenge.Recovery
							}
						}
						if stage != "" {
							c.stage = stage
						}
						c.methods, c.handle = methods, len(handed)
						if c.expires = now.Add(stageTTL); c.expires.After(c.hard) {
							c.expires = c.hard
						}
						if !h.ExpiresAt.Equal(c.expires) {
							t.Fatalf("the step lives until %v, want %v", h.ExpiresAt, c.expires)
						}
						handed = append(handed, h)
					}
				} else {
					var done challenge.Completion
					done, err = w.m.Complete(w.ctx, w.st, owner.state(), a.attempt, proof, w.now)
					switch {
					case want != "":
					case proof == nil && a.seen.stage == "":
						want = "plain"
					case !multi(methods):
						want = "proof required"
					case c == nil:
						want = "invalid"
					default:
						want = "ok"
						if proof != nil {
							m.refund(a.charged, a.windows)
						}
						m.drop(func(o *modelChallenge) bool { return o == c })
						completions[a.from]++
						if completions[a.from] > 1 || !multi(done.Methods) || done.Subject != a.seen.subject {
							t.Fatalf("completion %d of one challenge: %+v", completions[a.from], done)
						}
					}
				}
				if answer(err) != want {
					t.Fatalf("operation %d with %v at %q: %v, want %s", op, proof, stage, err, want)
				}
			case 5: // spend a one-shot
				o, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(subject), w.now)
				counters := []challenge.Counter{perSession(subject, session), whole(subject, challenge.StepUp)}
				want, _ := m.charge(counters, now)
				if (err == nil) != (want == "spent") || err != nil && answer(err) != want {
					t.Fatalf("one-shot: %v, want %s", err, want)
				}
				if err == nil {
					shots = append(shots, &shot{o: o, subject: subject, charged: counters, windows: m.ends(counters)})
				}
			case 6: // complete one
				if len(shots) == 0 {
					continue
				}
				s := shots[pick(len(shots), at)]
				owner := w.person(s.subject)
				set := [][]challenge.Proven{{owner.known()}, {owner.passkey()}, {owner.known(), owner.code()}, {owner.presence()}, {owner.code(), owner.code()}, {owner.fed(), owner.code()}}[int(with)%6]
				_, err := w.m.CompleteOneShot(w.ctx, w.st, owner.state(), s.o, set, w.now)
				want := "proof required"
				switch enough := int(with)%6 == 1 || int(with)%6 == 2; {
				case int(with)%6 == 5:
					want = "plain"
				case s.used:
					want = "invalid"
				case enough:
					want, s.used = "ok", true
					m.refund(s.charged, s.windows)
				}
				if answer(err) != want {
					t.Fatalf("one-shot completion: %v, want %s", err, want)
				}
			case 7: // discard
				if err := w.m.Discard(w.ctx, w.st, subject, w.now); err != nil {
					t.Fatal(err)
				}
				m.drop(func(c *modelChallenge) bool { return c.subject == subject })
			case 8: // the clock moves, sometimes back
				w.now = w.now.Add(time.Duration(int(with)-40) * 7 * time.Second)
			case 9: // the next step of a rotation
				ring := ringOf(t, newKey, oldKey)
				if with&1 == 1 {
					ring = ringOf(t, oldKey, newKey)
				}
				w.cfg.Ring, w.ring = ring, ring
				w.m = newManager(t, w.cfg)
			}
		}
		now := w.now
		for c, window := range m.spent {
			if window.used > chargeOf(c).Limit || window.used < 0 {
				t.Fatalf("the model itself is wrong: %v holds %d", c, window.used)
			}
			want := 0
			if window.ends.After(now) {
				want = window.used
			}
			if got, _ := w.used(c); got != want {
				t.Fatalf("%v counts %d, want %d", c, got, want)
			}
		}
	})
}

// FuzzStoredRecord_FailsClosed edits what the store answers: an attempt comes
// out exactly when every rule of a record holds, and the record spent is the one
// found with this attempt counted.
func FuzzStoredRecord_FailsClosed(f *testing.F) {
	f.Add(uint8(1), uint8(0), "", "", "", alice, 0, int64(60), int64(120), uint8(22), true, true, uint8(1), 1, uint8(0))
	f.Add(uint8(3), uint8(0), action, session, "", alice, 2, int64(60), int64(60), uint8(22), false, false, uint8(0), 3, uint8(0))
	f.Add(uint8(4), uint8(0), "", "", "", alice, 0, int64(60), int64(120), uint8(22), true, true, uint8(6), 1, uint8(0))
	f.Add(uint8(0), uint8(1), "x", "", "", "", -1, int64(0), int64(-1), uint8(21), true, false, uint8(1), 0, uint8(0))
	f.Add(uint8(2), uint8(0), "", "", "s", "a\x00", 4, int64(1), int64(0), uint8(23), true, true, uint8(0), 5, uint8(0))
	f.Add(uint8(1), uint8(0), "", "", "", alice, 2, int64(60), int64(120), uint8(22), true, true, uint8(1), 2, uint8(0)) // not counted
	f.Add(uint8(2), uint8(0), "", "", "", alice, 3, int64(60), int64(120), uint8(22), true, true, uint8(5), 5, uint8(0)) // past the limit
	f.Add(uint8(1), uint8(0), "", "", "", alice, 0, int64(60), int64(120), uint8(22), true, true, uint8(7), 1, uint8(0)) // no known kind
	for changed := range uint8(5) {
		f.Add(uint8(1), uint8(0), "", "", "", alice, 0, int64(60), int64(120), uint8(22), true, true, uint8(1), 1, changed+1)
	}
	f.Fuzz(func(t *testing.T, class, digest uint8, act, sess, stage, subject string, attempts int, expires, hard int64, id uint8, since, methods bool, kind uint8, spent int, changed uint8) {
		w := newWorld(t)
		h := w.start(alice, challenge.SignIn)
		now := w.now.Truncate(tick)
		proofs := kind != 0
		var found challenge.Record
		w.st.find = func(r challenge.Record) challenge.Record {
			r.Class, r.Action, r.Session, r.Stage, r.Subject, r.Attempts = challenge.Class(class), act, sess, stage, subject, attempts
			r.ExpiresAt, r.HardExpiresAt = now.Add(time.Duration(expires%3600)*time.Second), now.Add(time.Duration(hard%3600)*time.Second)
			r.ID = strings.Repeat("A", int(id))
			if digest != 0 {
				r.Token[len(r.Token)-1] ^= digest
			}
			if !since {
				r.Since = ""
			}
			if !methods {
				r.Methods = nil
			}
			r.Proofs = nil
			if proofs {
				r.Proofs = []amr.Proof{{Kind: amr.InputKind(kind), ID: []byte{1}}}
			}
			found = r
			return r
		}
		w.st.spend = func(challenge.SpendResult) challenge.SpendResult {
			b := budgetOf(challenge.Class(class))
			r := found
			r.Attempts = spent
			switch changed {
			case 1:
				r.Since += "x"
			case 2:
				r.Methods = append(slices.Clone(r.Methods), amr.HWK)
			case 3:
				r.Proofs = append(slices.Clone(r.Proofs), amr.Proof{Kind: amr.PasskeyInput, ID: []byte{2}})
			case 4:
				r.Facts = []byte("x")
			case 5:
				r.HardExpiresAt = r.HardExpiresAt.Add(tick)
			}
			res := challenge.SpendResult{Outcome: challenge.OutcomeSpent, Record: r}
			if class == uint8(challenge.StepUp) {
				res.Receipts = append(res.Receipts, challenge.Receipt{Counter: perSession(subject, sess), WindowEnds: now.Add(b.Window)})
			}
			res.Receipts = append(res.Receipts, challenge.Receipt{Counter: whole(subject, challenge.Class(class)), WindowEnds: now.Add(b.Window)})
			return res
		}
		stepUp := challenge.Class(class) == challenge.StepUp
		e := challenge.ExpectSignIn().At(stage)
		if stepUp {
			e = challenge.ExpectStepUp(act, sess).At(stage)
		}
		life, limit := expires%3600, hard%3600
		good := class >= 1 && class <= 4 && digest == 0 && id == 22 && subject != "" && len(subject) <= 255 &&
			!strings.Contains(subject, "\x00") && strings.ToValidUTF8(subject, "?") == subject &&
			attempts >= 0 && life > 0 && life <= limit && (act != "") == stepUp && (sess != "") == stepUp &&
			(stepUp || since && methods && proofs) && kind <= uint8(amr.OtherInput)
		w.quiet()
		w.st.Store = anySpend{w.st.Store}
		a, err := w.m.Open(w.ctx, w.st, h.Token, e, w.now)
		perChallenge := budgetOf(challenge.Class(class)).PerChallenge
		open := class != uint8(challenge.Recovery) && good && attempts < perChallenge
		served := open && spent > attempts && spent <= perChallenge && (changed == 0 || changed > 5)
		switch {
		case served != (err == nil):
			t.Fatalf("attempt %+v, %v: every rule holds: %v", a.Record(), err, served)
		case err != nil && !isZero(a):
			t.Fatal("an attempt beside an error")
		case (!good || open && !served) && answer(err) != "plain":
			t.Fatalf("a broken record is answered as %q: %v", answer(err), err)
		}
	})
}

// anySpend spends whatever it is asked, for a test that writes the answer.
type anySpend struct{ challenge.Store }

func (s anySpend) Spend(context.Context, challenge.SpendRequest, time.Time) (challenge.SpendResult, error) {
	return challenge.SpendResult{}, nil
}

func FuzzRule_NeverGrantsUnbacked(f *testing.F) {
	f.Add([]byte{0, 1, 0, 1}, uint8(0), uint8(0))
	f.Add([]byte{3, 4, 2, 2}, uint8(1), uint8(9))
	f.Add([]byte{5, 6, 9, 9, 1}, uint8(63), uint8(2))
	w := newWorld(f, possession)
	kinds := []amr.InputKind{amr.PasswordInput, amr.TOTPInput, amr.PasskeyInput, amr.RecoveryInput, amr.FederatedInput, amr.OtherInput, amr.NoInput, 200}
	methods := []amr.Method{amr.PWD, amr.OTP, amr.HWK, amr.SWK, amr.MFA, amr.FED, codeSheet, "sms", ""}
	f.Fuzz(func(t *testing.T, script []byte, unanswered, epoch uint8) {
		script = script[:min(len(script), 64)]
		held := func(kind int) amr.Inputs {
			switch {
			case unanswered&(1<<kind) != 0:
				return amr.Inputs{}
			case (epoch>>1)&(1<<kind) != 0:
				return amr.Held([]byte{byte(kind)}).Suspend([]byte{byte(kind)})
			}
			return amr.Held([]byte{byte(kind)}, []byte{byte(kind), 1})
		}
		state := amr.CredentialState{
			Epoch: uint64(epoch), Password: held(0), TOTP: held(1), Passkeys: held(2), Recovery: held(3), Federated: held(4), Other: amr.NotOffered(),
		}
		var set []amr.Method
		var proofs []amr.Proof
		for i, b := range script {
			if i%2 == 0 {
				set = append(set, methods[int(b)%len(methods)])
			} else {
				kind := int(b) % len(kinds)
				proofs = append(proofs, amr.Proof{Kind: kinds[kind], ID: append([]byte{byte(kind)}, bytes.Repeat([]byte{b >> 6}, int(b>>7))...)})
			}
		}
		got := w.m.Satisfied(state, set, proofs)
		if got {
			switch {
			case len(set) == 0:
				t.Fatal("an empty set is enough")
			case !state.Complete():
				t.Fatal("an incomplete state is enough")
			case !w.cfg.Policy.Satisfies(set, state.Floor()):
				t.Fatalf("%v is under the floor", set)
			}
			for _, p := range proofs {
				if !state.Of(p.Kind).Contains(p.ID) {
					t.Fatalf("%v is enough beside the proof %v that nobody holds", set, p)
				}
			}
			for _, m := range set {
				if m != amr.MFA && !slices.ContainsFunc(proofs, func(p amr.Proof) bool { return p.Kind == w.cfg.Policy.Factors[m].Input }) {
					t.Fatalf("%q of %v is enough without a proof", m, set)
				}
			}
		}
		stale := amr.Proof{Kind: amr.PasswordInput, ID: []byte("gone")}
		if w.m.Satisfied(state, set, append(slices.Clone(proofs), stale)) {
			t.Fatal(fmt.Sprint("a proof nobody holds is accepted beside ", set))
		}
	})
}
