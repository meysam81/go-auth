package challenge_test

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// CWE-307: a guess that is compared before it is counted is free to whoever
// ends the request in between.
func TestAttemptSpentBeforeCompare(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	compare := func(want int) {
		t.Helper()
		if got := w.attempts(h.Token); got != want {
			t.Errorf("the challenge counts %d attempts while the proof is compared, want %d", got, want)
		}
		w.wantUsed(whole(alice, challenge.SignIn), want)
	}
	w.open(h.Token, challenge.ExpectSignIn())
	compare(1)
	// The process died with a wrong code in hand. A new one, over the same
	// store, goes on counting.
	w.m = newManager(t, w.cfg)
	w.open(h.Token, challenge.ExpectSignIn())
	compare(2)
	if _, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now); err != nil {
		t.Fatal(err)
	}
	w.wantUsed(perSession(alice, session), 1)
	w.wantUsed(whole(alice, challenge.StepUp), 1)
}

// CWE-436: a token has one spelling. A second one would pass a check that
// compares strings and still find the record.
func TestToken_OneSpelling(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	handle := h.Token.Reveal()
	raw, err := base64.RawURLEncoding.DecodeString(handle)
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, handle[42])
	swapped := []byte(handle)
	standard := base64.RawStdEncoding.EncodeToString(append([]byte{0xfb, 0xff}, raw[2:]...)) // holds + and /
	rows := map[string]string{
		"unused bits set":   handle[:42] + string(alphabet[last|1]),
		"unused bits set 2": handle[:42] + string(alphabet[last|2]),
		"padded":            handle + "=",
		"padding inside":    handle[:42] + "=",
		"standard alphabet": standard,
		"percent encoded":   url.QueryEscape(standard),
		"space before":      " " + handle,
		"space after":       handle + " ",
		"line break after":  handle + "\n",
		"line break inside": handle[:21] + "\n" + handle[22:],
		"two line breaks":   handle[:41] + "\r\n",
		"space inside":      handle[:21] + " " + handle[22:],
		"empty":             "",
		"42 characters":     handle[:42],
		"44 characters":     handle + "A",
		"8 MiB":             strings.Repeat("A", 8<<20),
		"NUL":               handle[:42] + "\x00",
		"not ASCII":         handle[:41] + "é",
	}
	w.quiet()
	for name, text := range rows {
		for _, by := range []func(keyring.Secret) error{
			func(s keyring.Secret) error {
				_, err := w.m.Peek(w.ctx, w.st, s, challenge.ExpectSignIn(), w.now)
				return err
			},
			func(s keyring.Secret) error {
				_, err := w.m.Open(w.ctx, w.st, s, challenge.ExpectSignIn(), w.now)
				return err
			},
			func(s keyring.Secret) error {
				_, err := w.m.OpenRecovery(w.ctx, w.st, s, challenge.ExpectSignIn(), w.now)
				return err
			},
		} {
			if e := w.wantInvalid(by(keyring.NewSecret(text)), audit.ReasonMalformed); e.Subject != "" || e.Class != "" {
				t.Errorf("%s: event %+v", name, e)
			}
			if calls := w.st.take(); len(calls) != 0 {
				t.Errorf("%s: the store was called: %s", name, names(calls))
			}
		}
	}
	// Another case has the shape of a token and is another one.
	for i, c := range swapped {
		if 'a' <= c && c <= 'z' {
			swapped[i] = c - 'a' + 'A'
			break
		}
	}
	if string(swapped) != handle {
		_, err := w.m.Open(w.ctx, w.st, keyring.NewSecret(string(swapped)), challenge.ExpectSignIn(), w.now)
		w.wantInvalid(err, audit.ReasonUnknown)
	}
	w.open(h.Token, challenge.ExpectSignIn())
}

// at moves the clock.
func (w *world) at(now time.Time) *world {
	w.now = now
	return w
}

func TestExpiredAtInstant(t *testing.T) {
	t.Parallel()
	type attempt = challenge.Attempt
	rows := map[string]func(w *world, h challenge.Handoff, a attempt) error{
		"Peek": func(w *world, h challenge.Handoff, _ attempt) error {
			_, err := w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			return err
		},
		"Open": func(w *world, h challenge.Handoff, _ attempt) error {
			_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			return err
		},
		"OpenRecovery": func(w *world, h challenge.Handoff, _ attempt) error {
			_, err := w.m.OpenRecovery(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
			return err
		},
		"Recheck": func(w *world, _ challenge.Handoff, a attempt) error {
			return w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now)
		},
		"Advance": func(w *world, _ challenge.Handoff, a attempt) error {
			_, err := w.m.Advance(w.ctx, w.st, a, challenge.Step{Stage: "next"}, w.now)
			return err
		},
		"Complete": func(w *world, _ challenge.Handoff, a attempt) error {
			code := w.person(alice).code()
			_, err := w.complete(a, &code)
			return err
		},
	}
	for name, run := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				at   time.Time
				live bool
			}{{start.Add(ttl - tick), true}, {start.Add(ttl), false}, {start.Add(ttl + tick), false}} {
				w := newWorld(t)
				h := w.start(alice, challenge.SignIn)
				a := w.open(h.Token, challenge.ExpectSignIn())
				w.quiet()
				err := run(w.at(tc.at), h, a)
				if tc.live {
					if err != nil {
						t.Errorf("%v before the end: %v", start.Add(ttl).Sub(tc.at), err)
					}
					continue
				}
				why := audit.ReasonUnknown
				if name == "Advance" || name == "Complete" {
					why = audit.ReasonUsed
				}
				w.wantInvalid(err, why)
			}
		})
	}
	t.Run("a lock", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		h := w.start(alice, challenge.SignIn)
		w.at(start.Add(-signInBudget.Window+ttl-time.Minute)).fill(whole(alice, challenge.SignIn), signInBudget.PerSubject, signInBudget.Window)
		ends := w.now.Add(signInBudget.Window)
		w.quiet()
		_, err := w.at(ends.Add(-tick)).m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		w.wantLocked(err, alice, challenge.SignIn, ends)
		w.at(ends).open(h.Token, challenge.ExpectSignIn())
	})
}

func TestPeekSpendsNothingAndRefusesExhausted(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h, e := w.begin(alice, class)
			for i := range budgetOf(class).PerChallenge {
				before := w.snapshot(h.Token)
				for range 100 / 10 {
					r, err := w.m.Peek(w.ctx, w.st, h.Token, e, w.now)
					if err != nil || r.ID != h.ID || r.Attempts != i {
						t.Fatalf("Peek after %d attempts = %+v, %v", i, r, err)
					}
				}
				if after := w.snapshot(h.Token); after != before {
					t.Fatalf("Peek changed something:\n%s\n%s", before, after)
				}
				w.quiet()
				if _, err := w.spend(class, h.Token, e); err != nil {
					t.Fatal(err)
				}
			}
			w.quiet()
			r, err := w.m.Peek(w.ctx, w.st, h.Token, e, w.now)
			if event := w.wantInvalid(err, audit.ReasonUsed); event.Subject != alice || event.Class != class.String() {
				t.Errorf("event %+v", event)
			}
			if !isZero(r) {
				t.Errorf("a record beside the refusal: %+v", r)
			}
			if got := names(w.st.take()); got != "Find" {
				t.Errorf("calls %q", got)
			}
		})
	}
}

func TestExpectMismatchSpendsNothing(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		for name, e := range map[string]challenge.Expect{
			"another step-up": challenge.ExpectStepUp("other", session),
			"a stage":         challenge.ExpectSignIn().At("other"),
			"zero":            {},
		} {
			t.Run(class.String()+" "+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				h, _ := w.begin(alice, class)
				before := w.snapshot(h.Token)
				w.quiet()
				_, err := w.m.Open(w.ctx, w.st, h.Token, e, w.now)
				if event := w.wantInvalid(err, audit.ReasonInput); event.Subject != alice || event.Class != class.String() {
					t.Errorf("event %+v", event)
				}
				_, err = w.m.OpenRecovery(w.ctx, w.st, h.Token, e, w.now)
				w.wantInvalid(err, audit.ReasonInput)
				if got := names(w.st.take()); got != "Find Find" {
					t.Errorf("calls %q", got)
				}
				if after := w.snapshot(h.Token); after != before {
					t.Errorf("a mismatch cost something:\n%s\n%s", before, after)
				}
			})
		}
	}
}

func TestZeroExpectRefuses(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		for name, e := range map[string]challenge.Expect{"zero": {}, "at its stage": challenge.Expect{}.At("mailed"), "at no stage": challenge.Expect{}.At("")} {
			w := newWorld(t)
			h, _ := w.begin(alice, class)
			w.quiet()
			for _, by := range []func() error{
				func() error { _, err := w.m.Peek(w.ctx, w.st, h.Token, e, w.now); return err },
				func() error { _, err := w.m.Open(w.ctx, w.st, h.Token, e, w.now); return err },
				func() error { _, err := w.m.OpenRecovery(w.ctx, w.st, h.Token, e, w.now); return err },
			} {
				if err := by(); err == nil {
					t.Errorf("%v: %s accepts", class, name)
				} else {
					w.wantInvalid(err, audit.ReasonInput)
				}
			}
		}
	}
}

// The ordinary second-factor endpoint cannot open an exchange that still owes a
// step.
func TestSignInEndpointRefusesStagedChallenge(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w := newWorld(t)
		h := w.start(alice, class)
		next := w.advance(w.open(h.Token, challenge.ExpectSignIn()), challenge.Step{Stage: "mailed"})
		w.quiet()
		_, err := w.m.Open(w.ctx, w.st, next.Token, challenge.ExpectSignIn(), w.now)
		w.wantInvalid(err, audit.ReasonInput)
		_, err = w.m.OpenRecovery(w.ctx, w.st, next.Token, challenge.ExpectSignIn(), w.now)
		w.wantInvalid(err, audit.ReasonInput)
		w.open(next.Token, challenge.ExpectSignIn().At("mailed"))
	}
}

// CWE-863: a proof given for one action, or in one session, is no proof for
// another.
func TestStepUpProofIsBoundToActionAndSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.StepUp)
	refused := func(handle keyring.Secret, stage string) {
		t.Helper()
		w.quiet()
		for _, e := range []challenge.Expect{
			challenge.ExpectStepUp("account.delete", session), challenge.ExpectStepUp(action, other),
			challenge.ExpectStepUp(session, action), challenge.ExpectSignIn(),
		} {
			_, err := w.m.Open(w.ctx, w.st, handle, e.At(stage), w.now)
			w.wantInvalid(err, audit.ReasonInput)
			_, err = w.m.Peek(w.ctx, w.st, handle, e.At(stage), w.now)
			w.wantInvalid(err, audit.ReasonInput)
		}
	}
	refused(h.Token, "")
	known, code := w.person(alice).known(), w.person(alice).code()
	next := w.advance(w.open(h.Token, challenge.ExpectStepUp(action, session)), challenge.Step{Proven: &known, Stage: "second"})
	refused(next.Token, "second")
	done, err := w.complete(w.open(next.Token, challenge.ExpectStepUp(action, session).At("second")), &code)
	if err != nil || done.Action != action || done.Session != session || done.Class != challenge.StepUp {
		t.Errorf("Complete = %+v, %v", done, err)
	}
}

func TestAttempt_RecordIsACopy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.request(alice, challenge.SignIn)
	req.Facts = []byte("facts")
	h := w.startWith(req)
	spoil := func(r challenge.Record) {
		r.Token[5]++ // two spoils do not undo each other
		r.Methods[0] = amr.HWK
		r.Proofs[0].ID[0]++
		r.Facts[0] = 'X'
	}
	peeked, err := w.m.Peek(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	if err != nil {
		t.Fatal(err)
	}
	spoil(peeked)
	var kept challenge.SpendResult
	w.st.spend = func(res challenge.SpendResult) challenge.SpendResult { kept = res; return res }
	a := w.open(h.Token, challenge.ExpectSignIn())
	w.st.spend = nil
	spoil(a.Record())
	spoil(kept.Record) // the store's own slices
	kept.Receipts[0].Counter.Subject = bob
	if r := a.Record(); string(r.Facts) != "facts" || r.Methods[0] != amr.PWD {
		t.Errorf("the attempt changed: %+v", r)
	}
	code := w.person(alice).code()
	done, err := w.complete(a, &code)
	if err != nil || string(done.Facts) != "facts" || done.Methods[0] != amr.PWD {
		t.Errorf("Complete = %+v, %v", done, err)
	}
	w.wantUsed(whole(alice, challenge.SignIn), 0) // the receipt named alice
	done.Facts[0], done.Methods[0], done.Proofs[0].ID[0] = 'X', amr.HWK, 0xff
	if r := a.Record(); string(r.Facts) != "facts" || r.Methods[0] != amr.PWD || r.Proofs[0].ID[0] == 0xff {
		t.Errorf("the completion shares memory with the attempt: %+v", r)
	}
}
