package session_test

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

var tokenGrammar = regexp.MustCompile(`\A[A-Za-z0-9_-]{22,128}\z`)

// No string but the one that was issued is a session, and one outside the
// grammar never reaches the store.
func FuzzVerify_TokenGrammar(f *testing.F) {
	w := newWorld(f)
	i := w.mint()
	token := i.Token.Reveal()
	for _, seed := range []string{token, token[1:], token + "=", token[:21], "", token + "\n", token + token + token, "\xff" + token, " " + token} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, presented string) {
		w.tape.reset()
		w.log.take()
		s, err := w.verify(keyring.NewSecret(presented), base)
		if presented == token {
			if err != nil {
				t.Fatalf("the token issued: %v", err)
			}
			return
		}
		if !errors.Is(err, session.ErrInvalidSession) || !reflect.DeepEqual(s, session.Session{}) {
			t.Fatalf("%q: %+v, %v", presented, s, err)
		}
		if asked := len(w.tape.of("Lookup")) > 0; asked != tokenGrammar.MatchString(presented) {
			t.Fatalf("%q: the store was asked: %v", presented, asked)
		}
	})
}

// decodeState reads a subject and a state out of fuzzed bytes, and the same as
// plain data, against which fingerprints are judged.
func decodeState(data []byte) (subject string, s amr.CredentialState, plain any) {
	next := func(n int) []byte {
		out := data[:min(n, len(data))]
		data = data[len(out):]
		return out
	}
	one := func() byte { return append(next(1), 0)[0] }
	subject = "s" + string('a'+rune(one()%3))
	type facts struct {
		Subject string
		Epoch   uint64
		Held    [6][]string
	}
	p := facts{Subject: subject, Epoch: uint64(one()%4) + 1}
	s.Epoch = p.Epoch
	for kind, in := range []*amr.Inputs{&s.Password, &s.Passkeys, &s.TOTP, &s.Recovery, &s.Federated, &s.Other} {
		shape := one()
		if shape%5 == 0 {
			*in = amr.NotOffered()
			continue
		}
		*in = amr.NoneHeld()
		for range shape % 4 {
			id := slices.Clone(next(int(one()%4) + 1))
			if len(id) == 0 {
				continue
			}
			if shape&0x80 != 0 {
				*in = in.Suspend(id)
			} else {
				*in = amr.Held(append(in.IDs(), id)...)
			}
		}
		for _, id := range in.IDs() {
			p.Held[kind] = append(p.Held[kind], string(id))
		}
	}
	return subject, s, p
}

// Two states have one fingerprint exactly when the subject, the epoch and the
// ids of every kind are the same.
func FuzzFingerprint_DistinctStates(f *testing.F) {
	for range 8 {
		f.Add(randomBytes(f, 24), randomBytes(f, 24))
	}
	same := randomBytes(f, 24)
	f.Add(same, slices.Clone(same))
	f.Add([]byte{0, 0, 1, 1, 'a', 'b'}, []byte{0, 0, 1, 0, 'a', 1, 0, 'b'})
	w := newWorld(f)
	f.Fuzz(func(t *testing.T, a, b []byte) {
		stamp := func(subject string, s amr.CredentialState) amr.Fingerprint {
			reader := &creds{tape: &tape{}, state: map[string]amr.CredentialState{subject: s}}
			got, err := w.m.Fingerprint(w.ctx, reader, subject)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		subjectA, stateA, plainA := decodeState(a)
		subjectB, stateB, plainB := decodeState(b)
		if got, want := stamp(subjectA, stateA) == stamp(subjectB, stateB), reflect.DeepEqual(plainA, plainB); got != want {
			t.Fatalf("one fingerprint: %v, one state: %v\n%+v\n%+v", got, want, plainA, plainB)
		}
	})
}

// run is a sequence of calls on one family.
type run struct {
	t      testing.TB
	w      *world
	now    time.Time
	family string
	tokens []keyring.Secret // every one ever issued, the newest last
	ended  bool
	gen    uint64
}

// step makes one call chosen by op and requires what holds after any sequence.
func (r *run) step(op, arg byte) {
	w := r.w
	w.forget()
	issued := func(i session.Issued, err error) {
		if err != nil {
			requireZero(r.t, "an error", i)
			return
		}
		if r.ended {
			r.t.Fatal("an ended session was given a token")
		}
		if i.Token.Reveal() != r.tokens[len(r.tokens)-1].Reveal() {
			r.tokens = append(r.tokens, i.Token)
		}
	}
	token := r.tokens[int(arg)%len(r.tokens)]
	held := w.record(r.family)
	current := session.Session{Family: r.family, Subject: w.subject, Methods: held.Methods, Proofs: held.Proofs}
	switch op % 8 {
	case 0:
		r.now = r.now.Add(time.Duration(arg) * time.Second)
	case 1:
		issued(w.tryRefresh(token, r.now))
	case 2:
		if _, err := w.verify(token, r.now); err == nil && r.ended {
			r.t.Fatal("an ended session verifies")
		}
	case 3:
		s := w.creds.of(w.subject)
		switch arg % 3 {
		case 0:
			s.Epoch++
		case 1:
			s.TOTP = amr.Held(totpID)
			s.Epoch++
		default:
			s.TOTP = amr.NoneHeld()
			s.Epoch++
		}
		w.creds.hold(w.subject, s)
	case 4:
		req := w.stepUp(current, r.now)
		if arg%2 == 0 {
			req.Methods = append(req.Methods[:1:1], amr.OTP)
			req.Proofs = append(req.Proofs[:1:1], amr.Proof{Kind: amr.TOTPInput, ID: totpID})
		}
		issued(w.reauth(req, r.now))
	case 5:
		before := w.creds.of(w.subject)
		id := []byte{arg, byte(len(r.tokens))}
		w.creds.change(w.subject, func(s *amr.CredentialState) { s.Recovery = amr.Held(append(s.Recovery.IDs(), id)...) })
		issued(w.restamp(session.RestampRequest{Family: r.family, Subject: w.subject, Before: before, Added: []amr.Proof{{Kind: amr.RecoveryInput, ID: id}}}, r.now))
	case 6:
		w.tape.fail("", int(arg)%9+1, []mode{before, after}[arg%2])
		issued(w.tryRefresh(token, r.now))
	default:
		if arg%16 == 0 {
			if err := w.end(token, r.now); err != nil {
				r.t.Fatal(err)
			}
		}
	}
	w.forget()
	r.invariants()
}

func (r *run) invariants() {
	rec := r.w.record(r.family)
	if rec.Generation < r.gen {
		r.t.Fatalf("the generation fell from %d to %d", r.gen, rec.Generation)
	}
	r.gen = rec.Generation
	if r.ended && rec.State != session.StateRevoked {
		r.t.Fatal("an ended session is active again")
	}
	r.ended = rec.State == session.StateRevoked
	reader, m := r.w.reader(), r.w.m
	works := 0
	for _, token := range r.tokens {
		s, err := m.Verify(r.w.ctx, r.w.st.mem, reader, token, r.now)
		switch {
		case err != nil && !reflect.DeepEqual(s, session.Session{}):
			r.t.Fatal("a session beside an error")
		case err == nil && r.ended:
			r.t.Fatal("a token of an ended session verifies")
		case err == nil:
			works++
		}
	}
	if works > 1 {
		r.t.Fatalf("%d tokens of one session verify", works)
	}
}

// Whatever the order of calls, faults, changes and clocks: at most one token of
// a session works, an ended one never works again, and an error grants nothing.
func FuzzManager_Sequence(f *testing.F) {
	f.Add([]byte{1, 0, 1, 0, 0, 20, 1, 0})                    // a reuse
	f.Add([]byte{3, 0, 1, 0, 4, 1, 1, 1})                     // a change, kept by a step-up
	f.Add([]byte{5, 1, 1, 1, 5, 2, 7, 0, 2, 0})               // two restamps and a logout
	f.Add([]byte{6, 7, 1, 0, 0, 5, 1, 0, 6, 14, 0, 30, 1, 0}) // faults and what follows them
	f.Add([]byte{3, 1, 4, 0, 3, 2, 4, 1, 1, 9})
	f.Add(randomBytes(f, 40))
	f.Fuzz(func(t *testing.T, ops []byte) {
		w := newWorld(t, func(c *session.Config) {
			c.Audit = audit.Discard()
			c.Rotation = session.Rotating(grace, skew, 20)
		})
		i := w.mint()
		r := &run{t: t, w: w, now: exact, family: i.Session.Family, tokens: []keyring.Secret{i.Token}, gen: 1}
		for n := 0; n+1 < min(len(ops), 64); n += 2 {
			r.step(ops[n], ops[n+1])
		}
	})
}
