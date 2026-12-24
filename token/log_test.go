package token_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/tokentest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// scene is a Manager over a spy store and a spy log.
type scene struct {
	m   *token.Manager
	st  *spyStore
	log *spyLog
}

func newScene(tb testing.TB, older token.Older) scene {
	tb.Helper()
	s := scene{st: newSpy(), log: &spyLog{}}
	cfg := config(tb)
	cfg.Audit, cfg.Older = s.log, older
	s.m = newManager(tb, cfg)
	return s
}

func TestLog_ExactEvents(t *testing.T) {
	t.Parallel()
	issued := audit.Event(audit.TokenIssued{Purpose: "reset", Subject: subject})
	consumed := audit.Event(audit.TokenConsumed{Purpose: "reset", Subject: subject})
	refused := func(why audit.Reason) audit.Event { return audit.TokenRefused{Purpose: "reset", Reason: why} }
	fault := func(method string) func(*testing.T, scene, keyring.Secret) {
		return func(_ *testing.T, s scene, _ keyring.Secret) { s.st.answers[method] = answer{record: &token.Record{}} }
	}
	spend := func(t *testing.T, s scene, tok keyring.Secret) {
		t.Helper()
		if _, err := s.st.MemoryStore.Invalidate(t.Context(), "reset", subject, now); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		name, method string
		tok          string // "" is the issued token
		at           time.Time
		prepare      func(*testing.T, scene, keyring.Secret)
		want         []audit.Event
	}
	rows := make([]row, 0, 5+5*len(verifiers))
	rows = append(rows,
		row{name: "a good issue", method: "Issue", want: []audit.Event{issued}},
		row{name: "a good spend", method: "Consume", want: []audit.Event{consumed}},
		row{name: "a good check", method: "Check"},
		row{name: "an import", method: "Import"},
		row{name: "an invalidation", method: "Invalidate"},
	)
	for _, v := range verifiers {
		rows = append(rows,
			row{name: v.name + " of a malformed token", method: v.name, tok: "rst_ x", want: []audit.Event{refused(audit.ReasonMalformed)}},
			row{name: v.name + " of an unknown token", method: v.name, tok: "rst_" + printable(t, 43), want: []audit.Event{refused(audit.ReasonUnknown)}},
			row{name: v.name + " of a used token", method: v.name, prepare: spend, want: []audit.Event{refused(audit.ReasonUnknown)}},
			row{name: v.name + " of an expired token", method: v.name, at: now.Add(ttl), want: []audit.Event{refused(audit.ReasonUnknown)}},
			row{name: v.name + " over a store fault", method: v.name, prepare: fault(storeMethod[v.name])},
		)
	}
	for _, tc := range rows {
		s := newScene(t, token.RevokeOlder)
		tok := issue(t, s.m, s.st, subject)
		if tc.prepare != nil {
			tc.prepare(t, s, tok)
		}
		if tc.tok != "" {
			tok = keyring.NewSecret(tc.tok)
		}
		at := tc.at
		if at.IsZero() {
			at = now
		}
		before := len(s.log.logged())
		s.st.during = func(method string) {
			if got := len(s.log.logged()); got != before {
				t.Errorf("%s: an event was logged before %s answered", tc.name, method)
			}
		}
		err := methods(tok)[tc.method](t, s.m, s.st, at)
		if got := s.log.logged()[before:]; !slices.Equal(got, tc.want) {
			t.Errorf("%s: events %+v, want %+v (error %v)", tc.name, got, tc.want, err)
		}
	}
	// A refusal for another purpose names the purpose that was asked for.
	s := newScene(t, token.RevokeOlder)
	cfg := config(t)
	cfg.Purpose, cfg.Audit = "verify", s.log
	if _, err := newManager(t, cfg).Consume(t.Context(), s.st, issue(t, s.m, s.st, subject), now); !errors.Is(err, token.ErrInvalidToken) {
		t.Fatal(err)
	}
	want := audit.Event(audit.TokenRefused{Purpose: "verify", Reason: audit.ReasonUnknown})
	if got := s.log.logged(); len(got) != 2 || got[1] != want {
		t.Errorf("events %+v, want the last to be %+v", got, want)
	}
}

// The attack: read tokens, or what identifies them, in the logs (CWE-532).
func TestLog_EventsAndErrorsHoldNoSecret(t *testing.T) {
	t.Parallel()
	const who = "somebody-in-particular"
	secretBinding := []byte("bound-to-this-address")
	cfg := config(t)
	log := &spyLog{}
	cfg.Audit = log
	m := newManager(t, cfg)
	var secrets []string // of the tokens seen, beside who and the binding
	errs := make([]error, 0, 26)
	note := func(tok keyring.Secret) {
		s := tok.Reveal()
		secrets = append(secrets, s, strings.TrimPrefix(s, "rst_"))
		candidates, err := cfg.Ring.Candidates("token.reset", []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range candidates {
			for _, b := range [][]byte{d, d.Tag()} {
				secrets = append(secrets, string(b), hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
			}
		}
	}
	for _, failure := range []error{nil, errors.New("down")} {
		st := newSpy()
		got, err := m.Issue(t.Context(), st, token.IssueRequest{Subject: who, Binding: secretBinding}, now)
		if err != nil {
			t.Fatal(err)
		}
		note(got.Token)
		for method := range map[string]bool{"Insert": true, "Replace": true, "Consume": true, "Find": true, "Invalidate": true, "Import": true} {
			if failure != nil {
				st.answers[method] = answer{err: failure}
			}
		}
		malformedToken := keyring.NewSecret(got.Token.Reveal() + " ")
		for _, tok := range []keyring.Secret{malformedToken, got.Token, got.Token} { // the last one is spent, or fails
			_, err = m.Check(t.Context(), st, tok, now)
			errs = append(errs, err)
			_, err = m.Consume(t.Context(), st, tok, now)
			errs = append(errs, err)
			req := importRequest(tok.Reveal())
			req.Subject, req.Binding = who, secretBinding
			errs = append(errs, m.Import(t.Context(), st, req, now))
		}
		_, err = m.Invalidate(t.Context(), st, who, now)
		errs = append(errs, err)
		_, err = m.Invalidate(t.Context(), st, who+"\x00", now)
		errs = append(errs, err)
		_, err = m.Issue(t.Context(), st, token.IssueRequest{Subject: who, Binding: slices.Repeat(secretBinding, 100)}, now)
		errs = append(errs, err)
		r := st.made()[0].record
		r.IssuedAt = time.Time{}
		st.answers["Consume"] = answer{record: &r}
		_, err = m.Consume(t.Context(), st, got.Token, now)
		errs = append(errs, err)
	}
	refusals := 0
	for _, err := range errs {
		if err == nil {
			continue
		}
		refusals++
		for _, s := range append([]string{who, string(secretBinding)}, secrets...) {
			if strings.Contains(err.Error(), s) {
				t.Errorf("the error %q holds a secret or the subject", err)
			}
		}
	}
	if refusals < 15 {
		t.Fatalf("only %d calls failed: the paths are not covered", refusals)
	}
	for _, e := range log.logged() {
		text := fmt.Sprintf("%+v %#v", e, e)
		for _, s := range append([]string{string(secretBinding)}, secrets...) {
			if strings.Contains(text, s) {
				t.Errorf("the event %s holds a secret", e.Kind())
			}
		}
	}
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	for _, older := range []token.Older{token.RevokeOlder, token.KeepOlder} {
		s := newScene(t, older)
		tok := issue(t, s.m, s.st, subject)
		s.log.failWith(errors.New("sink is down"))
		got, issueErr := s.m.Issue(t.Context(), s.st, token.IssueRequest{Subject: "account-2"}, now)
		if !got.Token.IsZero() || !got.ExpiresAt.IsZero() {
			t.Error("Issue returned a token whose event was not recorded")
		}
		g, consumeErr := s.m.Consume(t.Context(), s.st, tok, now)
		if !isZeroGrant(g) {
			t.Errorf("Consume returned the grant %+v whose event was not recorded", g)
		}
		for _, err := range []error{issueErr, consumeErr} {
			if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, token.ErrInvalidToken) {
				t.Errorf("error = %v, want audit.ErrNotRecorded alone", err)
			}
		}
	}
}

// A broken sink changes no answer, and no error of the sink becomes one.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{errors.New("down"), token.ErrInvalidToken, fmt.Errorf("sink: %w", store.ErrNotFound), store.ErrDuplicate} {
		s := newScene(t, token.RevokeOlder)
		tok := issue(t, s.m, s.st, subject)
		s.log.failWith(cause)
		for _, v := range verifiers {
			for _, bad := range []string{"rst_ x", "rst_" + printable(t, 43)} {
				g, err := v.call(t.Context(), s.m, s.st, keyring.NewSecret(bad), now)
				if !errors.Is(err, token.ErrInvalidToken) || !errors.Is(err, audit.ErrNotRecorded) || !isZeroGrant(g) {
					t.Errorf("%s: (%+v, %v), want ErrInvalidToken and audit.ErrNotRecorded", v.name, g, err)
				}
				if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
					t.Errorf("%s: %v matches what the sink wrapped", v.name, err)
				}
			}
		}
		if _, err := s.m.Consume(t.Context(), s.st, tok, now); errors.Is(err, token.ErrInvalidToken) || !errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("a good token with a sink that answers %v: %v, want audit.ErrNotRecorded alone", cause, err)
		}
	}
}

// Removal of access is written first and stands, on a store that commits each
// method on its own.
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	s := newScene(t, token.RevokeOlder)
	spent, older := issue(t, s.m, s.st, "account-2"), issue(t, s.m, s.st, subject)
	s.log.failWith(errors.New("sink is down"))
	if _, err := s.m.Consume(t.Context(), s.st, spent, now); !errors.Is(err, audit.ErrNotRecorded) {
		t.Fatal(err)
	}
	if _, err := s.m.Issue(t.Context(), s.st, token.IssueRequest{Subject: subject}, now); !errors.Is(err, audit.ErrNotRecorded) {
		t.Fatal(err)
	}
	s.log.failWith(nil)
	for name, tok := range map[string]keyring.Secret{"the consumed token": spent, "the link that RevokeOlder ended": older} {
		g, err := s.m.Consume(t.Context(), s.st, tok, now)
		wantRefused(t, name, g, err)
	}
	// The token whose plaintext nobody has is the only live record.
	if n, err := s.m.Invalidate(t.Context(), s.st, subject, now); n != 1 || err != nil {
		t.Errorf("Invalidate = (%d, %v), want 1", n, err)
	}
}

// journal is a store with units: the committed calls are a list, and a unit
// replays them into a fresh memory store, runs on that, and adds its own calls
// when it commits.
type journal struct{ committed []func(token.Store) error }

func (j *journal) unit(tb testing.TB, fn func(token.Store) error) error {
	tb.Helper()
	bound := &journaled{Store: tokentest.NewMemoryStore()}
	for _, call := range j.committed {
		if err := call(bound.Store); err != nil {
			tb.Fatalf("a committed call fails again: %v", err)
		}
	}
	if err := fn(bound); err != nil {
		return err
	}
	j.committed = append(j.committed, bound.calls...)
	return nil
}

type journaled struct {
	token.Store
	calls []func(token.Store) error
}

func (s *journaled) do(call func(token.Store) error) error {
	err := call(s.Store)
	if err == nil {
		s.calls = append(s.calls, call)
	}
	return err
}

func (s *journaled) Replace(ctx context.Context, r token.Record, at time.Time) error {
	return s.do(func(st token.Store) error { return st.Replace(ctx, r, at) })
}

func (s *journaled) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, at time.Time) (r token.Record, err error) {
	err = s.do(func(st token.Store) (err error) { r, err = st.Consume(ctx, p, digests, at); return err })
	return r, err
}

// A spend that rides the caller's transaction rolls back with it: nothing was
// granted and nothing changed.
func TestLog_FailureInAUnitLeavesTheLink(t *testing.T) {
	t.Parallel()
	log := &spyLog{}
	cfg := config(t)
	cfg.Audit = log
	m := newManager(t, cfg)
	var j journal
	var tok keyring.Secret
	if err := j.unit(t, func(st token.Store) error { tok = issue(t, m, st, subject); return nil }); err != nil {
		t.Fatal(err)
	}
	spend := func() (g token.Grant, err error) {
		err = j.unit(t, func(st token.Store) (err error) { g, err = m.Consume(t.Context(), st, tok, now); return err })
		return g, err
	}
	log.failWith(errors.New("sink is down"))
	if g, err := spend(); !errors.Is(err, audit.ErrNotRecorded) || !isZeroGrant(g) {
		t.Fatalf("Consume over a broken sink = (%+v, %v)", g, err)
	}
	log.failWith(nil)
	g, err := spend()
	wantGrant(t, "the same token after the unit rolled back", subject, g, err)
	g, err = spend()
	wantRefused(t, "the token after a unit that committed", g, err)
}

type ctxKey struct{}

// The attack: disconnect after a guess, so that its event is never written.
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	for name, tok := range map[string]string{"Issue": "", "Consume": "", "Check": "rst_" + printable(t, 43), "a guess": "rst_" + printable(t, 43)} {
		s := newScene(t, token.RevokeOlder)
		good := issue(t, s.m, s.st, subject)
		if tok != "" {
			good = keyring.NewSecret(tok)
		}
		before := len(s.log.logged())
		ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), ctxKey{}, "request-1"), time.Hour)
		s.st.during = func(string) { cancel() }
		var err error
		switch name {
		case "Issue":
			_, err = s.m.Issue(ctx, s.st, token.IssueRequest{Subject: subject}, now)
		case "Check":
			_, err = s.m.Check(ctx, s.st, good, now)
		default:
			_, err = s.m.Consume(ctx, s.st, good, now)
		}
		if tok == "" && err != nil || tok != "" && !errors.Is(err, token.ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
		if ctx.Err() == nil {
			t.Fatalf("%s: the context was not canceled", name)
		}
		if got := len(s.log.logged()) - before; got != 1 {
			t.Fatalf("%s: %d events after a canceled request, want 1", name, got)
		}
		seen := s.log.ctxs[before]
		_, limited := seen.Deadline()
		if seen.Err() != nil || limited || seen.Value(ctxKey{}) != "request-1" {
			t.Errorf("%s: the logger got a context with error %v, a deadline %v, the value %v", name, seen.Err(), limited, seen.Value(ctxKey{}))
		}
	}
}
