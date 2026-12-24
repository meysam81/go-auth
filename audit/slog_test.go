package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

// stubHandler keeps what it is handed and answers with err.
type stubHandler struct {
	level slog.Leveler
	err   error

	mu       sync.Mutex
	records  []slog.Record
	contexts []context.Context
}

func (h *stubHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }
func (h *stubHandler) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h *stubHandler) WithGroup(string) slog.Handler                { return h }

func (h *stubHandler) Handle(ctx context.Context, r slog.Record) error { //nolint:gocritic // slog.Handler's signature
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	h.contexts = append(h.contexts, ctx)
	return h.err
}

func newSlog(t *testing.T, h slog.Handler) *audit.Slog {
	t.Helper()
	s, err := audit.NewSlog(slog.New(h))
	if err != nil {
		t.Fatalf("NewSlog: %v", err)
	}
	return s
}

func TestNewSlog_RefusesNil(t *testing.T) {
	t.Parallel()
	for name, l := range map[string]*slog.Logger{"nil": nil, "zero": new(slog.Logger)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if s, err := audit.NewSlog(l); err == nil || s != nil {
				t.Errorf("NewSlog = %v, %v; want nil and an error", s, err)
			}
		})
	}
}

// A deployment must not begin by recording nothing (CWE-778).
func TestNewSlog_RefusesHandlerOffAtInfo(t *testing.T) {
	t.Parallel()
	for level, ok := range map[slog.Level]bool{
		slog.LevelError:    false,
		slog.LevelWarn:     false,
		slog.LevelInfo + 1: false,
		slog.LevelInfo:     true,
		slog.LevelDebug:    true,
	} {
		t.Run(level.String(), func(t *testing.T) {
			t.Parallel()
			s, err := audit.NewSlog(slog.New(&stubHandler{level: level}))
			if (err == nil) != ok || (s != nil) != ok {
				t.Errorf("NewSlog = %v, %v; want accepted: %t", s, err, ok)
			}
		})
	}
}

func TestSlog_ZeroValueFailsLog(t *testing.T) {
	t.Parallel()
	s := new(audit.Slog)
	if err := s.Log(t.Context(), audit.PasswordSucceeded{}); err == nil {
		t.Error("the zero Slog reported an event as recorded")
	}
	if got := s.Dropped(); got != 0 {
		t.Errorf("Dropped = %d, want 0", got)
	}
}

func TestSlog_SinkErrorFailsLog(t *testing.T) {
	t.Parallel()
	errSink := errors.New("disk full")
	s := newSlog(t, &stubHandler{level: slog.LevelInfo, err: errSink})
	for _, e := range []audit.Event{audit.PasswordSucceeded{}, audit.StepUpMarked{}} {
		if err := s.Log(t.Context(), e); !errors.Is(err, errSink) {
			t.Errorf("%s: Log = %v, want the handler's error", e.Kind(), err)
		}
		if err := audit.Record(t.Context(), s, e); !errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("%s: Record = %v, want ErrNotRecorded", e.Kind(), err)
		}
	}
	if got := s.Dropped(); got != 0 {
		t.Errorf("Dropped = %d, want 0: a failed event is not a dropped one", got)
	}
}

// Were a dropped level an error, changing a log level would stop every sign-in.
func TestSlog_DisabledLevelDropsAndCounts(t *testing.T) {
	t.Parallel()
	level := new(slog.LevelVar)
	h := &stubHandler{level: level}
	s := newSlog(t, h)

	for i, step := range []struct {
		level   slog.Level
		event   audit.Event
		handled int
		dropped uint64
	}{
		{slog.LevelWarn, audit.PasswordSucceeded{}, 0, 1},
		{slog.LevelWarn, audit.StepUpMarked{}, 1, 1},
		{slog.LevelError, audit.StepUpMarked{}, 1, 2},
		{slog.LevelInfo, audit.PasswordSucceeded{}, 2, 2},
	} {
		level.Set(step.level)
		if err := s.Log(t.Context(), step.event); err != nil {
			t.Errorf("step %d: Log = %v, want nil", i, err)
		}
		if len(h.records) != step.handled || s.Dropped() != step.dropped {
			t.Errorf("step %d: %d handled and %d dropped, want %d and %d",
				i, len(h.records), s.Dropped(), step.handled, step.dropped)
		}
	}
	if len(h.records) != 2 {
		t.Fatal("not every enabled event was handled")
	}
	for i, want := range []slog.Level{slog.LevelWarn, slog.LevelInfo} {
		if got := h.records[i].Level; got != want {
			t.Errorf("record %d is at %s, want %s", i, got, want)
		}
		if h.records[i].Time.IsZero() {
			t.Errorf("record %d has no time", i)
		}
	}
}

// jsonLines writes events through the adapter as JSON lines without a time.
func jsonLines(t *testing.T, events ...audit.Event) []byte {
	t.Helper()
	var out bytes.Buffer
	s := newSlog(t, slog.NewJSONHandler(&out, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	for _, e := range events {
		if err := s.Log(t.Context(), e); err != nil {
			t.Fatalf("%s: %v", e.Kind(), err)
		}
	}
	return out.Bytes()
}

// Alerting is built on these names, so they are compared byte for byte with a
// file written from the contract. There is no flag that rewrites the file.
func TestSlog_AttributeNames(t *testing.T) {
	t.Parallel()
	golden, err := os.ReadFile("testdata/slog.golden")
	if err != nil {
		t.Fatal(err)
	}
	events := make([]audit.Event, 0, len(allEvents))
	for _, c := range allEvents {
		events = append(events, c.populated)
	}
	got := bytes.Split(jsonLines(t, events...), []byte("\n"))
	want := bytes.Split(golden, []byte("\n"))
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d", len(got), len(want))
	}
	names := map[string]bool{}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("line %d:\n got %s\nwant %s", i+1, got[i], want[i])
		}
		if len(got[i]) == 0 {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal(got[i], &line); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		for name := range line {
			names[name] = true
		}
	}
	contract := strings.Fields(`level msg event
		subject family replaced methods reason generation replayed kept count purpose budget scope
		decision remaining class action credential_ref user_verified counter_regressed new matched
		provider`)
	slices.Sort(contract)
	if used := slices.Sorted(maps.Keys(names)); !slices.Equal(used, contract) {
		t.Errorf("attribute names:\n%v\nwant:\n%v", used, contract)
	}
}

func TestSlog_EmptyFieldsOmitted(t *testing.T) {
	t.Parallel()
	always := map[string]any{
		"Count": 0.0, "Remaining": 0.0, "Generation": 0.0,
		"Replayed": false, "Matched": false, "UserVerified": false, "CounterRegressed": false, "New": false,
	}
	attribute := map[string]string{
		"Count": "count", "Remaining": "remaining", "Generation": "generation", "Replayed": "replayed",
		"Matched": "matched", "UserVerified": "user_verified", "CounterRegressed": "counter_regressed", "New": "new",
	}
	check := func(e audit.Event, kind string, refusal bool, fields []string) {
		want := map[string]any{"level": "INFO", "msg": kind, "event": kind}
		if refusal {
			want["level"] = "WARN"
		}
		for _, f := range fields {
			if value, ok := always[f]; ok {
				want[attribute[f]] = value
			}
		}
		var got map[string]any
		if err := json.Unmarshal(jsonLines(t, e), &got); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s: wrote %v, want %v", kind, got, want)
		}
	}
	for _, c := range allEvents {
		check(c.zero, c.kind, c.refusal, c.fields)
	}
	check(audit.SessionMinted{Methods: []amr.Method{}}, "session_minted", false, nil)
}

// attrs returns the attributes of a record by name.
func attrs(r *slog.Record) map[string]slog.Value {
	m := map[string]slog.Value{}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value
		return true
	})
	return m
}

// A handler may keep a record after Log returned.
func TestSlog_MethodsAreACopy(t *testing.T) {
	t.Parallel()
	h := &stubHandler{level: slog.LevelInfo}
	methods := []amr.Method{amr.PWD, amr.OTP}
	if err := newSlog(t, h).Log(t.Context(), audit.ChallengeCompleted{Methods: methods}); err != nil {
		t.Fatal(err)
	}
	methods[0] = amr.HWK
	got, ok := attrs(&h.records[0])["methods"].Any().([]string)
	if !ok || !slices.Equal(got, []string{"pwd", "otp"}) {
		t.Errorf("methods = %v (a []string: %t), want [pwd otp]", got, ok)
	}
}

func TestSlog_HandlerSeesRequestFacts(t *testing.T) {
	t.Parallel()
	h := &stubHandler{level: slog.LevelInfo}
	ctx := context.WithValue(t.Context(), ctxKey{}, "request-1")
	if err := audit.Record(ctx, newSlog(t, h), audit.PasswordSucceeded{}); err != nil {
		t.Fatal(err)
	}
	if got := h.contexts[0].Value(ctxKey{}); got != "request-1" {
		t.Errorf("the handler sees %v on the context, want request-1", got)
	}

	var out bytes.Buffer
	l, err := audit.NewSlog(slog.New(slog.NewJSONHandler(&out, nil)).With("service", "accounts"))
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(ctx, l, audit.PasswordSucceeded{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"service":"accounts"`) {
		t.Errorf("an attribute of slog.With is lost: %s", out.String())
	}
}

// Enabled sees the context too: a handler may choose the level per request.
type contextLevelHandler struct{ *stubHandler }

func (contextLevelHandler) Enabled(ctx context.Context, _ slog.Level) bool {
	return ctx.Value(ctxKey{}) == nil
}

func TestSlog_EnabledSeesTheContext(t *testing.T) {
	t.Parallel()
	s := newSlog(t, contextLevelHandler{&stubHandler{level: slog.LevelInfo}})
	if err := s.Log(context.WithValue(t.Context(), ctxKey{}, "quiet"), audit.StepUpMarked{}); err != nil {
		t.Fatal(err)
	}
	if got := s.Dropped(); got != 1 {
		t.Errorf("Dropped = %d, want 1", got)
	}
}

// Types that satisfy Event by embedding one, which Go cannot prevent.
type (
	foreignEvent struct {
		password string
		audit.StepUpLifted
	}
	foreignInterface struct{ audit.Event }
	foreignEmpty     struct{ audit.StepUpLifted }
)

// The vocabulary is closed: what is not one of its structs is refused, not
// written with a field nobody reviewed (CWE-532).
func TestSlog_RefusesForeignEvent(t *testing.T) {
	t.Parallel()
	for name, e := range map[string]audit.Event{
		"embedding with a field":  foreignEvent{password: "hunter2"},
		"embedding":               foreignEmpty{},
		"embedding the interface": foreignInterface{audit.StepUpLifted{}},
		"pointer to an event":     &audit.SessionRevoked{Subject: "sub-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &stubHandler{level: slog.LevelInfo}
			s := newSlog(t, h)
			err := s.Log(t.Context(), e)
			if got := s.Dropped(); got != 0 {
				t.Errorf("Dropped = %d, want 0", got)
			}
			if err == nil || len(h.records) != 0 {
				t.Errorf("Log = %v with %d records, want an error and none", err, len(h.records))
			}
			if err != nil && strings.Contains(err.Error(), "hunter2") {
				t.Errorf("the error carries the field's value: %v", err)
			}
		})
	}
}

// An event that is not there is an error, as any other unusable event is, and
// not a panic on a security path (CWE-476). The level does not matter.
func TestSlog_NilEventIsAnError(t *testing.T) {
	t.Parallel()
	for name, e := range map[string]audit.Event{
		"nil":         nil,
		"nil pointer": (*audit.SessionRevoked)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &stubHandler{level: slog.LevelInfo}
			s := newSlog(t, h)
			if err := s.Log(t.Context(), e); err == nil || len(h.records) != 0 {
				t.Errorf("Log = %v with %d records, want an error and none", err, len(h.records))
			}
		})
	}
}

// What is not one of the package's structs is refused whatever the handler's
// level is at that moment: it is a programming error, not a dropped event.
func TestSlog_RefusesForeignEventAtADisabledLevel(t *testing.T) {
	t.Parallel()
	level := new(slog.LevelVar)
	s := newSlog(t, &stubHandler{level: level})
	level.Set(slog.LevelError)
	err := s.Log(t.Context(), &audit.SessionRevoked{Subject: "sub-1"})
	if err == nil || s.Dropped() != 0 {
		t.Errorf("Log = %v with %d dropped, want an error and 0", err, s.Dropped())
	}
}

func TestSlog_ConcurrentDropsAreCounted(t *testing.T) {
	t.Parallel()
	const workers, each = 32, 200
	level := new(slog.LevelVar)
	h := &stubHandler{level: level}
	s := newSlog(t, h)

	var logging, flipping sync.WaitGroup
	var stop atomic.Bool
	flipping.Go(func() {
		for !stop.Load() {
			level.Set(slog.LevelWarn)
			level.Set(slog.LevelInfo)
		}
	})
	for range workers {
		logging.Go(func() {
			for range each {
				if err := s.Log(t.Context(), audit.PasswordSucceeded{}); err != nil {
					t.Errorf("Log: %v", err)
				}
			}
		})
	}
	logging.Wait()
	stop.Store(true)
	flipping.Wait()

	if got := uint64(len(h.records)) + s.Dropped(); got != workers*each {
		t.Errorf("%d handled + %d dropped = %d, want %d", len(h.records), s.Dropped(), got, workers*each)
	}
}
