package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
)

// Loggers of every kind whose nil value sits inside a non-nil interface.
type (
	ptrLogger    struct{ calls int }
	mapLogger    map[string]int
	sliceLogger  []int
	funcLogger   func(context.Context, audit.Event) error
	chanLogger   chan audit.Event
	structLogger struct{}
)

func (l *ptrLogger) Log(context.Context, audit.Event) error       { l.calls++; return nil }
func (mapLogger) Log(context.Context, audit.Event) error          { return nil }
func (sliceLogger) Log(context.Context, audit.Event) error        { return nil }
func (f funcLogger) Log(ctx context.Context, e audit.Event) error { return f(ctx, e) }
func (chanLogger) Log(context.Context, audit.Event) error         { return nil }
func (structLogger) Log(context.Context, audit.Event) error       { return nil }

// A typed nil passes a comparison with nil and panics at the first event, on a
// security path (CWE-476).
func TestRequire_RefusesTypedNilLogger(t *testing.T) {
	t.Parallel()
	for name, l := range map[string]audit.Logger{
		"untyped nil": nil,
		"pointer":     (*ptrLogger)(nil),
		"map":         mapLogger(nil),
		"slice":       sliceLogger(nil),
		"func":        funcLogger(nil),
		"chan":        chanLogger(nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := audit.Require(l)
			if err == nil {
				t.Fatal("Require accepted a nil logger")
			}
			if errors.Is(err, audit.ErrNotRecorded) {
				t.Errorf("a wiring error matches ErrNotRecorded: %v", err)
			}
			if !strings.HasPrefix(err.Error(), "audit: ") {
				t.Errorf("error %q lacks the package prefix", err)
			}
		})
	}
}

func TestRequire_AcceptsUsableLogger(t *testing.T) {
	t.Parallel()
	for name, l := range map[string]audit.Logger{
		"pointer": &ptrLogger{},
		"map":     mapLogger{},
		"slice":   sliceLogger{},
		"func":    funcLogger(func(context.Context, audit.Event) error { return nil }),
		"chan":    make(chanLogger),
		"struct":  structLogger{},
		"Discard": audit.Discard(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := audit.Require(l); err != nil {
				t.Errorf("Require: %v", err)
			}
		})
	}
}

func TestDiscard_RecordsNothingAndNeverFails(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, c := range allEvents {
		for _, ctx := range []context.Context{t.Context(), ended} {
			if err := audit.Discard().Log(ctx, c.populated); err != nil {
				t.Errorf("%s: %v", c.kind, err)
			}
		}
	}
}

type ctxKey struct{}

// A caller who disconnects after a guess must not thereby erase the event of
// the guess (CWE-778).
func TestRecord_LoggerSeesNoCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.WithValue(t.Context(), ctxKey{}, "request-1")
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	cancel()
	if ctx.Err() == nil {
		t.Fatal("the caller's context has not ended")
	}
	called := false
	l := funcLogger(func(ctx context.Context, _ audit.Event) error {
		called = true
		if got := ctx.Value(ctxKey{}); got != "request-1" {
			t.Errorf("the caller's value is %v, want request-1", got)
		}
		if ctx.Done() != nil {
			t.Error("Done is not nil")
		}
		if err := ctx.Err(); err != nil {
			t.Errorf("Err = %v", err)
		}
		if at, ok := ctx.Deadline(); ok {
			t.Errorf("the logger sees the deadline %v", at)
		}
		return ctx.Err()
	})
	if err := audit.Record(ctx, l, audit.PasswordSucceeded{}); err != nil {
		t.Errorf("Record: %v", err)
	}
	if !called {
		t.Error("the logger was not called")
	}
}

func TestRecord_PassesTheEventOnce(t *testing.T) {
	t.Parallel()
	want := audit.TokenRefused{Purpose: "purpose-1", Reason: audit.ReasonExpired}
	var got []audit.Event
	l := funcLogger(func(_ context.Context, e audit.Event) error {
		got = append(got, e)
		return nil
	})
	if err := audit.Record(t.Context(), l, want); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(got) != 1 || got[0] != audit.Event(want) {
		t.Errorf("the logger received %v, want %v once", got, want)
	}
}

var (
	errRefused = errors.New("example: invalid credential") // stands for a verification sentinel
	errOther   = errors.New("example: another refusal")
)

type sinkError struct{ code int }

func (e *sinkError) Error() string { return fmt.Sprintf("sink answered %d", e.code) }

// failing returns a logger whose every call fails with err.
func failing(err error) audit.Logger {
	return funcLogger(func(context.Context, audit.Event) error { return err })
}

// A sink error that wraps a verification sentinel would turn an outage of the
// sink into a verdict about the caller (CWE-393).
func TestRecord_ErrorMatchesNotRecordedOnly(t *testing.T) {
	t.Parallel()
	typed := &sinkError{code: 503}
	for name, tc := range map[string]struct {
		sink  error
		inner []error
	}{
		"wraps a verification sentinel": {fmt.Errorf("write: %w", errRefused), []error{errRefused}},
		"wraps a cancellation":          {fmt.Errorf("write: %w", context.Canceled), []error{context.Canceled}},
		"typed":                         {typed, []error{typed}},
		"joined":                        {errors.Join(errRefused, typed), []error{errRefused, typed}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := audit.Record(t.Context(), failing(tc.sink), audit.PasswordSucceeded{})
			if !errors.Is(err, audit.ErrNotRecorded) {
				t.Fatalf("Record = %v, want ErrNotRecorded", err)
			}
			for _, inner := range tc.inner {
				if errors.Is(err, inner) {
					t.Errorf("the error matches the sink's %v", inner)
				}
			}
			if target := new(sinkError); errors.As(err, &target) {
				t.Errorf("the error yields the sink's typed error %v", target)
			}
			if !strings.Contains(err.Error(), tc.sink.Error()) {
				t.Errorf("error %q does not say what the sink said: %q", err, tc.sink)
			}
		})
	}
}

// A sink that returns a nil pointer in a non-nil error has still failed, and
// asking such an error for its text must not panic on a security path (CWE-476).
func TestRecord_TypedNilSinkErrorIsNotRecorded(t *testing.T) {
	t.Parallel()
	err := audit.Record(t.Context(), failing((*sinkError)(nil)), audit.PasswordSucceeded{})
	if !errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("Record = %v, want ErrNotRecorded", err)
	}
}

// An outage of the sink changes no answer: the refusal keeps its one sentinel.
func TestRecord_JoinedToARefusalKeepsItsSentinel(t *testing.T) {
	t.Parallel()
	sink := failing(fmt.Errorf("write: %w", errOther))
	refused := audit.TokenRefused{Purpose: "purpose-1", Reason: audit.ReasonUnknown}
	err := errors.Join(errRefused, audit.Record(t.Context(), sink, refused))
	if !errors.Is(err, errRefused) {
		t.Errorf("%v lost the refusal", err)
	}
	if !errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("%v does not match ErrNotRecorded", err)
	}
	if errors.Is(err, errOther) {
		t.Errorf("%v matches a second sentinel", err)
	}
}

// A raw credential id in a log links the line to one person's authenticator
// (OWASP ASVS 16.2.5).
func TestCredentialRef_IsNotTheID(t *testing.T) {
	t.Parallel()
	refFormat := regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	seen := map[string]int{}
	for _, size := range []int{0, 1, 16, 32, 1023} {
		id := bytes.Repeat([]byte{0xa7}, size)
		before := bytes.Clone(id)
		ref := audit.CredentialRef(id)
		if !refFormat.MatchString(ref) {
			t.Errorf("%d bytes: %q is not 22 characters of unpadded base64url", size, ref)
		}
		if again := audit.CredentialRef(id); again != ref {
			t.Errorf("%d bytes: %q, then %q", size, ref, again)
		}
		if !bytes.Equal(id, before) {
			t.Errorf("%d bytes: the id was modified", size)
		}
		if other, dup := seen[ref]; dup {
			t.Errorf("ids of %d and %d bytes share the reference %q", size, other, ref)
		}
		seen[ref] = size
		if size == 0 {
			continue
		}
		for _, form := range []string{
			base64.RawURLEncoding.EncodeToString(id), base64.RawStdEncoding.EncodeToString(id),
			hex.EncodeToString(id), string(id),
		} {
			// One byte encodes to two characters, which any reference may
			// contain by chance; the comparison is still exact.
			if ref == form || (size >= 16 && (strings.Contains(ref, form) || strings.Contains(form, ref))) {
				t.Errorf("%d bytes: the reference %q shows the id %q", size, ref, form)
			}
		}
		for _, at := range []int{0, size - 1} {
			flipped := bytes.Clone(id)
			flipped[at] ^= 1
			if audit.CredentialRef(flipped) == ref {
				t.Errorf("%d bytes: flipping a bit of byte %d leaves the reference unchanged", size, at)
			}
		}
	}
}

// Each digest is the first 16 bytes of what `openssl dgst -sha256` prints for
// the id, not a value taken from this package. The test encodes it: unpadded
// base64url.
func TestCredentialRef_KnownAnswers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id     string
		digest [16]byte
	}{
		{"", [16]byte{
			0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
			0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
		}},
		{"credential", [16]byte{
			0xe2, 0x65, 0xb6, 0xf5, 0x64, 0x60, 0x1a, 0x1f,
			0xe8, 0xdc, 0x42, 0x78, 0x5c, 0xd1, 0x8a, 0x86,
		}},
		{"cred-1", [16]byte{
			0xd9, 0xb9, 0x07, 0x42, 0x14, 0x6d, 0xc2, 0x86,
			0x26, 0xb7, 0xac, 0x4e, 0xa8, 0x8a, 0x3e, 0x2e,
		}},
		{"\x00\x01\x02\x03", [16]byte{
			0x05, 0x4e, 0xde, 0xc1, 0xd0, 0x21, 0x1f, 0x62,
			0x4f, 0xed, 0x0c, 0xbc, 0xa9, 0xd4, 0xf9, 0x40,
		}},
	} {
		want := base64.RawURLEncoding.EncodeToString(tc.digest[:])
		if got := audit.CredentialRef([]byte(tc.id)); got != want {
			t.Errorf("CredentialRef(%q) = %q, want %q", tc.id, got, want)
		}
	}
	if audit.CredentialRef(nil) != audit.CredentialRef([]byte{}) {
		t.Error("a nil and an empty id differ")
	}
}
