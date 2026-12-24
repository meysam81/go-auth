package audit_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

func ExampleNewSlog() {
	handler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{} // for a stable output here; keep it in an application
			}
			return a
		},
	})
	logger, err := audit.NewSlog(slog.New(handler))
	if err != nil {
		fmt.Println(err)
		return
	}

	// The primitives emit; an application only passes the logger to them.
	ctx := context.Background()
	for _, e := range []audit.Event{
		audit.SessionMinted{Subject: "42", Family: "f1", Methods: []amr.Method{amr.PWD, amr.OTP}},
		audit.TOTPRefused{Subject: "42", Reason: audit.ReasonReplayed},
	} {
		if err := audit.Record(ctx, logger, e); err != nil {
			fmt.Println(err)
		}
	}
	fmt.Println("dropped:", logger.Dropped())
	// Output:
	// level=INFO msg=session_minted event=session_minted subject=42 family=f1 methods="[pwd otp]"
	// level=WARN msg=totp_refused event=totp_refused subject=42 reason=replayed
	// dropped: 0
}

type requestIDKey struct{}

// lineLogger is an application's own logger. The default arm records the kind
// of an event it does not know: the vocabulary grows in minor releases.
type lineLogger struct{}

func (lineLogger) Log(ctx context.Context, e audit.Event) error {
	request := ctx.Value(requestIDKey{})
	var err error
	switch e := e.(type) {
	case audit.SessionReuseDetected:
		_, err = fmt.Printf("%v ALERT %s: subject %s\n", request, e.Kind(), e.Subject)
	default:
		_, err = fmt.Printf("%v %s\n", request, e.Kind())
	}
	return err
}

func ExampleLogger() {
	// The application's middleware puts the request facts on the context.
	ctx := context.WithValue(context.Background(), requestIDKey{}, "req-7")
	for _, e := range []audit.Event{
		audit.SessionReuseDetected{Subject: "42", Family: "f1"},
		audit.SessionRevoked{Subject: "42", Family: "f1"},
	} {
		if err := audit.Record(ctx, lineLogger{}, e); err != nil {
			fmt.Println(err)
		}
	}
	// Output:
	// req-7 ALERT session_reuse_detected: subject 42
	// req-7 session_revoked
}

// brokenSink is a logger whose sink is down.
type brokenSink struct{}

func (brokenSink) Log(context.Context, audit.Event) error { return errors.New("sink unreachable") }

func ExampleRecord() {
	errInvalidCode := errors.New("example: invalid code")

	// A refusal whose event cannot be recorded is still that refusal.
	err := errors.Join(errInvalidCode, audit.Record(context.Background(), brokenSink{},
		audit.TOTPRefused{Subject: "42", Reason: audit.ReasonUnknown}))

	fmt.Println("refused:", errors.Is(err, errInvalidCode))
	fmt.Println("not recorded:", errors.Is(err, audit.ErrNotRecorded))
	// Output:
	// refused: true
	// not recorded: true
}
