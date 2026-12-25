package totp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	maxIssuer     = 64
	maxSubject    = 255
	minPendingTTL = time.Minute
	maxPendingTTL = 30 * time.Minute
	minFailures   = 5
	maxFailures   = 100
)

// Config of a Manager. Every field is required and has no default.
type Config struct {
	// Ring seals the secrets, under the purpose totp.secret.
	Ring *keyring.Ring
	// Audit receives every enrolment, confirmation, removal, accepted code and
	// refusal; pass audit.Discard() to record nothing.
	Audit audit.Logger
	// Issuer is what authenticator apps show beside the account: 1 to 64 bytes
	// without a colon.
	Issuer string
	// PendingTTL is how long an enrolment waits for its first code: 1 to 30
	// minutes.
	PendingTTL time.Duration
	// MaxFailures is how many consecutive failures disable a secret: 5 to 100.
	MaxFailures int
}

// Manager applies the fixed profile: HMAC-SHA-1, 6 digits, 30 s, one step
// either side. It is immutable and safe for concurrent use. Every method of a
// nil or zero Manager returns an error.
type Manager struct {
	ring        *keyring.Ring
	audit       audit.Logger
	issuer      string
	ttl         time.Duration
	maxFailures int
}

// New validates cfg. The error names the field and the rule.
func New(cfg Config) (*Manager, error) {
	if cfg.Ring.ActiveID() == "" {
		return nil, errors.New("totp: Config.Ring is required: a nil or zero ring has no key")
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("totp: Config.Audit: %w", err)
	}
	if cfg.Issuer == "" || len(cfg.Issuer) > maxIssuer || strings.Contains(cfg.Issuer, ":") {
		return nil, fmt.Errorf("totp: Config.Issuer is not 1 to %d bytes without a colon", maxIssuer)
	}
	if cfg.PendingTTL < minPendingTTL || cfg.PendingTTL > maxPendingTTL {
		return nil, fmt.Errorf("totp: Config.PendingTTL is %v, not between %v and %v", cfg.PendingTTL, minPendingTTL, maxPendingTTL)
	}
	if cfg.MaxFailures < minFailures || cfg.MaxFailures > maxFailures {
		return nil, fmt.Errorf("totp: Config.MaxFailures is %d, not between %d and %d", cfg.MaxFailures, minFailures, maxFailures)
	}
	return &Manager{ring: cfg.Ring, audit: cfg.Audit, issuer: cfg.Issuer, ttl: cfg.PendingTTL, maxFailures: cfg.MaxFailures}, nil
}

// ready refuses what no method can work with, before anything is read, and
// returns now to the microsecond, the precision a store keeps. A zero now is
// one after that too: against it a pending secret never expires.
func (m *Manager) ready(op string, haveStore bool, subject string, now time.Time) (time.Time, error) {
	now = now.Truncate(time.Microsecond)
	switch {
	case m == nil || m.ring == nil:
		return now, fmt.Errorf("totp: %s: the Manager is nil or was not made by New", op)
	case !haveStore:
		return now, fmt.Errorf("totp: %s: the store is nil", op)
	case now.IsZero():
		return now, fmt.Errorf("totp: %s: now is the zero time", op)
	case subject == "":
		return now, fmt.Errorf("totp: %s: the subject is empty", op)
	case len(subject) > maxSubject:
		return now, fmt.Errorf("totp: %s: the subject is longer than %d bytes", op, maxSubject)
	case !utf8.ValidString(subject):
		return now, fmt.Errorf("totp: %s: the subject is not valid UTF-8", op)
	case strings.IndexByte(subject, 0) >= 0:
		return now, fmt.Errorf("totp: %s: the subject holds a NUL byte", op)
	}
	return now, nil
}

// record logs the events of one call, every one of them also when an earlier one
// failed, and joins what failed.
func (m *Manager) record(ctx context.Context, events ...audit.Event) error {
	var failed error
	for _, e := range events {
		failed = errors.Join(failed, audit.Record(ctx, m.audit, e))
	}
	return failed
}
