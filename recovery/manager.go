package recovery

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	maxSubject = 255
	minCount   = 8
	maxCount   = 20
)

// Config of a Manager. Every field is required and has no default.
type Config struct {
	// Ring makes the digests, under the purpose recovery.code.
	Ring *keyring.Ring
	// Audit receives every generation, removal, spent code and refusal; pass
	// audit.Discard() to record nothing.
	Audit audit.Logger
	// Count is how many codes a sheet has: 8 to 20.
	Count int
	// Method is the application's name for a spent code: not empty, and none of
	// the library's own. The application's amr.Policy classifies it.
	Method amr.Method
}

// Manager generates, checks and spends codes. It is immutable and safe for
// concurrent use. Every method of a nil or zero Manager returns an error.
type Manager struct {
	ring   *keyring.Ring
	audit  audit.Logger
	count  int
	method amr.Method
}

// New validates cfg. The error names the field and the rule.
func New(cfg Config) (*Manager, error) {
	if cfg.Ring.ActiveID() == "" {
		return nil, errors.New("recovery: Config.Ring is required: a nil or zero ring has no key")
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("recovery: Config.Audit: %w", err)
	}
	if cfg.Count < minCount || cfg.Count > maxCount {
		return nil, fmt.Errorf("recovery: Config.Count is %d, not between %d and %d", cfg.Count, minCount, maxCount)
	}
	switch cfg.Method {
	case "":
		return nil, errors.New("recovery: Config.Method is required")
	case amr.PWD, amr.OTP, amr.HWK, amr.SWK, amr.MFA, amr.FED:
		return nil, fmt.Errorf("recovery: Config.Method is %q, which names another proof", cfg.Method)
	}
	return &Manager{ring: cfg.Ring, audit: cfg.Audit, count: cfg.Count, method: cfg.Method}, nil
}

// ready refuses what no method can work with, before anything is read, and
// returns now to the microsecond, the precision a store keeps. A zero now is one
// after that too: on a sheet or a spent code it reads as never.
func (m *Manager) ready(op string, haveStore bool, subject string, now time.Time) (time.Time, error) {
	now = now.Truncate(time.Microsecond)
	switch {
	case m == nil || m.ring == nil:
		return now, fmt.Errorf("recovery: %s: the Manager is nil or was not made by New", op)
	case !haveStore:
		return now, fmt.Errorf("recovery: %s: the store is nil", op)
	case now.IsZero():
		return now, fmt.Errorf("recovery: %s: now is the zero time", op)
	case subject == "":
		return now, fmt.Errorf("recovery: %s: the subject is empty", op)
	case len(subject) > maxSubject:
		return now, fmt.Errorf("recovery: %s: the subject is longer than %d bytes", op, maxSubject)
	case !utf8.ValidString(subject):
		return now, fmt.Errorf("recovery: %s: the subject is not valid UTF-8", op)
	case strings.IndexByte(subject, 0) >= 0:
		return now, fmt.Errorf("recovery: %s: the subject holds a NUL byte", op)
	}
	return now, nil
}
