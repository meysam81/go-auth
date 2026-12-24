package token

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	maxPurpose = 48
	maxPrefix  = 32
	maxSubject = 255
	maxBinding = 1 << 10
	minTTL     = time.Minute
	maxTTL     = 30 * 24 * time.Hour
)

// Purpose names what a token is for: 1 to 48 lowercase letters, digits, '.',
// '-', '_', starting with a letter. A digest never crosses purposes.
type Purpose string

func (p Purpose) valid() bool {
	if p == "" || len(p) > maxPurpose || p[0] < 'a' || p[0] > 'z' {
		return false
	}
	for i := range len(p) {
		if c := p[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// Older says what issuing does to a subject's live tokens of the same purpose.
type Older uint8

const (
	// OlderUnset is the zero value; New refuses it.
	OlderUnset Older = iota
	// RevokeOlder ends the older tokens, so each Issue leaves one live token per
	// subject. An Import ends none: after one, two can be live until the next
	// Issue.
	RevokeOlder
	// KeepOlder lets tokens live beside each other.
	KeepOlder
)

// Config of a Manager: one Manager per purpose.
type Config struct {
	// Ring makes the digests a store sees. It is required.
	Ring *keyring.Ring
	// Audit receives every issue, spend and refusal. It is required; pass
	// audit.Discard() to record nothing.
	Audit audit.Logger
	// Purpose is required.
	Purpose Purpose
	// TTL is how long an issued token lives. It is required, 1 minute to 30 days.
	TTL time.Duration
	// Older is required.
	Older Older
	// Prefix starts every token, so that secret scanners and log redaction
	// recognize one: at most 32 of letters, digits, '_', '-'; "" is none.
	Prefix string
}

// Manager issues and verifies the tokens of one purpose. It is immutable and
// safe for concurrent use. Every method of a nil or zero Manager returns an
// error.
type Manager struct {
	ring    *keyring.Ring
	audit   audit.Logger
	purpose Purpose
	digests keyring.Purpose
	ttl     time.Duration
	older   Older
	prefix  string
}

// New validates cfg. The error names the field and the rule.
func New(cfg Config) (*Manager, error) {
	if cfg.Ring.ActiveID() == "" {
		return nil, errors.New("token: Config.Ring is required: a nil or zero ring has no key")
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("token: Config.Audit: %w", err)
	}
	if !cfg.Purpose.valid() {
		return nil, fmt.Errorf("token: Config.Purpose is not 1 to %d of lowercase letters, digits, '.', '-', '_', starting with a letter", maxPurpose)
	}
	if cfg.TTL < minTTL || cfg.TTL > maxTTL {
		return nil, fmt.Errorf("token: Config.TTL is %v, not between %v and %v", cfg.TTL, minTTL, maxTTL)
	}
	if cfg.Older != RevokeOlder && cfg.Older != KeepOlder {
		return nil, errors.New("token: Config.Older is neither RevokeOlder nor KeepOlder")
	}
	if !validPrefix(cfg.Prefix) {
		return nil, fmt.Errorf("token: Config.Prefix is not at most %d of letters, digits, '_', '-'", maxPrefix)
	}
	return &Manager{
		ring:    cfg.Ring,
		audit:   cfg.Audit,
		purpose: cfg.Purpose,
		digests: keyring.Purpose("token." + string(cfg.Purpose)),
		ttl:     cfg.TTL,
		older:   cfg.Older,
		prefix:  cfg.Prefix,
	}, nil
}

func validPrefix(s string) bool {
	if len(s) > maxPrefix {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ready refuses what no method can work with, before anything is read. With a
// zero now every expired token would pass as live, and a used_at written as
// zero would spend nothing.
func (m *Manager) ready(op string, haveStore bool, now time.Time) error {
	switch {
	case m == nil || m.ring == nil:
		return fmt.Errorf("token: %s: the Manager is nil or was not made by New", op)
	case !haveStore:
		return fmt.Errorf("token: %s: the store is nil", op)
	case now.IsZero():
		return fmt.Errorf("token: %s: now is the zero time", op)
	}
	return nil
}

// checkSubject holds one rule for every database: PostgreSQL text refuses
// invalid UTF-8 and NUL, and SQLite accepts both. An empty subject would make an
// invalidation of nobody report success. The error never repeats the subject.
func checkSubject(op, subject string) error {
	switch {
	case subject == "":
		return fmt.Errorf("token: %s: the subject is empty", op)
	case len(subject) > maxSubject:
		return fmt.Errorf("token: %s: the subject is longer than %d bytes", op, maxSubject)
	case !utf8.ValidString(subject):
		return fmt.Errorf("token: %s: the subject is not valid UTF-8", op)
	case strings.IndexByte(subject, 0) >= 0:
		return fmt.Errorf("token: %s: the subject holds a NUL byte", op)
	}
	return nil
}

// checkOwner checks what a new record is written for.
func checkOwner(op, subject string, binding []byte) error {
	if err := checkSubject(op, subject); err != nil {
		return err
	}
	if len(binding) > maxBinding {
		return fmt.Errorf("token: %s: the binding is longer than %d bytes", op, maxBinding)
	}
	return nil
}
