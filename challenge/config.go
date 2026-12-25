package challenge

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	minTTL          = time.Minute
	maxTTL          = 15 * time.Minute
	maxHardTTL      = time.Hour
	minWindow       = time.Minute
	maxWindow       = 24 * time.Hour
	maxPerChallenge = 10
	maxPerSubject   = 100

	maxSubjectBytes = 255 // and of a session: both are part of a unique key
	maxActionBytes  = 128
	maxStageBytes   = 64
	maxFactsBytes   = 2 << 10
)

// Budget of one class.
type Budget struct {
	PerChallenge int           // attempts on one challenge, 1 to 10
	PerSubject   int           // attempts per subject and window, PerChallenge to 100
	PerSession   int           // StepUp: per session and window, 1 to PerSubject-1; zero elsewhere
	Window       time.Duration // 1 minute to 24 hours
	unused       bool          // set only by Unused
}

// Unused declares, by name, that the application never opens challenges of a
// class.
func Unused() Budget { return Budget{unused: true} }

// problem returns what is wrong with b as the budget of c, or "".
func (b Budget) problem(c Class) string {
	if b.unused {
		if b != Unused() {
			return "Unused() takes no other field"
		}
		return ""
	}
	switch {
	case b.PerChallenge < 1 || b.PerChallenge > maxPerChallenge:
		return fmt.Sprintf("PerChallenge must be 1 to %d, or the budget Unused()", maxPerChallenge)
	case b.PerSubject < b.PerChallenge || b.PerSubject > maxPerSubject:
		return fmt.Sprintf("PerSubject must be PerChallenge to %d", maxPerSubject)
	case c == StepUp && (b.PerSession < 1 || b.PerSession >= b.PerSubject):
		return "PerSession must be 1 to PerSubject-1"
	case c != StepUp && b.PerSession != 0:
		return "PerSession belongs to StepUp alone"
	case b.Window < minWindow || b.Window > maxWindow:
		return fmt.Sprintf("Window must be %v to %v", minWindow, maxWindow)
	}
	return ""
}

// Config of a Manager; every field is required. New refuses the zero Budget.
type Config struct {
	Ring            *keyring.Ring // digests hand-off tokens under "challenge.token"
	Audit           audit.Logger
	Policy          amr.Policy
	TTL             time.Duration // life of a new challenge, 1 to 15 minutes
	StageTTL        time.Duration // life after each step, 1 to 15 minutes
	HardTTL         time.Duration // life in total: at least TTL and StageTTL, at most 1 hour
	SignIn          Budget
	FederatedSignIn Budget
	StepUp          Budget
	Recovery        Budget
}

// Manager applies the budgets and the rule. It is immutable and safe for
// concurrent use; a nil or zero one refuses everything.
type Manager struct {
	ring                   *keyring.Ring
	log                    audit.Logger
	policy                 amr.Policy
	ttl, stageTTL, hardTTL time.Duration
	budgets                [Recovery + 1]Budget // by class; ClassUnset holds none
}

// New validates cfg.
func New(cfg Config) (*Manager, error) {
	if cfg.Ring.ActiveID() == "" {
		return nil, errors.New("challenge: Config.Ring is required")
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("challenge: Config.Audit: %w", err)
	}
	if len(cfg.Policy.Factors) == 0 {
		return nil, errors.New("challenge: Config.Policy classifies no method")
	}
	for _, life := range []struct {
		name string
		ttl  time.Duration
	}{{"TTL", cfg.TTL}, {"StageTTL", cfg.StageTTL}} {
		if life.ttl < minTTL || life.ttl > maxTTL {
			return nil, fmt.Errorf("challenge: Config.%s must be %v to %v", life.name, minTTL, maxTTL)
		}
	}
	if cfg.HardTTL < max(cfg.TTL, cfg.StageTTL) || cfg.HardTTL > maxHardTTL {
		return nil, fmt.Errorf("challenge: Config.HardTTL must be at least TTL and StageTTL, and at most %v", maxHardTTL)
	}
	m := &Manager{
		ring: cfg.Ring, log: cfg.Audit,
		policy:   amr.Policy{Factors: maps.Clone(cfg.Policy.Factors)},
		ttl:      cfg.TTL.Truncate(time.Microsecond),
		stageTTL: cfg.StageTTL.Truncate(time.Microsecond),
		hardTTL:  cfg.HardTTL.Truncate(time.Microsecond),
	}
	for _, b := range []struct {
		name   string
		class  Class
		budget Budget
	}{
		{"SignIn", SignIn, cfg.SignIn},
		{"FederatedSignIn", FederatedSignIn, cfg.FederatedSignIn},
		{"StepUp", StepUp, cfg.StepUp},
		{"Recovery", Recovery, cfg.Recovery},
	} {
		if problem := b.budget.problem(b.class); problem != "" {
			return nil, fmt.Errorf("challenge: Config.%s: %s", b.name, problem)
		}
		b.budget.Window = b.budget.Window.Truncate(time.Microsecond)
		m.budgets[b.class] = b.budget
	}
	return m, nil
}

// ready holds what every call that takes a store and an instant refuses first,
// and returns now to the microsecond.
func (m *Manager) ready(op string, st Store, now time.Time) (time.Time, error) {
	if m == nil || m.ring == nil {
		return time.Time{}, fmt.Errorf("challenge: %s: the Manager was not made by New", op)
	}
	if st == nil {
		return time.Time{}, fmt.Errorf("challenge: %s: a Store is required", op)
	}
	// Truncated first: an instant that is zero to the microsecond is zero to a store.
	now = now.Truncate(time.Microsecond)
	if now.IsZero() {
		return time.Time{}, fmt.Errorf("challenge: %s: now is zero", op)
	}
	return now, nil
}

// storable reports whether s may be part of a unique key in every store.
func storable(s string) bool {
	return s != "" && len(s) <= maxSubjectBytes && utf8.ValidString(s) && !strings.Contains(s, "\x00")
}

// refuse answers sentinel and records why. The event names the subject and the
// class only when a record told them.
func (m *Manager) refuse(ctx context.Context, sentinel error, subject string, c Class, why audit.Reason) error {
	return fail(sentinel, audit.Record(ctx, m.log, audit.ChallengeRefused{Subject: subject, Class: c.String(), Reason: why}))
}
