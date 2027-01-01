package session

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const day = 24 * time.Hour

// The bounds New enforces.
const (
	minLifetime  = time.Minute
	maxLifetime  = 366 * day
	minIdle      = time.Minute
	minDeadline  = 100 * time.Millisecond
	maxDeadline  = 30 * time.Second
	maxLag       = time.Minute
	minAccess    = time.Second
	maxAccess    = 15 * time.Minute
	minGrace     = time.Second
	maxGrace     = 10 * time.Second
	maxSkew      = 5 * time.Second
	maxRotations = 1_000_000
)

// Revocation is how soon an ended session stops working; the zero value is refused.
type Revocation struct {
	mode  RevocationMode
	bound time.Duration
}

// RevocationMode names the two modes.
type RevocationMode uint8

// The revocation modes.
const (
	RevocationUnset RevocationMode = iota
	RevocationLive
	RevocationStateless
)

// LiveSessions reads the family on every request. lag (0 to 60s) is the longest
// a store handed to Verify may answer from a cache of its own.
func LiveSessions(lag time.Duration) Revocation { return Revocation{mode: RevocationLive, bound: lag} }

// Stateless trusts an access token until it expires, at most maxAccess (1s to 15m).
func Stateless(maxAccess time.Duration) Revocation {
	return Revocation{mode: RevocationStateless, bound: maxAccess}
}

// Mode returns the mode.
func (r Revocation) Mode() RevocationMode { return r.mode }

// Bound is the lag or the longest access token.
func (r Revocation) Bound() time.Duration { return r.bound }

func (r Revocation) check() error {
	switch r.mode {
	case RevocationLive:
		return within("the lag of Revocation", r.bound, 0, maxLag)
	case RevocationStateless:
		return within("the longest access token of Revocation", r.bound, minAccess, maxAccess)
	default:
		return errors.New("session: Revocation is not set; choose LiveSessions or Stateless")
	}
}

// RotationPolicy says whether refresh exists; the zero value is refused.
type RotationPolicy struct {
	mode         rotationMode
	grace, skew  time.Duration
	maxRotations int
}

type rotationMode uint8

const (
	rotationUnset rotationMode = iota
	rotationOff
	rotationOn
)

// NoRotation declares one long-lived token per sign-in.
func NoRotation() RotationPolicy { return RotationPolicy{mode: rotationOff} }

// NoGrace declares that a rotated token is reuse from the first instant.
const NoGrace time.Duration = -1

// Rotating sets the grace window (NoGrace, or 1s to 10s), the clock skew
// tolerated between instances (0 to 5s) and the most rotations one family may
// make (1 to 1000000); the refresh after the last one ends the family.
//
// A re-authentication or a restamp counts as a rotation.
func Rotating(grace, skew time.Duration, maxRotations int) RotationPolicy {
	return RotationPolicy{mode: rotationOn, grace: grace, skew: skew, maxRotations: maxRotations}
}

func (p RotationPolicy) check() error {
	switch p.mode {
	case rotationOff:
		return nil
	case rotationOn:
	default:
		return errors.New("session: Rotation is not set; choose NoRotation or Rotating")
	}
	if p.grace != NoGrace {
		if err := within("the grace window of Rotation", p.grace, minGrace, maxGrace); err != nil {
			return err
		}
	}
	if err := within("the skew of Rotation", p.skew, 0, maxSkew); err != nil {
		return err
	}
	if p.maxRotations < 1 || p.maxRotations > maxRotations {
		return fmt.Errorf("session: Rotation allows %d rotations, not 1 to %d", p.maxRotations, maxRotations)
	}
	return nil
}

// window returns the grace window, 0 when there is none.
func (p RotationPolicy) window() time.Duration { return max(p.grace, 0) }

// closed returns the instant at or after which a token must have been rotated
// for its window to be open still at now.
func (p RotationPolicy) closed(now time.Time) time.Time {
	return now.Add(-p.window() - p.skew).Truncate(time.Microsecond)
}

// NoTouch declares that a request never writes: idle time runs from creation
// or from the last completed rotation.
const NoTouch time.Duration = -1

// ReadConsistency is the application's statement about its stores and credential reader.
type ReadConsistency uint8

// The statements about reads.
const (
	ReadsUnset     ReadConsistency = iota // refused
	ReadYourWrites                        // every read behind a mint, refresh, re-authentication or restamp sees every committed write
)

// Config of a Manager; every field is required.
type Config struct {
	Ring     *keyring.Ring
	Audit    audit.Logger
	Policy   amr.Policy
	Lifetime time.Duration // absolute: 1 minute to 366 days
	Idle     time.Duration // 1 minute to Lifetime
	// Deadline is the longest one Mint, Refresh, Reauthenticate or Restamp may take, 100ms
	// to 30s. It ends the context of each store call, so the store, or the client under it,
	// must return when that ends.
	Deadline   time.Duration
	TouchEvery time.Duration // above 0 and at most Idle/2, or NoTouch
	Revocation Revocation
	Rotation   RotationPolicy
	Reads      ReadConsistency
}

// Manager applies the mint rules; stores and readers are passed to each call.
//
// It is immutable and safe for concurrent use. Every method of a nil or zero
// Manager that can return an error does; Revocation returns the zero value, which
// package httpmw refuses.
type Manager struct {
	cfg  Config
	keys map[string]bool // the key ids of the ring
}

// New validates cfg.
func New(cfg Config) (*Manager, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	digests, err := cfg.Ring.Candidates(purposeFingerprint, nil)
	if err != nil {
		return nil, fmt.Errorf("session: Ring: %w", err)
	}
	keys := make(map[string]bool, len(digests))
	for _, d := range digests {
		if id, ok := d.KeyID(); ok {
			keys[id] = true
		}
	}
	cfg.Policy.Factors = maps.Clone(cfg.Policy.Factors)
	return &Manager{cfg: cfg, keys: keys}, nil
}

func (c *Config) check() error {
	if c.Ring == nil {
		return errors.New("session: Ring is nil")
	}
	if err := audit.Require(c.Audit); err != nil {
		return fmt.Errorf("session: Audit: %w", err)
	}
	if len(c.Policy.Factors) == 0 {
		return errors.New("session: Policy has no factors, so no sign-in could meet it")
	}
	if err := within("Lifetime", c.Lifetime, minLifetime, maxLifetime); err != nil {
		return err
	}
	if err := within("Idle", c.Idle, minIdle, c.Lifetime); err != nil {
		return err
	}
	if err := within("Deadline", c.Deadline, minDeadline, maxDeadline); err != nil {
		return err
	}
	if c.TouchEvery != NoTouch {
		if err := within("TouchEvery", c.TouchEvery, 1, c.Idle/2); err != nil {
			return err
		}
	}
	if err := c.Revocation.check(); err != nil {
		return err
	}
	if err := c.Rotation.check(); err != nil {
		return err
	}
	if c.Reads != ReadYourWrites {
		return errors.New("session: Reads is not ReadYourWrites: a read that misses a committed write admits a removed credential")
	}
	return nil
}

func within(field string, d, least, most time.Duration) error {
	if d < least || d > most {
		return fmt.Errorf("session: %s is %v, not %v to %v", field, d, least, most)
	}
	return nil
}

// ready refuses a nil or zero Manager.
func (m *Manager) ready() error {
	if m == nil || m.cfg.Ring == nil {
		return errors.New("session: a nil or zero Manager; build one with New")
	}
	return nil
}

// enter refuses a nil or zero Manager and a zero instant, against which every
// expired session would be live, and returns now to the microsecond, the
// precision a store keeps.
func (m *Manager) enter(now time.Time) (time.Time, error) {
	if err := m.ready(); err != nil {
		return time.Time{}, err
	}
	now = now.Truncate(time.Microsecond)
	if now.IsZero() {
		return time.Time{}, errors.New("session: now is the zero time")
	}
	return now, nil
}

// Revocation returns the configured mode, which verifiers must share.
func (m *Manager) Revocation() Revocation {
	if m == nil {
		return Revocation{}
	}
	return m.cfg.Revocation
}
