package attempt

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// NoStop declares that password comparison never stops at any count.
const NoStop = -1

const (
	guardName = 40 // the longest name of a guard, in bytes: its purposes add a suffix
	// maxCeiling is the consecutive failures on one account that NIST SP
	// 800-63B-4, section 3.2.2, allows.
	maxCeiling    = 100
	minIdentifier = time.Hour
	maxIdentifier = 90 * 24 * time.Hour
)

// Thresholds on the identifier budget, which counts the attempts of the open
// window; a success resets it.
type Thresholds struct {
	Friction int           // at least 1: above it the application adds friction
	Ceiling  int           // above Friction, at most 100: above it every attempt gets one answer
	Stop     int           // above Ceiling, at most 1,000,000, or NoStop: above it the password is not compared
	Window   time.Duration // 1 hour to 90 days
}

func (t Thresholds) check(field string) error {
	switch {
	case t.Friction < 1:
		return fmt.Errorf("attempt: %s.Friction is %d, want at least 1", field, t.Friction)
	case t.Ceiling <= t.Friction || t.Ceiling > maxCeiling:
		return fmt.Errorf("attempt: %s.Ceiling is %d, want above Friction, %d, and at most %d", field, t.Ceiling, t.Friction, maxCeiling)
	case t.Stop != NoStop && (t.Stop <= t.Ceiling || t.Stop > hitLimit):
		return fmt.Errorf("attempt: %s.Stop is %d, want NoStop, or above Ceiling, %d, and at most %d", field, t.Stop, t.Ceiling, hitLimit)
	}
	return checkWindow(field+".Window", t.Window, minIdentifier, maxIdentifier)
}

// decide answers an attempt that is not blocked, of which n is the count.
func (t Thresholds) decide(n Count, marked bool) Decision {
	switch {
	case t.Stop != NoStop && n.Exceeds(t.Stop):
		return Closed
	case marked || n.Exceeds(t.Ceiling):
		return Ceiling
	case n.Exceeds(t.Friction):
		return Friction
	}
	return Proceed
}

// PasswordConfig is the budgets of password sign-in; every field is required.
type PasswordConfig struct {
	Ring         *keyring.Ring
	Audit        audit.Logger
	Name         string     // as Config.Name, at most 40
	Pair         Limit      // identifier and narrow network together
	Identifier   Thresholds // identifier alone
	SourceNarrow Limit      // one IPv4 address or IPv6 /64, failures only
	SourceWide   Limit      // IPv6 /48, failures only
}

// Decision is what to do with a password attempt. The zero value refuses.
type Decision uint8

const (
	// DecisionUnset is the zero value: no decision was made, so refuse.
	DecisionUnset Decision = iota
	// Proceed says to compare and answer normally.
	Proceed
	// Friction says to ask for friction first: a CAPTCHA refuses before the
	// compare, a delay slows the answer.
	Friction
	// Ceiling says to compare, to answer every outcome alike, and to mail a
	// step-up secret only on a match.
	Ceiling
	// Closed says to do the same work without the stored password, and to answer
	// as Ceiling does.
	Closed
	// Blocked says not to compare: this pair or this source is over budget.
	Blocked
)

// eventName is how an audit event names d, and "" for a value that is no
// decision.
func (d Decision) eventName() string {
	switch d {
	case Proceed:
		return "proceed"
	case Friction:
		return "friction"
	case Ceiling:
		return "ceiling"
	case Closed:
		return "closed"
	case Blocked:
		return "blocked"
	default:
		return ""
	}
}

// Gate is the decision and, when Blocked, when to come back.
type Gate struct {
	Decision Decision
	RetryAt  time.Time // set only when Blocked
}

// PasswordGuard holds the hit order of password sign-in. It is immutable and
// safe for concurrent use.
type PasswordGuard struct {
	log        audit.Logger
	name       string
	thresholds Thresholds
	pair       budget // identifier and narrow network
	ident      budget // identifier; its key also names the mark
	narrow     budget
	wide       budget
}

// NewPasswordGuard validates cfg.
func NewPasswordGuard(cfg PasswordConfig) (*PasswordGuard, error) {
	if err := errors.Join(
		checkName("PasswordConfig.Name", cfg.Name, guardName),
		cfg.Pair.check("PasswordConfig.Pair"),
		cfg.Identifier.check("PasswordConfig.Identifier"),
		cfg.SourceNarrow.check("PasswordConfig.SourceNarrow"),
		cfg.SourceWide.check("PasswordConfig.SourceWide"),
	); err != nil {
		return nil, err
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("attempt: PasswordConfig.Audit: %w", err)
	}
	of := func(kind string, limit Limit) budget {
		return budget{ring: cfg.Ring, purpose: keyring.Purpose("attempt.guard." + cfg.Name + "." + kind), limit: limit}
	}
	g := &PasswordGuard{
		log:        cfg.Audit,
		name:       cfg.Name,
		thresholds: cfg.Identifier,
		pair:       of("pair", cfg.Pair),
		ident:      of("ident", Limit{Window: cfg.Identifier.Window}), // thresholds holds its limits
		narrow:     of("narrow", cfg.SourceNarrow),
		wide:       of("wide", cfg.SourceWide),
	}
	if err := g.ident.probe("PasswordConfig.Ring"); err != nil {
		return nil, err
	}
	return g, nil
}

var (
	errNoIdentifier = errors.New("attempt: the identifier is empty")
	errNoClient     = errors.New("attempt: the client address is invalid: resolve it first")
)

func (g *PasswordGuard) usable() error {
	if g == nil || g.log == nil {
		return errors.New("attempt: a nil or zero PasswordGuard has no budget; use NewPasswordGuard")
	}
	return nil
}

// charge is one key of a budget.
type charge struct {
	budget *budget
	key    string
}

// sources returns the source budgets of a client: the narrow one, and the wide
// one for IPv6.
func (g *PasswordGuard) sources(n Networks) ([]charge, error) {
	narrow, wide := n.Strings()
	key, err := g.narrow.key(narrow)
	if err != nil {
		return nil, err
	}
	first := charge{&g.narrow, key}
	if wide == "" { // IPv4 has no wide network
		return []charge{first}, nil
	}
	if key, err = g.wide.key(wide); err != nil {
		return nil, err
	}
	return []charge{first, {&g.wide, key}}, nil
}

func (g *PasswordGuard) pairKey(identifier string, n Networks) (string, error) {
	narrow, _ := n.Strings()
	return g.pair.key(identifier, narrow)
}

// Begin decides, and spends, before anything is compared.
//
// It peeks at the source budgets, hits the pair, reads the mark and hits the
// identifier, in that order. On any error the Gate is zero, which refuses: a
// sign-in whose attempt could not be counted, or whose mark could not be written,
// is not compared.
func (g *PasswordGuard) Begin(ctx context.Context, c PeekingCounter, m Marks, identifier string, client netip.Addr, now time.Time) (Gate, error) {
	if err := g.usable(); err != nil {
		return Gate{}, err
	}
	n := Network(client)
	switch {
	case c == nil || m == nil:
		return Gate{}, errNoStore
	case identifier == "":
		return Gate{}, errNoIdentifier
	case !n.Narrow.IsValid():
		return Gate{}, errNoClient
	case now.IsZero():
		return Gate{}, errZeroNow
	}
	// Every key is made before the store is touched.
	sources, sourceErr := g.sources(n)
	pair, pairErr := g.pairKey(identifier, n)
	ident, identErr := g.ident.keys(identifier)
	if err := errors.Join(sourceErr, pairErr, identErr); err != nil {
		return Gate{}, err
	}

	var retry time.Time // the latest close of the source budgets that are used up
	for _, s := range sources {
		held, err := s.budget.peek(ctx, c, s.key, now)
		if err != nil {
			return Gate{}, err
		}
		if held.Reached(s.budget.limit.Max) && held.ResetAt.After(retry) {
			retry = held.ResetAt
		}
	}
	if !retry.IsZero() {
		return g.block(ctx, "source", retry)
	}
	spent, err := g.pair.hit(ctx, c, pair, now)
	if err != nil {
		return Gate{}, err
	}
	if spent.Exceeds(g.pair.limit.Max) {
		return g.block(ctx, "pair", spent.ResetAt)
	}
	return g.identify(ctx, c, m, ident, now)
}

// block answers an attempt over the budget that scope names.
func (g *PasswordGuard) block(ctx context.Context, scope string, retry time.Time) (Gate, error) {
	if err := g.ranOut(ctx, scope, Blocked); err != nil {
		return Gate{}, err
	}
	return Gate{Decision: Blocked, RetryAt: retry}, nil
}

func (g *PasswordGuard) ranOut(ctx context.Context, scope string, d Decision) error {
	return audit.Record(ctx, g.log, audit.AttemptsExceeded{Budget: g.name, Scope: scope, Decision: d.eventName()})
}

// identify spends the identifier budget and decides. keys are those of the
// identifier, the one under the active ring key first.
func (g *PasswordGuard) identify(ctx context.Context, c Counter, m Marks, keys []string, now time.Time) (Gate, error) {
	marked, err := m.Marked(ctx, keys)
	if err != nil {
		return Gate{}, g.ident.fault("read the mark of", err)
	}
	n, err := g.ident.hit(ctx, c, keys[0], now)
	if err != nil {
		return Gate{}, err
	}
	d := g.thresholds.decide(n, marked)
	if d != Ceiling && d != Closed {
		return Gate{Decision: d}, nil
	}
	// A marked identifier is marked again, which moves a mark from a ring key that
	// is about to go to the active one.
	if err := m.Mark(ctx, keys[0], now); err != nil {
		return Gate{}, g.ident.fault("mark", err)
	}
	// Mark does not say whether the mark was new, so calls that all read none each
	// record one.
	if !marked {
		if err := audit.Record(ctx, g.log, audit.StepUpMarked{}); err != nil {
			return Gate{}, err
		}
	}
	if err := g.ranOut(ctx, "identifier", d); err != nil {
		return Gate{}, err
	}
	return Gate{Decision: d}, nil
}

// charges reports whether an attempt under d can be one that did not sign in. At
// Closed nothing was compared, so nothing can have matched.
func (d Decision) charges(matched bool) bool {
	switch d {
	case Proceed, Friction, Ceiling:
		return true
	case Closed:
		return !matched
	default:
		return false
	}
}

// ChargeSources hits the source budgets for a compared attempt that did not sign
// in: a mismatch at Proceed or Friction, every attempt at Ceiling or Closed. It
// records PasswordRefused and never returns [ErrExceeded].
//
// At Proceed or Friction matched is true for an attempt whose password was right and
// which the application refused after its own account checks and answers as a mismatch.
// It is charged like one, and the event says that the password matched. A match that
// signs in, or that is refused in words of its own, is not charged. At Closed nothing was
// compared, so matched is an error there.
//
// A failed hit does not keep the other one or the event back: a caller who
// disconnects makes the store fail, and must not erase the trace of a guess.
func (g *PasswordGuard) ChargeSources(ctx context.Context, c Counter, client netip.Addr, d Decision, matched bool, now time.Time) error {
	if err := g.usable(); err != nil {
		return err
	}
	n := Network(client)
	switch {
	case c == nil:
		return errNoStore
	case !n.Narrow.IsValid():
		return errNoClient
	case now.IsZero():
		return errZeroNow
	case !d.charges(matched):
		return fmt.Errorf("attempt: a decision of %d with matched %v is not an attempt to charge for", d, matched)
	}
	sources, err := g.sources(n)
	if err != nil {
		return err
	}
	errs := make([]error, 0, len(sources)+1)
	for _, s := range sources {
		_, err := s.budget.hit(ctx, c, s.key, now)
		errs = append(errs, err)
	}
	return errors.Join(append(errs, audit.Record(ctx, g.log, audit.PasswordRefused{Decision: d.eventName(), Matched: matched}))...)
}

// Succeeded records PasswordSucceeded, then resets the pair and identifier
// counts. It never removes a mark and never resets a source. It stops at the
// first failure and is safe to repeat.
func (g *PasswordGuard) Succeeded(ctx context.Context, c Counter, identifier string, client netip.Addr) error {
	if err := g.usable(); err != nil {
		return err
	}
	n := Network(client)
	switch {
	case c == nil:
		return errNoStore
	case identifier == "":
		return errNoIdentifier
	case !n.Narrow.IsValid():
		return errNoClient
	}
	pair, pairErr := g.pairKey(identifier, n)
	ident, identErr := g.ident.key(identifier)
	if err := errors.Join(pairErr, identErr); err != nil {
		return err
	}
	if err := audit.Record(ctx, g.log, audit.PasswordSucceeded{}); err != nil {
		return err
	}
	if err := g.pair.reset(ctx, c, pair); err != nil {
		return err
	}
	return g.ident.reset(ctx, c, ident)
}

// Lift records StepUpLifted, removes the mark and resets the identifier count
// and, when client is valid, the pair count, each under every ring key: after a
// completed step-up or a completed password reset. It stops at the first failure
// and is safe to repeat.
func (g *PasswordGuard) Lift(ctx context.Context, c Counter, m Marks, identifier string, client netip.Addr) error {
	if err := g.usable(); err != nil {
		return err
	}
	switch {
	case c == nil || m == nil:
		return errNoStore
	case identifier == "":
		return errNoIdentifier
	}
	ident, err := g.ident.keys(identifier)
	if err != nil {
		return err
	}
	resets := make([]charge, 0, 2*len(ident))
	for _, key := range ident {
		resets = append(resets, charge{&g.ident, key})
	}
	if n := Network(client); n.Narrow.IsValid() { // an operator has no client
		narrow, _ := n.Strings()
		pairs, err := g.pair.keys(identifier, narrow)
		if err != nil {
			return err
		}
		for _, key := range pairs {
			resets = append(resets, charge{&g.pair, key})
		}
	}
	if err := audit.Record(ctx, g.log, audit.StepUpLifted{}); err != nil {
		return err
	}
	if err := m.Unmark(ctx, ident); err != nil {
		return g.ident.fault("unmark", err)
	}
	for _, r := range resets {
		if err := r.budget.reset(ctx, c, r.key); err != nil {
			return err
		}
	}
	return nil
}
