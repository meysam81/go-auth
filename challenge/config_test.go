package challenge_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The numbers are in databases. A renumbered class would hand one endpoint the
// challenges of another.
func TestClassNumbersAreFixed(t *testing.T) {
	t.Parallel()
	for want, got := range []challenge.Class{
		challenge.ClassUnset, challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp, challenge.Recovery,
	} {
		if int(got) != want {
			t.Errorf("class %v is %d, want %d", got, got, want)
		}
	}
	for want, got := range []challenge.Outcome{
		challenge.OutcomeRefused, challenge.OutcomeSpent, challenge.OutcomeExhausted, challenge.OutcomeLocked,
	} {
		if int(got) != want {
			t.Errorf("outcome %d, want %d", got, want)
		}
	}
}

func TestClass_AuditNames(t *testing.T) {
	t.Parallel()
	for class, want := range map[challenge.Class]string{
		challenge.SignIn: "sign_in", challenge.FederatedSignIn: "federated_sign_in",
		challenge.StepUp: "step_up", challenge.Recovery: "recovery",
		challenge.ClassUnset: "", 5: "", 255: "",
	} {
		if got := class.String(); got != want {
			t.Errorf("class %d is named %q, want %q", uint8(class), got, want)
		}
	}
}

// eachBudget names the budget fields of a Config.
var eachBudget = map[string]func(*challenge.Config) *challenge.Budget{
	"SignIn":          func(c *challenge.Config) *challenge.Budget { return &c.SignIn },
	"FederatedSignIn": func(c *challenge.Config) *challenge.Budget { return &c.FederatedSignIn },
	"StepUp":          func(c *challenge.Config) *challenge.Budget { return &c.StepUp },
	"Recovery":        func(c *challenge.Config) *challenge.Budget { return &c.Recovery },
}

func TestNewRefusesBounds(t *testing.T) {
	t.Parallel()
	type row struct {
		name, field string
		edit        func(*challenge.Config)
	}
	rows := []row{
		{"nil ring", "Ring", func(c *challenge.Config) { c.Ring = nil }},
		{"zero ring", "Ring", func(c *challenge.Config) { c.Ring = &keyring.Ring{} }},
		{"nil audit", "Audit", func(c *challenge.Config) { c.Audit = nil }},
		{"typed nil audit", "Audit", func(c *challenge.Config) { c.Audit = (*recorder)(nil) }},
		{"zero policy", "Policy", func(c *challenge.Config) { c.Policy = amr.Policy{} }},
		{"empty policy", "Policy", func(c *challenge.Config) { c.Policy = amr.Policy{Factors: map[amr.Method]amr.Factor{}} }},
		{"hard under TTL", "HardTTL", func(c *challenge.Config) { c.HardTTL = ttl - 1 }},
		{"hard under StageTTL", "HardTTL", func(c *challenge.Config) { c.TTL, c.HardTTL = time.Minute, stageTTL-1 }},
		{"hard over an hour", "HardTTL", func(c *challenge.Config) { c.HardTTL = time.Hour + 1 }},
	}
	for name, d := range map[string]time.Duration{"zero": 0, "negative": -time.Minute, "short": time.Minute - 1, "long": 15*time.Minute + 1} {
		rows = append(rows,
			row{name + " TTL", ".TTL", func(c *challenge.Config) { c.TTL = d }},
			row{name + " StageTTL", ".StageTTL", func(c *challenge.Config) { c.StageTTL = d }})
	}
	for field, budget := range eachBudget {
		change := func(name string, edit func(*challenge.Budget)) {
			rows = append(rows, row{field + " " + name, "." + field + ":", func(c *challenge.Config) { edit(budget(c)) }})
		}
		change("zero budget", func(b *challenge.Budget) { *b = challenge.Budget{} })
		for name, n := range map[string]int{"none": 0, "negative": -1, "eleven": 11} {
			change("PerChallenge "+name, func(b *challenge.Budget) { b.PerChallenge = n })
		}
		change("PerSubject under PerChallenge", func(b *challenge.Budget) {
			b.PerSubject = b.PerChallenge - 1
			if b.PerSession > 0 { // so that this bound alone is broken
				b.PerSession = 1
			}
		})
		change("PerSubject 101", func(b *challenge.Budget) { b.PerSubject = 101 })
		change("Window short", func(b *challenge.Budget) { b.Window = time.Minute - 1 })
		change("Window long", func(b *challenge.Budget) { b.Window = 24*time.Hour + 1 })
		for name, edit := range map[string]func(*challenge.Budget){
			"PerChallenge": func(b *challenge.Budget) { b.PerChallenge = 1 },
			"PerSubject":   func(b *challenge.Budget) { b.PerSubject = 1 },
			"PerSession":   func(b *challenge.Budget) { b.PerSession = 1 },
			"Window":       func(b *challenge.Budget) { b.Window = time.Hour },
		} {
			change("Unused with "+name, func(b *challenge.Budget) {
				*b = challenge.Unused()
				edit(b)
			})
		}
		sessions := map[string]int{"one": 1, "negative": -1}
		if field == "StepUp" {
			sessions = map[string]int{"none": 0, "negative": -1, "all of the subject's": stepUpBudget.PerSubject}
		}
		for name, n := range sessions {
			change("PerSession "+name, func(b *challenge.Budget) { b.PerSession = n })
		}
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config(t)
			tc.edit(&cfg)
			m, err := challenge.New(cfg)
			wantOnly(t, err)
			if m != nil {
				t.Error("a Manager beside an error")
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("error %q does not name %s", err, tc.field)
			}
		})
	}
	if len(rows) != 9+8+4*12+3*2+3 {
		t.Errorf("%d rows: a row was dropped", len(rows))
	}
}

func TestNewAcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	limits := func(perChallenge, perSubject, perSession int, window time.Duration) func(*challenge.Config) {
		return func(c *challenge.Config) {
			b := challenge.Budget{PerChallenge: perChallenge, PerSubject: perSubject, Window: window}
			c.SignIn, c.FederatedSignIn, c.StepUp, c.Recovery = b, b, b, b
			c.StepUp.PerSession = perSession
		}
	}
	lives := func(life, stage, hard time.Duration) func(*challenge.Config) {
		return func(c *challenge.Config) { c.TTL, c.StageTTL, c.HardTTL = life, stage, hard }
	}
	rows := map[string]func(*challenge.Config){
		"lowest lives":            lives(time.Minute, time.Minute, time.Minute),
		"highest lives":           lives(15*time.Minute, 15*time.Minute, time.Hour),
		"hard equal to TTL":       lives(15*time.Minute, time.Minute, 15*time.Minute),
		"hard equal to stage":     lives(time.Minute, 15*time.Minute, 15*time.Minute),
		"lowest budgets":          limits(1, 2, 1, time.Minute),
		"highest budgets":         limits(10, 100, 99, 24*time.Hour),
		"subject equal challenge": limits(10, 10, 9, time.Hour),
	}
	for name, edit := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, edit)
			w.exchangeEach(classes)
		})
	}
	for field, budget := range eachBudget {
		t.Run("unused "+field, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, func(c *challenge.Config) { *budget(c) = challenge.Unused() })
			var used []challenge.Class
			for _, class := range classes {
				gone := budgetOf(class) == *budget(&challenge.Config{
					SignIn: signInBudget, FederatedSignIn: federatedBudget, StepUp: stepUpBudget, Recovery: recoveryBudget,
				})
				if !gone && (class != challenge.Recovery || field != "SignIn") { // a recovery begins as a sign-in
					used = append(used, class)
				}
			}
			w.exchangeEach(used)
		})
	}
	t.Run("the policy is copied", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		clear(w.cfg.Policy.Factors)
		w.exchangeEach(classes)
	})
}

// exchangeEach starts, opens and completes one challenge of each class.
func (w *world) exchangeEach(of []challenge.Class) {
	w.Helper()
	for _, class := range of {
		h, e := w.begin(alice, class)
		a, err := w.spend(class, h.Token, e)
		if err != nil {
			w.Fatalf("%v: %v", class, err)
		}
		proof := w.person(alice).passkey()
		if done, err := w.complete(a, &proof); err != nil || done.Class != class {
			w.Fatalf("%v: Complete = %+v, %v", class, done, err)
		}
	}
}

// everyCall is every method of a Manager that takes now, over any arguments a
// test chooses; the result is what stands beside the error.
func everyCall(w *world, m *challenge.Manager, st challenge.Store, now time.Time) map[string]func() (any, error) {
	h := challenge.ExpectSignIn()
	state := w.person(alice).state()
	attempt, shot := w.liveAttempt, w.liveOneShot
	known := w.person(alice).known()
	return map[string]func() (any, error){
		"Start":        func() (any, error) { return m.Start(w.ctx, st, w.request(alice, challenge.SignIn), now) },
		"Peek":         func() (any, error) { return m.Peek(w.ctx, st, w.liveHandle, h, now) },
		"Open":         func() (any, error) { return m.Open(w.ctx, st, w.liveHandle, h, now) },
		"OpenRecovery": func() (any, error) { return m.OpenRecovery(w.ctx, st, w.liveHandle, h, now) },
		"Recheck":      func() (any, error) { return nil, m.Recheck(w.ctx, st, state, attempt, now) },
		"Advance":      func() (any, error) { return m.Advance(w.ctx, st, attempt, challenge.Step{Stage: "s"}, now) },
		"Complete": func() (any, error) {
			code := w.person(alice).code()
			return m.Complete(w.ctx, st, state, attempt, &code, now)
		},
		"SpendOneShot": func() (any, error) { return m.SpendOneShot(w.ctx, st, w.oneShot(alice), now) },
		"CompleteOneShot": func() (any, error) {
			return m.CompleteOneShot(w.ctx, st, state, shot, []challenge.Proven{known, w.person(alice).code()}, now)
		},
		"Discard": func() (any, error) { return nil, m.Discard(w.ctx, st, alice, now) },
	}
}

// ready gives w a live token, an attempt on it and a one-shot, so that every
// call of everyCall would succeed.
func (w *world) ready() {
	w.Helper()
	w.liveHandle = w.start(alice, challenge.SignIn).Token
	w.liveAttempt = w.open(w.liveHandle, challenge.ExpectSignIn())
	shot, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
	if err != nil {
		w.Fatal(err)
	}
	w.liveOneShot = shot
	w.quiet()
}

// refusesEach requires every call to fail without an answer, a write or a panic.
func (w *world) refusesEach(calls map[string]func() (any, error)) {
	w.Helper()
	if len(calls) != 10 {
		w.Fatalf("%d calls, want the ten that take now", len(calls))
	}
	for name, run := range calls {
		got, err := run()
		if !isZero(got) {
			w.Errorf("%s: a result beside the error: %+v", name, got)
		}
		w.wantUntouched(err)
	}
}

func TestEveryCall_SucceedsWhenItMay(t *testing.T) {
	t.Parallel()
	for name := range everyCall(newWorld(t), nil, nil, base) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.ready()
			if _, err := everyCall(w, w.m, w.st, w.now)[name](); err != nil {
				t.Errorf("%v: the tests below would pass for another reason", err)
			}
		})
	}
}

func TestNilManagerRefuses(t *testing.T) {
	t.Parallel()
	for name, m := range map[string]*challenge.Manager{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.ready()
			w.refusesEach(everyCall(w, m, w.st, w.now))
			p := w.person(alice)
			known, code := p.known(), p.code()
			if m.Satisfied(p.state(), append(known.Methods, code.Methods...), []amr.Proof{known.Proof, code.Proof}) {
				t.Error("Satisfied is true")
			}
		})
	}
}

// CWE-613: against the zero instant no challenge has expired and no window has
// closed.
func TestManager_RefusesZeroNow(t *testing.T) {
	t.Parallel()
	for name, zero := range map[string]time.Time{
		"zero":            {},
		"in another zone": time.Time{}.In(time.FixedZone("+14", 14*3600)),
		"plus 1 ns":       time.Time{}.Add(1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.ready()
			w.refusesEach(everyCall(w, w.m, w.st, zero))
		})
	}
}

func TestManager_RefusesNilStore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.ready()
	w.refusesEach(everyCall(w, w.m, nil, w.now))
}

func TestLockedError_NamesSubjectClassAndEnd(t *testing.T) {
	t.Parallel()
	locked := &challenge.LockedError{Subject: alice, Class: challenge.StepUp, RetryAt: start}
	for _, err := range []error{locked, errors.Join(locked, audit.ErrNotRecorded)} {
		var got *challenge.LockedError
		if !errors.As(err, &got) || got.Subject != alice || got.Class != challenge.StepUp || !got.RetryAt.Equal(start) {
			t.Errorf("errors.As(%v) = %+v", err, got)
		}
	}
	wantOnly(t, locked, challenge.ErrLocked)
	if text := locked.Error(); strings.Contains(text, alice) || !strings.Contains(text, "step_up") || !strings.Contains(text, "2100-02-03T04:05:06.345679Z") {
		t.Errorf("text %q must name the class and the end, not the subject", text)
	}
}

func TestSentinelsAreApart(t *testing.T) {
	t.Parallel()
	for _, err := range []error{challenge.ErrInvalidChallenge, challenge.ErrLocked, challenge.ErrProofRequired} {
		wantOnly(t, err, err)
	}
}

// A method of Store that the spy does not watch would go unseen.
func TestSpy_WatchesEveryStoreMethod(t *testing.T) {
	t.Parallel()
	s := &spy{Store: challengetest.NewMemoryStore()}
	contract := reflect.TypeFor[challenge.Store]()
	for i := range contract.NumMethod() {
		name := contract.Method(i).Name
		method := reflect.ValueOf(s).MethodByName(name)
		args := []reflect.Value{reflect.ValueOf(t.Context())}
		for j := 1; j < method.Type().NumIn(); j++ {
			args = append(args, reflect.Zero(method.Type().In(j)))
		}
		method.Call(args)
		if got := names(s.take()); got != name {
			t.Errorf("%s: the spy saw %q", name, got)
		}
	}
}
