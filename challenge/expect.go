package challenge

// Expect states what an endpoint serves; the zero value refuses everything.
type Expect struct {
	serves                 served
	action, session, stage string
}

type served uint8

const (
	servesNothing served = iota
	servesSignIn
	servesStepUp
)

// ExpectSignIn accepts SignIn and FederatedSignIn challenges, and in Peek and
// OpenRecovery Recovery ones.
func ExpectSignIn() Expect { return Expect{serves: servesSignIn} }

// ExpectStepUp accepts only a StepUp challenge for this action and session.
func ExpectStepUp(action, session string) Expect {
	return Expect{serves: servesStepUp, action: action, session: session}
}

// At narrows e to challenges at this stage; without it only a challenge with no
// stage is accepted.
func (e Expect) At(stage string) Expect {
	e.stage = stage
	return e
}

// caller is the call that asks; it decides which classes a sign-in endpoint
// reaches.
type caller uint8

const (
	byPeek caller = iota
	byOpen
	byOpenRecovery
)

// accepts reports whether the endpoint serves r through this call.
func (e Expect) accepts(r *Record, by caller) bool {
	if r.Stage != e.stage {
		return false
	}
	switch e.serves {
	case servesSignIn:
		return r.Class.signIn() || r.Class == Recovery && by != byOpen
	case servesStepUp:
		return r.Class == StepUp && by != byOpenRecovery && r.Action == e.action && r.Session == e.session
	default:
		return false
	}
}
