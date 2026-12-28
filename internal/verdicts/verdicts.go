// Package verdicts holds every error of this module that a caller may act on.
//
// A store, a list or a callback answers with an error of its own when it fails. If
// such an error carried store.ErrDuplicate or session.ErrInvalidSession, an outage
// would read as an answer: somebody is signed out, or told that a code is wrong, because
// a database is down. The package that called it asks here, because it may not import
// the packages whose errors these are.
//
// Each package registers its sentinels where it declares them. store.ErrNotFound is not
// one of them, on purpose: it is the store layer's own answer about a record, and the
// contract of each method says whether it is one there. A package turns it into its own
// answer where it is, and wraps it as a failure where it is not. Beside a registered
// sentinel it changes nothing.
//
// The list is written while packages are initialized, which Go does on one goroutine
// and before main, and never after. So reading it takes no lock. A package that is not
// linked into a program is not in the list, and none of its errors can exist there.
package verdicts

import (
	"errors"
	"fmt"
	"slices"
)

// registry is a list of sentinels, each of which stands in it once.
type registry struct{ sentinels []error }

// declared are the sentinels of this module.
var declared registry

// Register adds s to the list and returns it. It is the initializer of a package-level
// variable and is called nowhere else.
//
// It panics for nil and for a value that is already in the list, at the first start of
// any program that links both declarations: a sentinel has one owner. Were one value
// the verdict of two packages, a store method that may answer one of them would answer
// the other with it. Two values with the same text are two sentinels.
func Register(s error) error { return declared.register(s) }

// Is reports whether err is the answer named, which the contract of a store method
// allows: err matches named and no other registered sentinel.
func Is(err, named error) bool { return declared.is(err, named) }

// Outage returns err as an infrastructure failure may wrap it: err itself, or its text
// alone when it matches a registered sentinel.
func Outage(err error) error { return declared.outage(err) }

// All returns a copy of the list, in the order of registration.
func All() []error { return slices.Clone(declared.sentinels) }

func (r *registry) register(s error) error {
	if s == nil {
		panic("verdicts: a sentinel is nil")
	}
	if slices.Contains(r.sentinels, s) {
		panic(fmt.Sprintf("verdicts: the sentinel %q is registered twice", s))
	}
	r.sentinels = append(r.sentinels, s)
	return s
}

func (r *registry) is(err, named error) bool {
	return errors.Is(err, named) && !slices.ContainsFunc(r.sentinels, func(s error) bool {
		return s != named && errors.Is(err, s) //nolint:errorlint // the identity of the sentinel
	})
}

func (r *registry) outage(err error) error {
	if slices.ContainsFunc(r.sentinels, func(s error) bool { return errors.Is(err, s) }) {
		// Sprint, unlike err.Error(), survives a nil pointer inside err.
		return errors.New(fmt.Sprint(err))
	}
	return err
}
