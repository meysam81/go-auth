package httpmw

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// Stores yields the stores of one request.
type Stores func(r *http.Request) (session.Store, session.CredentialReader, error)

// SessionConfig authenticates an opaque session token. Every field but Now is required.
type SessionConfig struct {
	Extractors   []Extractor
	Manager      *session.Manager
	Stores       Stores
	Unauthorized http.Handler                                            // the one answer to every failure to authenticate
	Unavailable  func(w http.ResponseWriter, r *http.Request, err error) // infrastructure failure
	Now          func() time.Time                                        // nil is time.Now
}

// NewSessionMiddleware verifies each request and never creates a session.
//
// The first extractor that reports a credential decides, usable or not. No
// credential, an unusable one and [session.ErrInvalidSession] are answered by
// Unauthorized; an error of Stores, whatever it wraps, and any other error of
// the manager by Unavailable. The handler behind it finds the session with
// [SessionFrom]. Both handlers get the request as it came, and nothing is
// written to the response before them.
func NewSessionMiddleware(cfg SessionConfig) (func(http.Handler) http.Handler, error) {
	from, err := checkExtractors(cfg.Extractors)
	if err != nil {
		return nil, err
	}
	if cfg.Manager.Revocation().Mode() == session.RevocationUnset {
		return nil, errNoManager
	}
	if err := checkAnswers(cfg.Stores, cfg.Unauthorized, cfg.Unavailable); err != nil {
		return nil, err
	}
	now := clock(cfg.Now)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := credential(r, from)
			if !ok {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			st, cr, err := cfg.Stores(r)
			if err != nil {
				cfg.Unavailable(w, r, err)
				return
			}
			s, err := cfg.Manager.Verify(r.Context(), st, cr, token, now())
			if errors.Is(err, session.ErrInvalidSession) {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			if err != nil {
				cfg.Unavailable(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, s)))
		})
	}, nil
}

type sessionKey struct{}

// SessionFrom returns the verified session.
//
// It answers false on a request that no session or access middleware admitted,
// the stateless one included.
func SessionFrom(ctx context.Context) (session.Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(session.Session)
	return s, ok
}

// AccessConfig authenticates a JWT access token and reads its family on every
// request. Every field but Now is required.
type AccessConfig[T any] struct {
	Extractors   []Extractor
	Verifier     *jwtx.Verifier[T]
	Manager      *session.Manager // its Revocation must be LiveSessions
	Stores       Stores
	Unauthorized http.Handler
	Unavailable  func(w http.ResponseWriter, r *http.Request, err error)
	Now          func() time.Time
}

// NewAccessMiddleware refuses a manager that is not LiveSessions.
//
// It verifies the token and then the session its sid and sub name, both at one
// instant, and answers as [NewSessionMiddleware] does; [jwtx.ErrInvalidToken]
// and claims without a sid are answered by Unauthorized too. The handler finds
// the claims with [ClaimsFrom] and the session with [SessionFrom]. The session
// is current and the token is as old as it is: authorize on the Methods of the
// session, never on those of the claims.
func NewAccessMiddleware[T any](cfg AccessConfig[T]) (func(http.Handler) http.Handler, error) {
	from, err := checkExtractors(cfg.Extractors)
	if err != nil {
		return nil, err
	}
	if cfg.Verifier.MaxLifetime() == 0 {
		return nil, errNoVerifier
	}
	switch cfg.Manager.Revocation().Mode() {
	case session.RevocationLive:
	case session.RevocationStateless:
		return nil, errors.New("httpmw: the Revocation of Manager is Stateless; NewStatelessAccessMiddleware is the choice to read no session")
	default:
		return nil, errNoManager
	}
	if err := checkAnswers(cfg.Stores, cfg.Unauthorized, cfg.Unavailable); err != nil {
		return nil, err
	}
	now := clock(cfg.Now)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := credential(r, from)
			if !ok {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			at := now()
			// Each error is judged where it arises: an outage of a store that
			// wraps ErrInvalidToken is an outage.
			claims, err := cfg.Verifier.Verify(token, at)
			if errors.Is(err, jwtx.ErrInvalidToken) {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			if err != nil {
				cfg.Unavailable(w, r, err)
				return
			}
			if claims.SessionID == "" {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			st, cr, err := cfg.Stores(r)
			if err != nil {
				cfg.Unavailable(w, r, err)
				return
			}
			s, err := cfg.Manager.VerifyFamily(r.Context(), st, cr, claims.SessionID, claims.Subject, at)
			if errors.Is(err, session.ErrInvalidSession) {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			if err != nil {
				cfg.Unavailable(w, r, err)
				return
			}
			ctx := context.WithValue(r.Context(), claimsKey[T]{}, claims)
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionKey{}, s)))
		})
	}, nil
}

// StatelessConfig authenticates a JWT access token and reads no store.
type StatelessConfig[T any] struct {
	Extractors   []Extractor
	Verifier     *jwtx.Verifier[T]
	Manager      *session.Manager // its Revocation must be Stateless
	Unauthorized http.Handler
	Now          func() time.Time
}

// NewStatelessAccessMiddleware is the named choice to trust a token until it
// expires. It refuses a manager that is not Stateless and a Verifier whose
// MaxLifetime exceeds the manager's bound.
//
// The tokens of a session that ended work until they expire, plus the leeway of
// the verifier. The handler finds the claims with [ClaimsFrom], and no session.
// A Now that answers the zero time refuses every request.
func NewStatelessAccessMiddleware[T any](cfg StatelessConfig[T]) (func(http.Handler) http.Handler, error) {
	from, err := checkExtractors(cfg.Extractors)
	if err != nil {
		return nil, err
	}
	longest := cfg.Verifier.MaxLifetime()
	if longest == 0 {
		return nil, errNoVerifier
	}
	revocation := cfg.Manager.Revocation()
	switch revocation.Mode() {
	case session.RevocationStateless:
	case session.RevocationLive:
		return nil, errors.New("httpmw: the Revocation of Manager is LiveSessions; NewAccessMiddleware reads the session on every request")
	default:
		return nil, errNoManager
	}
	if longest > revocation.Bound() {
		return nil, fmt.Errorf("httpmw: Verifier accepts tokens of %v, and the Revocation of Manager allows %v", longest, revocation.Bound())
	}
	if isNil(cfg.Unauthorized) {
		return nil, errNoUnauthorized
	}
	now := clock(cfg.Now)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := credential(r, from)
			if !ok {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			claims, err := cfg.Verifier.Verify(token, now())
			if err != nil {
				cfg.Unauthorized.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey[T]{}, claims)))
		})
	}, nil
}

// claimsKey is a key of its own for each T.
type claimsKey[T any] struct{}

// ClaimsFrom returns the verified claims.
//
// T is the type the verifier of the middleware has; with any other the answer is
// false.
func ClaimsFrom[T any](ctx context.Context) (jwtx.Claims[T], bool) {
	c, ok := ctx.Value(claimsKey[T]{}).(jwtx.Claims[T])
	return c, ok
}

// credential asks the extractors in order. The first that reports present
// decides: a broken bearer header beside a valid cookie is refused, or the
// request would be a bearer request to one layer and a cookie request to
// another. It answers false for a credential that is absent or unusable.
func credential(r *http.Request, from []Extractor) (keyring.Secret, bool) {
	for _, extract := range from {
		if value, present := extract(r); present {
			return value, !value.IsZero()
		}
	}
	return keyring.Secret{}, false
}

var (
	errNoManager      = errors.New("httpmw: Manager is nil or zero; build one with session.New")
	errNoVerifier     = errors.New("httpmw: Verifier is nil or zero; build one with jwtx.NewVerifier")
	errNoUnauthorized = errors.New("httpmw: Unauthorized is nil")
)

func checkExtractors(from []Extractor) ([]Extractor, error) {
	if len(from) == 0 {
		return nil, errors.New("httpmw: Extractors is empty")
	}
	for i, extract := range from {
		if extract == nil {
			return nil, fmt.Errorf("httpmw: Extractors: number %d is nil", i)
		}
	}
	return slices.Clone(from), nil
}

func checkAnswers(stores Stores, unauthorized http.Handler, unavailable func(http.ResponseWriter, *http.Request, error)) error {
	if stores == nil {
		return errors.New("httpmw: Stores is nil")
	}
	if isNil(unauthorized) {
		return errNoUnauthorized
	}
	if unavailable == nil {
		return errors.New("httpmw: Unavailable is nil")
	}
	return nil
}

func clock(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}
