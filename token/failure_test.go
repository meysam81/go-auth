package token_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// storeMethod is the method of the store that each method of a Manager calls.
var storeMethod = map[string]string{
	"Issue": "Replace", "Consume": "Consume", "Check": "Find", "Invalidate": "Invalidate", "Import": "Import",
}

// The attack: the database fails in the middle of a ceremony, before or after
// it wrote. That grants nothing, and is no answer about a token.
func TestStoreFailure_GrantsNothing(t *testing.T) {
	t.Parallel()
	down := errors.New("database is down")
	for _, after := range []bool{false, true} {
		for _, older := range []token.Older{token.RevokeOlder, token.KeepOlder} {
			log := &spyLog{}
			cfg := config(t)
			cfg.Audit, cfg.Older = log, older
			m := newManager(t, cfg)
			for name := range storeMethod {
				st := newSpy()
				tok := issue(t, m, st, subject)
				before := len(log.logged())
				method := storeMethod[name]
				if name == "Issue" && older == token.KeepOlder {
					method = "Insert"
				}
				st.answers = map[string]answer{method: {err: down, after: after}}
				err := methods(tok)[name](t, m, st, now)
				plainError(t, fmt.Sprintf("%s over a failing %s (after the write: %v)", name, method, after), err)
				if !errors.Is(err, down) {
					t.Errorf("%s: error = %v, want one that wraps the store's", name, err)
				}
				if got := log.logged()[before:]; len(got) != 0 {
					t.Errorf("%s over a failing store logged %v", name, got)
				}
			}
		}
	}
}

// store.ErrNotFound is an answer about a token only from the methods that look
// one up, and store.ErrDuplicate only from Import. Out of place each is an outage,
// and so is any other sentinel a store carries: an outage that matched one would be
// acted on as an answer (CWE-755).
func TestStoreFailure_NotFoundOutOfPlace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sentinel error
		names    []string
	}{
		{store.ErrNotFound, []string{"Issue", "Invalidate", "Import"}},
		{store.ErrDuplicate, []string{"Issue", "Consume", "Check", "Invalidate"}},
		{token.ErrInvalidToken, []string{"Issue", "Consume", "Check", "Invalidate", "Import"}},
		{audit.ErrNotRecorded, []string{"Issue", "Consume", "Check", "Invalidate", "Import"}},
		{keyring.ErrOpen, []string{"Issue", "Consume", "Check", "Invalidate", "Import"}},
	} {
		for _, older := range []token.Older{token.RevokeOlder, token.KeepOlder} {
			log := &spyLog{}
			cfg := config(t)
			cfg.Audit, cfg.Older = log, older
			m := newManager(t, cfg)
			for _, name := range tc.names {
				st := newSpy()
				tok := keyring.NewSecret("rst_" + printable(t, 43))
				method := storeMethod[name]
				if name == "Issue" && older == token.KeepOlder {
					method = "Insert"
				}
				for _, carried := range []error{tc.sentinel, fmt.Errorf("wrapped: %w", tc.sentinel)} {
					st.answers[method] = answer{err: carried}
					err := methods(tok)[name](t, m, st, now)
					if err == nil || !strings.Contains(err.Error(), carried.Error()) {
						t.Fatalf("%s over %q: error = %v, want one that says what the store said", name, carried, err)
					}
					for _, sentinel := range []error{token.ErrInvalidToken, audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen} {
						if errors.Is(err, sentinel) {
							t.Errorf("%s over %q: error = %v matches %q", name, carried, err, sentinel)
						}
					}
					if errors.Is(carried, store.ErrNotFound) != errors.Is(err, store.ErrNotFound) {
						t.Errorf("%s over %q: error = %v, which matches store.ErrNotFound: %v", name, carried, err, errors.Is(err, store.ErrNotFound))
					}
				}
			}
			if got := log.logged(); len(got) != 0 {
				t.Errorf("%v out of place logged %v", tc.sentinel, got)
			}
		}
	}
}

func TestStoreFailure_RecordBesideAnErrorIsIgnored(t *testing.T) {
	t.Parallel()
	for _, v := range verifiers {
		method := storeMethod[v.name]
		m, st := newManager(t, config(t)), newSpy()
		tok := issue(t, m, st, subject)
		r := st.made()[0].record
		st.answers[method] = answer{record: &r, err: store.ErrNotFound}
		g, err := v.call(t.Context(), m, st, tok, now)
		wantRefused(t, v.name+" with a record beside store.ErrNotFound", g, err)
		st.answers[method] = answer{record: &r, err: errors.New("down")}
		g, err = v.call(t.Context(), m, st, tok, now)
		plainError(t, v.name+" with a record beside an error", err)
		if !isZeroGrant(g) {
			t.Errorf("%s granted %+v beside an error", v.name, g)
		}
	}
}
