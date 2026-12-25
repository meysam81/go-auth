package token_test

import (
	"errors"
	"fmt"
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
// one up; store.ErrDuplicate never is.
func TestStoreFailure_NotFoundOutOfPlace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sentinel error
		names    []string
	}{
		{store.ErrNotFound, []string{"Issue", "Invalidate", "Import"}},
		{store.ErrDuplicate, []string{"Issue", "Consume", "Check", "Import"}},
		{token.ErrInvalidToken, []string{"Issue", "Consume", "Check", "Invalidate", "Import"}},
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
				st.answers[method] = answer{err: fmt.Errorf("wrapped: %w", tc.sentinel)}
				err := methods(tok)[name](t, m, st, now)
				if err == nil || errors.Is(err, token.ErrInvalidToken) || errors.Is(err, audit.ErrNotRecorded) {
					t.Errorf("%s over %v: error = %v, want an infrastructure failure", name, tc.sentinel, err)
				}
				if tc.sentinel != token.ErrInvalidToken && !errors.Is(err, tc.sentinel) { //nolint:errorlint // identity of a sentinel
					t.Errorf("%s: error = %v does not wrap the store's", name, err)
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
