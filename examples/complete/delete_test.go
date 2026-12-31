package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

func TestSignOutEverywhere_EndsEverySession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, other := w.account(), w.account()
	all := []*browser{a.signedIn(), a.signedIn(), a.signedIn()}
	stays := other.signedIn()
	epoch := a.user().Epoch
	all[0].copied().post("/signout/everywhere", struct{}{}).want(http.StatusOK) // the cookie of all[0] is a captured one
	for i, b := range all {
		if b.signedIn() {
			t.Errorf("session %d goes on", i)
		}
	}
	if !stays.signedIn() {
		t.Error("a session of another account ended")
	}
	if a.user().Epoch != epoch {
		t.Error("the epoch rose although no credential changed")
	}
	a.signedIn()
}

func TestDeleteAccount_NeedsAStepUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := a.signedIn()
	for _, p := range []proofs{{}, {Typed: "wrong"}, {Typed: a.typed}} {
		if got := b.post("/account/delete", stepUpBody{Proofs: p}); got.status == http.StatusOK {
			t.Fatal("the account was deleted without a proof")
		}
	}
	if a.user().Disabled != active || !b.signedIn() {
		t.Fatal("a refused deletion changed the account")
	}
}

// tables lists every table of a database.
func (w *world) tables(split bool) []string {
	w.t.Helper()
	query := `SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`
	if w.app.dialect == sqlstore.Postgres {
		query = `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename`
	}
	db := w.app.db
	if split {
		db = w.app.sessionsDB
	}
	out, err := texts(w.t.Context(), db, query)
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// tablesWith lists the tables in which a row holds one of the texts, in whatever column.
func (w *world) tablesWith(split bool, hidden ...string) []string {
	w.t.Helper()
	db := w.app.db
	if split {
		db = w.app.sessionsDB
	}
	var out []string
	for _, table := range w.tables(split) {
		rows, err := db.QueryContext(w.t.Context(), `SELECT * FROM `+table) //nolint:gosec // G202: a table of the test
		if err != nil {
			w.t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			w.t.Fatal(err)
		}
		found := false
		for rows.Next() {
			row := make([]any, len(columns))
			for i := range row {
				row[i] = new(any)
			}
			if err = rows.Scan(row...); err != nil {
				w.t.Fatal(err)
			}
			for _, cell := range row {
				text := fmt.Sprintf("%s", *cell.(*any)) //nolint:errcheck // each was made above
				found = found || slices.ContainsFunc(hidden, func(h string) bool { return strings.Contains(text, h) })
			}
		}
		if err = rows.Err(); err != nil {
			w.t.Fatal(err)
		}
		if err = rows.Close(); err != nil {
			w.t.Fatal(err)
		}
		if found {
			out = append(out, table)
		}
	}
	return out
}

// onlyTheTombstone asserts what an erased account leaves: the row that refuses a session of
// it for good. A ceremony that had begun is held under a random id with the id of the account
// in its payload, and goes when it expires: the clock moves past that, and a sweep follows.
func (w *world) onlyTheTombstone(t *testing.T, a *account) {
	t.Helper()
	if left := w.tablesWith(false, a.address); len(left) != 0 {
		t.Errorf("the address is still in %q", left)
	}
	if left := w.tablesWith(false, a.id); !slices.Equal(left, []string{"goauth_flows", "goauth_subjects"}) {
		t.Errorf("the account is still in %q", left)
	}
	w.shared.clock.advance(ttlCeremony + clockSkew + time.Second)
	if err := w.app.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left := w.tablesWith(false, a.id); !slices.Equal(left, []string{"goauth_subjects"}) {
		t.Errorf("after a sweep the account is still in %q", left)
	}
}

// full is an account that has a row in every table that can hold one of an account.
func full(t *testing.T, w *world) (a *account, b *browser, links []string) {
	t.Helper()
	a = w.account(withPasskey, withCode, withSheet, withLink)
	b = a.signedIn()
	a.challenged(w.browser())                                                                               // an open challenge
	b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK) // an opened change
	links = append(links, a.resetLink())                                                                    // a live link
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)           // queued mail
	if err := w.app.notify(t.Context(), w.app.db, &user{ID: a.id, Address: a.address}, noticeClone); err != nil {
		t.Fatal(err)
	}
	return a, b, links
}

func TestDeleteAccount_ErasesEverything(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, opts...)
			a, b, links := full(t, w)
			bystander := w.account(withPasskey, withCode, withSheet)
			stays := bystander.signedIn()
			if got := w.tablesWith(false, a.id, a.address); len(got) < 9 {
				t.Fatalf("the account has rows in %q alone", got)
			}
			captured := b.copied()
			got := b.post("/account/delete", stepUpBody{Proofs: a.prove(b, actionDelete, "")}).want(http.StatusOK)
			if got.session() != "" || b.jar[sessionCookie] != "" {
				t.Error("the cookie is left")
			}
			sent := w.mails()
			if len(sent) != 1 || sent[0].Title != noticeDeleted.Title || sent[0].To != a.address {
				t.Errorf("the owner was sent %q", titles(sent))
			}
			w.onlyTheTombstone(t, a)
			if w.app.split() {
				if left := w.tablesWith(true, a.id, a.address); !slices.Equal(left, []string{"goauth_subjects"}) {
					t.Errorf("beside the sessions the account is still in %q", left)
				}
			}
			if captured.signedIn() {
				t.Error("a captured cookie works")
			}
			w.browser().post("/reset", resetBody{Link: links[0], Next: nextInput}).refused(http.StatusUnauthorized, "link")
			a.password(w.browser()).refused(http.StatusUnauthorized, "wrong")
			a.signInWithKey(w.browser(), a.keys[0]).refused(http.StatusUnauthorized, "passkey")

			w.browser().post("/signup", signUpBody{Address: a.address, Typed: newInput}).want(http.StatusAccepted)
			u, err := userByAddress(t.Context(), w.app.db, a.address)
			if err != nil || u.ID == a.id {
				t.Errorf("the address cannot register again, or got the same id: %v", err)
			}
			if !stays.signedIn() || bystander.holdings().sheet == nil {
				t.Error("another account lost something")
			}
		})
	}
}

func TestDeleteAccount_SignInRacesTheErasure(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]string{
		"before the session is written": "INSERT INTO goauth_attempts",
		"while it is pending":           "INSERT INTO goauth_families",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a, rival := w.account(), w.another()
			b := a.signedIn().on(rival)
			w.after(before, func() {
				b.post("/account/delete", stepUpBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
			})
			c := w.browser()
			if got := a.password(c); got.status == http.StatusOK || got.session() != "" {
				t.Fatalf("the sign-in answers %d %s", got.status, got.body)
			}
			if a.sessionsLeft() != 0 || c.signedIn() {
				t.Fatal("a deleted account is signed in")
			}
		})
	}
}

func TestDeleteAccount_RepeatsAfterAFault(t *testing.T) {
	t.Parallel()
	// One run without a fault says how many statements there are, those of the step-up too.
	w := newWorld(t)
	a, b, _ := full(t, w)
	p := a.prove(b, actionDelete, "")
	ran := w.statements(func() { b.post("/account/delete", stepUpBody{Proofs: p}).want(http.StatusOK) })
	if !slices.ContainsFunc(ran, func(s string) bool {
		return strings.HasPrefix(s, "UPDATE users SET credential_epoch = credential_epoch WHERE")
	}) {
		t.Fatal("the deletion takes no user's row")
	}
	for i, text := range ran {
		if text == "ROLLBACK" {
			continue
		}
		t.Run(fmt.Sprintf("%02d %.40s", i, text), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a, b, _ := full(t, w)
			captured := b.copied()
			p := a.prove(b, actionDelete, "")
			_, stop := w.failNth(i)
			got := b.post("/account/delete", stepUpBody{Proofs: p})
			stop()
			if got.status == http.StatusOK {
				t.Fatal("a deletion that failed is reported as done")
			}
			if erasingNow := w.count("users WHERE disabled = 2") + w.count("goauth_subjects WHERE purged_at IS NOT NULL"); erasingNow == 0 {
				// It failed before its first commit: nothing happened, and the owner asks again.
				if !captured.signedIn() {
					t.Fatal("a deletion that did not begin signed the owner out")
				}
				captured.post("/account/delete", stepUpBody{Proofs: a.prove(captured, actionDelete, "")}).want(http.StatusOK)
			} else if captured.signedIn() {
				t.Fatal("an account that is being erased is served")
			}
			w.mails() // the worker goes on
			w.onlyTheTombstone(t, a)
		})
	}
}

// Sign out everywhere that ended nothing says so.
func TestSignOutEverywhere_FailedRevokeIsNotDone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	stop := w.w.on(func(s *step) error {
		if s.phase == starting && strings.HasPrefix(s.text, "UPDATE goauth_session") {
			return errInjected
		}
		return nil
	})
	got := b.post("/signout/everywhere", struct{}{})
	stop()
	if got.status != http.StatusInternalServerError || b.jar[sessionCookie] == "" {
		t.Fatalf("a sign-out that ended nothing answers %d %s", got.status, got.body)
	}
}

// Mail that was asked for by the address alone names no account, and goes with it.
func TestDeleteAccount_DropsMailAskedForByAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	b.post("/account/delete", stepUpBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
	if all, notices := w.count("mail_queue"), w.count("mail_queue WHERE kind = 'notice'"); all != 1 || notices != 1 {
		t.Fatalf("%d messages are queued, %d of them notices: want the last notice alone", all, notices)
	}
}
