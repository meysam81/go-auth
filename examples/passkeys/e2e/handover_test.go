package e2e

import (
	"context"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// person is an account of the complete example, and what its owner types.
type person struct{ address, typed string }

// shared drives the page of examples/complete for two people who share a browser.
type shared struct {
	ctx  context.Context
	logs *lockedBuffer
	a, b person
	// codes are A's unused recovery codes, and factors counts the links mailed for a change.
	codes   []string
	factors int
}

// Two people use one browser, one after the other. Whatever the first leaves in the page is what
// the second can read there.
func TestCompletePageKeepsNothingForTheNextPerson(t *testing.T) {
	chrome := chromePath(t)
	bin := build(t, filepath.Join("..", "..", "complete"), ".")
	logs := startExample(t, bin,
		"COMPLETE_DSN=file:"+filepath.Join(t.TempDir(), "complete.db"), "COMPLETE_IDP_LISTEN=127.0.0.1:0")
	s := &shared{
		// chromedp turns the cache off that the Back button of a real browser restores a page from.
		ctx:  newBrowser(t, chrome, chromedp.Flag("disable-back-forward-cache", false)),
		logs: logs,
		a:    person{strings.ToLower(rand.Text()) + "@example.test", rand.Text()},
		b:    person{strings.ToLower(rand.Text()) + "@example.test", rand.Text()},
	}
	addAuthenticator(t, s.ctx, false)
	s.open(t)
	for i, p := range []person{s.a, s.b} {
		s.step(t, "sign up", "If the address can be used, a message is on its way.",
			fill("signup-address", p.address), fill("signup-typed", p.typed), press("#signup-form button[type=submit]"))
		if i == 0 {
			s.emptied(t, "signup-typed", "an answered sign-up")
		}
		s.step(t, "verify the address", "Your address is verified. Sign in.", openLink(t, logs, "verify", i+1, p.typed)...)
	}

	t.Run("a refused request empties what it carried", func(t *testing.T) {
		resetStatusLog(t, s.ctx)
		run(t, s.ctx, "sign in with another password", fill("signin-address", s.a.address), fill("signin-typed", rand.Text()),
			press("#signin-form button[type=submit]"))
		s.until(t, "the refusal", `window.__status.some((s) => s.error)`)
		s.emptied(t, "signin-typed", "a refused sign-in")
	})

	t.Run("no password and no authenticator secret after a sign-out", func(t *testing.T) {
		s.signIn(t, s.ctx, s.a, "Signed in.")
		s.beginAuthenticator(t)
		s.emptied(t, "proof-typed", "an answered change")
		setup := textOf(t, s.ctx, "totp-shown")
		if setup == "" {
			t.Fatal("the page shows no authenticator secret to begin with")
		}
		run(t, s.ctx, "type and send nothing", fill("proof-typed", s.a.typed), fill("next-typed", s.a.typed))
		s.step(t, "sign out", "Signed out.", press("#signout"))
		s.signIn(t, s.ctx, s.b, "Signed in.")
		if where := s.find(t, s.a.typed); where != "" {
			t.Errorf("B is signed in and the page holds A's password in: %s", where)
		}
		if where := s.find(t, setup); where != "" {
			t.Errorf("B is signed in and the page holds A's authenticator secret in: %s", where)
		}
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	// From here on A has a passkey, and with it recovery codes. With one, the page does not ask the
	// browser to save another after a sign-in, and Chrome restores no page that has asked for one.
	s.signIn(t, s.ctx, s.a, "Signed in.")
	s.step(t, "ask for a passkey", "Open the link that was mailed to you, in this browser.",
		fill("proof-typed", s.a.typed), press("#passkey-add"))
	s.factors++
	s.step(t, "add and confirm it", "Done. Write your recovery codes down: they are shown once.",
		openLink(t, logs, "factor", s.factors)...)
	s.codes = strings.Fields(textOf(t, s.ctx, "codes"))
	s.step(t, "sign out", "Signed out.", press("#signout"))

	t.Run("the owner sees new codes after the change that ended the session", func(t *testing.T) {
		s.endWithNewCodes(t)
		if got := get(t, s.ctx, "read what is beside the codes", chromedp.Evaluate[string](
			`document.getElementById("codes-shown")?.innerText ?? ""`)); !strings.Contains(got, "shown once") {
			t.Error("nothing beside the codes says that they are shown once")
		}
	})

	t.Run("a sign-in in another tab", func(t *testing.T) {
		s.endWithNewCodes(t)
		tab, closeTab := chromedp.NewContext(s.ctx)
		defer closeTab()
		run(t, tab, "open a second tab", chromedp.Navigate(exampleURL))
		watchStatus(t, tab)
		s.signIn(t, tab, s.b, "Signed in.")
		if !s.comes(fmt.Sprintf(`document.getElementById("who").textContent === %q && !document.getElementById("signed-in").hidden`, s.b.address)) {
			t.Error("the first tab does not show that B is signed in")
		}
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("B signed in in the second tab and the first holds %d codes of A", n)
		}
		resetStatusLog(t, tab)
		run(t, tab, "sign out", press("#signout"))
		waitStatus(t, tab, "Signed out.", 1, "sign out in the second tab")
	})

	t.Run("the Back button restores a page without codes", func(t *testing.T) {
		s.open(t)
		s.endWithNewCodes(t)
		// What the page holds in the moment it comes back, before it can ask who is signed in.
		s.markRestore(t)
		run(t, s.ctx, "open another URL", chromedp.Navigate(exampleURL+"me"))
		s.back(t, 1)
		s.until(t, "the browser to restore the page", `window.restored !== undefined`)
		if n := get(t, s.ctx, "read what was restored", chromedp.Evaluate[int](`window.restored`)); n != 0 {
			t.Errorf("the restored page holds %d codes of A", n)
		}
	})

	t.Run("the Back button after somebody else signed in", func(t *testing.T) {
		s.open(t)
		s.endWithNewCodes(t)
		run(t, s.ctx, "open another URL", chromedp.Navigate(exampleURL+"me"))
		s.open(t)
		s.signIn(t, s.ctx, s.b, "Signed in.")
		run(t, s.ctx, "mark B's page", chromedp.Evaluate[chromedp.Void](`window.pageOfB = true`))
		s.back(t, 2)
		s.until(t, "the page before B's", `!window.pageOfB && location.pathname === "/" && document.readyState === "complete"`)
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("B is signed in, pressed Back, and the page holds %d codes of A", n)
		}
		s.open(t)
		s.until(t, "B's page", `!document.getElementById("signed-in").hidden`)
	})

	t.Run("a restored page asks who is signed in", func(t *testing.T) {
		s.markRestore(t) // B is signed in on it
		run(t, s.ctx, "open another URL", chromedp.Navigate(exampleURL+"me"))
		run(t, s.ctx, "end the session meanwhile", chromedp.Evaluate[chromedp.Void](
			`fetch("/signout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }).then((r) => { window.ended = r.ok })`))
		s.until(t, "the end of the session", `window.ended === true`)
		s.back(t, 1)
		s.until(t, "the browser to restore the page", `window.restored !== undefined`)
		s.until(t, "the restored page to show that nobody is signed in", `document.getElementById("signed-in").hidden`)
	})
}

func (s *shared) open(t *testing.T) {
	t.Helper()
	run(t, s.ctx, "open the page", chromedp.Navigate(exampleURL))
	watchStatus(t, s.ctx)
}

func (s *shared) step(t *testing.T, what, want string, actions ...chromedp.Action[chromedp.Void]) {
	t.Helper()
	resetStatusLog(t, s.ctx)
	run(t, s.ctx, what, actions...)
	waitStatus(t, s.ctx, want, 1, what)
}

func (s *shared) signIn(t *testing.T, tab context.Context, p person, want string) {
	t.Helper()
	resetStatusLog(t, tab)
	run(t, tab, "sign in", fill("signin-address", p.address), fill("signin-typed", p.typed), press("#signin-form button[type=submit]"))
	waitStatus(t, tab, want, 1, "sign in")
}

// beginAuthenticator has the page show the secret of a new authenticator app.
func (s *shared) beginAuthenticator(t *testing.T) {
	t.Helper()
	s.step(t, "ask for an authenticator app", "Open the link that was mailed to you, in this browser.",
		fill("proof-typed", s.a.typed), press("#totp-begin"))
	s.factors++
	s.step(t, "open the mailed link", "Add the account to your app, then type the code it shows.",
		openLink(t, s.logs, "factor", s.factors)...)
}

// endWithNewCodes signs A in with a recovery code and replaces the sheet it is from. That ends the
// session, and A's new codes are in sight on the signed-out page.
func (s *shared) endWithNewCodes(t *testing.T) {
	t.Helper()
	s.signIn(t, s.ctx, s.a, "Now your second factor.")
	s.step(t, "use a recovery code", "Signed in.", fill("second-code", s.codes[0]), press("#second-form button[type=submit]"))
	s.step(t, "replace the sheet that the session rests on", "Done. Sign in again. Write your recovery codes down: they are shown once.",
		fill("proof-typed", s.a.typed), fill("proof-code", s.codes[1]), press("#codes-new"))
	s.codes = strings.Fields(textOf(t, s.ctx, "codes"))
	inSight := get(t, s.ctx, "look at the new codes", chromedp.Evaluate[bool](`document.getElementById("codes").checkVisibility()`))
	if len(s.codes) != 10 || !inSight {
		t.Fatalf("the session is over and the page holds %d new recovery codes (in sight: %v), want 10 in sight", len(s.codes), inSight)
	}
}

func (s *shared) shownCodes(t *testing.T) int {
	t.Helper()
	return len(strings.Fields(textOf(t, s.ctx, "codes")))
}

// markRestore has the page count its codes in the moment the browser restores it. A page that is
// loaded anew has no window.restored.
func (s *shared) markRestore(t *testing.T) {
	t.Helper()
	run(t, s.ctx, "watch for a restore", chromedp.Evaluate[chromedp.Void](`addEventListener("pageshow", () => {
		window.restored = document.getElementById("codes").textContent.split(/\s+/).filter(Boolean).length;
	})`))
}

func (s *shared) back(t *testing.T, pages int) {
	t.Helper()
	run(t, s.ctx, "press Back", chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`setTimeout(() => history.go(-%d))`, pages)))
}

// find names every input and every innermost element of the page that holds text.
func (s *shared) find(t *testing.T, text string) string {
	t.Helper()
	return get(t, s.ctx, "search the page", chromedp.Evaluate[string](fmt.Sprintf(`[...document.querySelectorAll("*")]
		.filter((e) => (e.value ?? "").toString().includes(%[1]q) || (!e.children.length && e.textContent.includes(%[1]q)))
		.map((e) => e.id || e.tagName).join(", ")`, text)))
}

func (s *shared) emptied(t *testing.T, id, after string) {
	t.Helper()
	if get(t, s.ctx, "read #"+id, chromedp.Evaluate[string](fmt.Sprintf("document.getElementById(%q).value", id))) != "" {
		t.Errorf("%s is not empty after %s", id, after)
	}
}

// until stops the test when a condition of the page does not come true.
func (s *shared) until(t *testing.T, what, condition string) {
	t.Helper()
	if !s.comes(condition) {
		t.Fatalf("waited 5s for %s", what)
	}
}

// comes waits for a condition of the page. Between two pages there is none to ask, and that is an
// error that passes.
func (s *shared) comes(condition string) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok, err := chromedp.Run(s.ctx, chromedp.Evaluate[bool](condition)); err == nil && ok {
			return true
		}
	}
	return false
}

// fill replaces what the field holds.
func fill(id, value string) chromedp.Action[chromedp.Void] {
	return chromedp.Steps(
		chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`document.getElementById(%q).value = ""`, id)),
		chromedp.SendKeys(chromedp.CSS("#"+id), value))
}

func press(selector string) chromedp.Action[chromedp.Void] {
	return chromedp.Click(chromedp.CSS(selector))
}
