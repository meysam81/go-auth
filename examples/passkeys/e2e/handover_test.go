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
	s := twoPeople(t)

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

	s.addPasskey(t)

	t.Run("the owner sees new codes after the change that ended the session", func(t *testing.T) {
		s.endWithNewCodes(t)
		if got := get(t, s.ctx, "read what is beside the codes", chromedp.Evaluate[string](
			`document.getElementById("codes-shown")?.innerText ?? ""`)); !strings.Contains(got, "shown once") {
			t.Error("nothing beside the codes says that they are shown once")
		}
	})

	t.Run("a sign-in in another tab", func(t *testing.T) {
		s.endWithNewCodes(t)
		s.elsewhere(t)
		if !s.comes(s.isIn(s.b)) {
			t.Error("the first tab does not show that B is signed in")
		}
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("B signed in in the second tab and the first holds %d codes of A", n)
		}
		s.open(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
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

	// The page empties itself in more than one place. In each case below only one of them can: the
	// others wait for an answer that does not come, or for a sign-in that nobody told the page of.
	const unsent = "typed by A, and never sent"

	t.Run("a sign-in whose refresh fails", func(t *testing.T) {
		s.open(t)
		s.endWithNewCodes(t)
		s.fail(t, "/me")
		resetStatusLog(t, s.ctx)
		run(t, s.ctx, "sign in as B", fill("signin-address", s.b.address), fill("signin-typed", s.b.typed), press("#signin-form button[type=submit]"))
		s.until(t, "the failure", `window.__status.some((s) => s.error)`)
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("B has signed in, the refresh failed, and the page holds %d codes of A", n)
		}
		s.open(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	t.Run("a sign-in in another tab, and the refresh fails", func(t *testing.T) {
		s.endWithNewCodes(t)
		s.fail(t, "/me")
		resetStatusLog(t, s.ctx)
		s.elsewhere(t)
		s.until(t, "the failure", `window.__status.some((s) => s.error)`)
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("B signed in in the second tab, the refresh of the first failed, and it holds %d codes of A", n)
		}
		s.open(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	t.Run("a refresh that finds nobody", func(t *testing.T) {
		s.enter(t)
		run(t, s.ctx, "type and send nothing", fill("next-typed", unsent))
		s.newCodes(t)
		s.emptied(t, "next-typed", "a change that ended the session")
	})

	t.Run("a refresh that finds somebody else", func(t *testing.T) {
		s.enter(t)
		run(t, s.ctx, "type and send nothing", fill("next-typed", unsent))
		run(t, s.ctx, "sign B in and tell no page", chromedp.Evaluate[chromedp.Void](fmt.Sprintf(
			`fetch("/signin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ address: %q, password: %q }) })
				.then((r) => { if (r.ok) onpageshow({ persisted: true }); })`, s.b.address, s.b.typed)))
		s.until(t, "the page to show B", s.isIn(s.b))
		s.emptied(t, "next-typed", "a refresh that found B")
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	for _, button := range []string{"signout", "signout-everywhere"} {
		t.Run("a sign-out that fails: "+button, func(t *testing.T) {
			s.open(t)
			s.enter(t)
			s.fail(t, "/signout", "/signout/everywhere")
			run(t, s.ctx, "type and send nothing", fill("next-typed", unsent))
			resetStatusLog(t, s.ctx)
			run(t, s.ctx, "sign out", press("#"+button))
			s.until(t, "the failure", `window.__status.some((s) => s.error)`)
			s.emptied(t, "next-typed", "a press on "+button+" whose request failed")
			s.open(t)
			s.step(t, "sign out", "Signed out.", press("#signout"))
		})
	}

}

// A asks for something, B signs in in another tab, and then A's answer arrives.
func TestCompletePageDropsALateAnswer(t *testing.T) {
	s := twoPeople(t)
	s.addPasskey(t)

	t.Run("a late answer with an authenticator secret", func(t *testing.T) {
		s.enter(t)
		s.hold(t, "/account/totp/begin")
		run(t, s.ctx, "ask for an authenticator app", fill("proof-typed", s.a.typed), fill("proof-code", s.codes[0]), press("#totp-begin"))
		s.codes = s.codes[1:]
		s.late(t)
		if n := len(textOf(t, s.ctx, "totp-shown")); n != 0 {
			t.Errorf("A's answer came after B had signed in, and the page holds %d characters of A's authenticator secret", n)
		}
		s.open(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	t.Run("a late answer after the sign-out in the same tab", func(t *testing.T) {
		s.enter(t)
		s.hold(t, "/account/totp/begin")
		run(t, s.ctx, "ask for an authenticator app", fill("proof-typed", s.a.typed), fill("proof-code", s.codes[0]), press("#totp-begin"))
		s.codes = s.codes[1:]
		s.held(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
		s.release(t)
		if n := len(textOf(t, s.ctx, "totp-shown")); n != 0 {
			t.Errorf("A's answer came after the sign-out, and the page holds %d characters of A's authenticator secret", n)
		}
		s.open(t)
	})

	t.Run("a late answer that says who is signed in", func(t *testing.T) {
		s.enter(t)
		s.hold(t, "/me")
		run(t, s.ctx, "have the page ask who is signed in", chromedp.Evaluate[chromedp.Void](`onpageshow({ persisted: true })`))
		s.held(t)
		s.elsewhere(t)
		s.until(t, "the page to show who signed in elsewhere", s.isIn(s.b))
		run(t, s.ctx, "let the answer arrive", chromedp.Evaluate[chromedp.Void](`release()`))
		s.until(t, "the page to have dealt with it", `window.dealtWith === true`)
		if textOf(t, s.ctx, "who") != s.b.address {
			t.Errorf("A's answer came after B's, and the page shows A's address, the methods %q and %d passkeys", textOf(t, s.ctx, "methods"),
				get(t, s.ctx, "count the passkeys", chromedp.Evaluate[int](`document.querySelectorAll("#passkeys li").length`)))
		}
		s.open(t)
		s.step(t, "sign out", "Signed out.", press("#signout"))
	})

	t.Run("a late answer with recovery codes", func(t *testing.T) {
		s.enter(t)
		s.hold(t, "/account/recovery/generate")
		run(t, s.ctx, "ask for new codes", fill("proof-typed", s.a.typed), fill("proof-code", s.codes[0]), press("#codes-new"))
		s.late(t)
		if n := s.shownCodes(t); n != 0 {
			t.Errorf("A's answer came after B had signed in, and the page holds %d codes of A", n)
		}
		if got := textOf(t, s.ctx, "status"); strings.Contains(got, "Write your recovery codes down") {
			t.Errorf("after the late answer the page says %q", got)
		}
	})
}

// twoPeople starts the program and a browser, and signs A and B up.
func twoPeople(t *testing.T) *shared {
	t.Helper()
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

	return s
}

// elsewhere signs B in in a second tab, after whoever is signed in there.
func (s *shared) elsewhere(t *testing.T) {
	t.Helper()
	tab, closeTab := chromedp.NewContext(s.ctx)
	defer closeTab()
	run(t, tab, "open a second tab", chromedp.Navigate(exampleURL))
	watchStatus(t, tab)
	second := &shared{ctx: tab}
	second.until(t, "the second tab to show who is signed in", `!document.getElementById("signed-in").hidden || !document.getElementById("signed-out").hidden`)
	if get(t, tab, "look who is signed in", chromedp.Evaluate[bool](`!document.getElementById("signed-in").hidden`)) {
		second.step(t, "sign out", "Signed out.", press("#signout"))
	}
	s.signIn(t, tab, s.b, "Signed in.")
}

// isIn is true on a page that shows p as signed in.
func (*shared) isIn(p person) string {
	return fmt.Sprintf(`document.getElementById("who").textContent === %q && !document.getElementById("signed-in").hidden`, p.address)
}

// fail has every request of the page to one of the paths fail, until the page is opened again.
func (s *shared) fail(t *testing.T, paths ...string) {
	t.Helper()
	run(t, s.ctx, "cut the page off", chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`(() => {
		const real = fetch;
		window.fetch = (path, options) => %q.split(" ").includes(path) ? Promise.reject(new Error("cut off")) : real(path, options);
	})()`, strings.Join(paths, " "))))
}

// hold keeps the next answer of one path from the page until release is called, until the page is
// opened again.
func (s *shared) hold(t *testing.T, held string) {
	t.Helper()
	run(t, s.ctx, "hold an answer", chromedp.Evaluate[chromedp.Void](fmt.Sprintf(`(() => {
		const real = fetch;
		window.release = undefined;
		window.fetch = async (path, options) => {
			const answer = await real(path, options);
			if (path !== %q || window.release) return answer;
			window.heldOK = answer.ok;
			await new Promise((ok) => { window.release = ok; });
			const read = answer.json.bind(answer);
			// The task after the one in which the page goes on with what it has read.
			answer.json = () => read().finally(() => setTimeout(() => { window.dealtWith = true; }));
			return answer;
		};
	})()`, held)))
}

// late signs B in in another tab while an answer is held, and then lets the page have it.
func (s *shared) late(t *testing.T) {
	t.Helper()
	s.held(t)
	s.elsewhere(t)
	s.until(t, "the page to show who signed in elsewhere", s.isIn(s.b))
	s.release(t)
}

func (s *shared) held(t *testing.T) {
	t.Helper()
	s.until(t, "the answer to be held", `window.release !== undefined`)
	if !get(t, s.ctx, "look at the answer", chromedp.Evaluate[bool](`window.heldOK`)) {
		t.Fatal("the held answer is a refusal, which has nothing to show")
	}
}

func (s *shared) release(t *testing.T) {
	t.Helper()
	resetStatusLog(t, s.ctx)
	run(t, s.ctx, "let the answer arrive", chromedp.Evaluate[chromedp.Void](`release()`))
	s.until(t, "the page to have dealt with it", `window.__status.length > 0`)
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

// addPasskey gives A a passkey, and with it recovery codes. With one, the page does not ask the
// browser to save another after a sign-in, and Chrome restores no page that has asked for one.
func (s *shared) addPasskey(t *testing.T) {
	t.Helper()
	s.signIn(t, s.ctx, s.a, "Signed in.")
	s.step(t, "ask for a passkey", "Open the link that was mailed to you, in this browser.",
		fill("proof-typed", s.a.typed), press("#passkey-add"))
	s.factors++
	s.step(t, "add and confirm it", "Done. Write your recovery codes down: they are shown once.",
		openLink(t, s.logs, "factor", s.factors)...)
	s.codes = strings.Fields(textOf(t, s.ctx, "codes"))
	s.step(t, "sign out", "Signed out.", press("#signout"))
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

// enter signs A in with a recovery code.
func (s *shared) enter(t *testing.T) {
	t.Helper()
	s.signIn(t, s.ctx, s.a, "Now your second factor.")
	s.step(t, "use a recovery code", "Signed in.", fill("second-code", s.codes[0]), press("#second-form button[type=submit]"))
	s.codes = s.codes[1:]
}

// endWithNewCodes leaves A's new codes in sight on the signed-out page.
func (s *shared) endWithNewCodes(t *testing.T) {
	t.Helper()
	s.enter(t)
	s.newCodes(t)
}

// newCodes replaces the sheet that A's session rests on, which ends the session.
func (s *shared) newCodes(t *testing.T) {
	t.Helper()
	s.step(t, "replace the sheet that the session rests on", "Done. Sign in again. Write your recovery codes down: they are shown once.",
		fill("proof-typed", s.a.typed), fill("proof-code", s.codes[0]), press("#codes-new"))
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
