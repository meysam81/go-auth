package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 as authenticator apps compute it
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/chromedp"
)

// The page of examples/complete is code, and only a browser runs it: every step below is a
// person's, from the sign-up to signing out everywhere. The links come from the messages the
// program prints.
//
// COMPLETE_TEST_BINARY names a program that is built already, and COMPLETE_TEST_DRIVER with
// COMPLETE_TEST_DSN another database than a new SQLite file.
func TestCompleteInChrome(t *testing.T) {
	chrome := chromePath(t)
	bin := os.Getenv("COMPLETE_TEST_BINARY")
	if bin == "" {
		bin = build(t, filepath.Join("..", "..", "complete"), ".")
	}
	env := []string{"COMPLETE_DSN=file:" + filepath.Join(t.TempDir(), "complete.db")}
	if driver := os.Getenv("COMPLETE_TEST_DRIVER"); driver != "" {
		env = []string{"COMPLETE_DRIVER=" + driver, "COMPLETE_DSN=" + os.Getenv("COMPLETE_TEST_DSN")}
	}
	env = append(env, "COMPLETE_IDP_LISTEN=127.0.0.1:0")
	logs := startExample(t, bin, env...)
	ctx := newBrowser(t, chrome)
	authenticator := addAuthenticator(t, ctx, false)

	address, typed := strings.ToLower(rand.Text())+"@example.test", rand.Text()
	run(t, ctx, "open the page", chromedp.Navigate(exampleURL))
	watchStatus(t, ctx)
	step := func(what, want string, actions ...chromedp.Action[chromedp.Void]) {
		t.Helper()
		resetStatusLog(t, ctx)
		run(t, ctx, what, actions...)
		waitStatus(t, ctx, want, 1, what)
	}

	step("sign up", "If the address can be used, a message is on its way.",
		chromedp.SendKeys(chromedp.CSS("#signup-address"), address),
		chromedp.SendKeys(chromedp.CSS("#signup-typed"), typed),
		chromedp.Click(chromedp.CSS("#signup-form button[type=submit]")))
	step("verify the address", "Your address is verified. Sign in.", openLink(t, logs, "verify", 1, typed)...)
	step("sign in with the password", "Signed in.",
		chromedp.SendKeys(chromedp.CSS("#signin-address"), address),
		chromedp.SendKeys(chromedp.CSS("#signin-typed"), typed),
		chromedp.Click(chromedp.CSS("#signin-form button[type=submit]")))

	// The provider of the program has a certificate that no browser knows. What is seen here and
	// nowhere else: the cookies of this site come with the browser that another site sends back,
	// and the page takes the code out of the address.
	get(t, ctx, "accept its certificate", func(ctx context.Context, tab *chromedp.Target) (cdp.Empty, error) {
		return cdp.Call(ctx, tab, security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})
	})
	identities := func(want int) {
		t.Helper()
		if got := get(t, ctx, "count the identities", chromedp.Evaluate[int](`document.querySelectorAll("#identities li").length`)); got != want {
			t.Fatalf("the page shows %d linked identities, want %d", got, want)
		}
	}
	step("ask to link an identity", "Open the link that was mailed to you, in this browser.",
		chromedp.SendKeys(chromedp.CSS("#proof-typed"), typed),
		chromedp.Click(chromedp.CSS("#identity-add")))
	run(t, ctx, "go to the provider from the mailed link", openLink(t, logs, "factor", 1)...)
	backFromTheProvider(t, ctx, "Done.")
	identities(1)
	step("remove the identity", "Done.",
		chromedp.SendKeys(chromedp.CSS("#proof-typed"), typed),
		chromedp.Click(chromedp.CSS("#identities button")))
	identities(0)

	step("ask for a passkey", "Open the link that was mailed to you, in this browser.",
		chromedp.Evaluate[chromedp.Void](`document.getElementById("proof-typed").value = ""`),
		chromedp.SendKeys(chromedp.CSS("#proof-typed"), typed),
		chromedp.Click(chromedp.CSS("#passkey-add")))
	step("add and confirm the first passkey", "Done. Write your recovery codes down: they are shown once.", openLink(t, logs, "factor", 2)...)
	if creds := credentials(t, ctx, authenticator); len(creds) != 1 || !creds[0].IsResidentCredential || creds[0].SignCount < 1 {
		t.Fatalf("the authenticator holds %d passkeys, want one that has signed", len(creds))
	}
	codes := strings.Fields(textOf(t, ctx, "codes"))
	if len(codes) != 10 {
		t.Fatalf("the page shows %d recovery codes, want 10", len(codes))
	}
	if got := textOf(t, ctx, "methods"); got != "pwd, hwk, mfa" {
		t.Fatalf("the session proves %q after the confirmation", got)
	}

	step("sign out", "Signed out.", chromedp.Click(chromedp.CSS("#signout")))
	if got := textOf(t, ctx, "codes"); got != "" {
		t.Fatal("the page still holds the recovery codes after the sign-out")
	}
	step("sign in with the passkey", "Signed in.", chromedp.Click(chromedp.CSS("#signin-passkey")))

	step("set up an authenticator app with the passkey as proof", "Add the account to your app, then type the code it shows.",
		chromedp.Evaluate[chromedp.Void](`document.getElementById("proof-typed").value = ""`),
		chromedp.Click(chromedp.CSS("#proof-passkey")),
		chromedp.Click(chromedp.CSS("#totp-begin")))
	step("confirm it", "Done.",
		chromedp.SendKeys(chromedp.CSS("#totp-code"), codeOf(t, textOf(t, ctx, "totp-shown"), time.Now())),
		chromedp.Click(chromedp.CSS("#totp-form button[type=submit]")))
	if got := textOf(t, ctx, "authenticator"); got != "Set up." {
		t.Fatalf("the page says of the authenticator app: %q", got)
	}

	run(t, ctx, "link an identity with the passkey as proof", chromedp.Click(chromedp.CSS("#identity-add")))
	backFromTheProvider(t, ctx, "Done.")
	identities(1)
	step("sign out", "Signed out.", chromedp.Click(chromedp.CSS("#signout")))
	run(t, ctx, "sign in with the provider", chromedp.Click(chromedp.CSS("#signin-provider")))
	backFromTheProvider(t, ctx, "Now your second factor.")
	step("then use the passkey", "Signed in.", chromedp.Click(chromedp.CSS("#second-passkey")))
	if got := textOf(t, ctx, "methods"); got != "fed, hwk, mfa" {
		t.Fatalf("the session proves %q after the provider and the passkey", got)
	}
	step("sign out everywhere", "Signed out everywhere.", chromedp.Click(chromedp.CSS("#signout-everywhere")))

	for _, event := range []string{"token_consumed", "passkey_registered", "second_factor_verified", "passkey_signed_in", "totp_confirmed", "federation_verified", "subject_sessions_revoked"} {
		if !strings.Contains(logs.String(), "event="+event) {
			t.Errorf("the example logged no %s event", event)
		}
	}
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "_refused") || strings.Contains(line, "a request was refused") || strings.Contains(line, "level=ERROR") {
			t.Errorf("the example logged %s", line)
		}
	}

	// A session that rests on a code of the old sheet ends with that sheet. The new codes stay on the
	// page for their owner, and the next account that signs in on it finds none.
	signIn := func(who, want string) {
		t.Helper()
		step("sign in as "+who, want,
			chromedp.Evaluate[chromedp.Void](`document.getElementById("signin-address").value = ""`),
			chromedp.SendKeys(chromedp.CSS("#signin-address"), who),
			chromedp.SendKeys(chromedp.CSS("#signin-typed"), typed),
			chromedp.Click(chromedp.CSS("#signin-form button[type=submit]")))
	}
	next := strings.ToLower(rand.Text()) + "@example.test"
	step("sign up a second account", "If the address can be used, a message is on its way.",
		chromedp.Evaluate[chromedp.Void](`document.getElementById("signup-form").reset()`),
		chromedp.SendKeys(chromedp.CSS("#signup-address"), next),
		chromedp.SendKeys(chromedp.CSS("#signup-typed"), typed),
		chromedp.Click(chromedp.CSS("#signup-form button[type=submit]")))
	step("verify its address", "Your address is verified. Sign in.", openLink(t, logs, "verify", 2, typed)...)
	signIn(address, "Now your second factor.")
	step("use a recovery code", "Signed in.",
		chromedp.SendKeys(chromedp.CSS("#second-code"), codes[0]),
		chromedp.Click(chromedp.CSS("#second-form button[type=submit]")))
	step("replace the sheet that the session rests on", "Done. Sign in again. Write your recovery codes down: they are shown once.",
		chromedp.Evaluate[chromedp.Void](`document.getElementById("proof-passkey").checked = false; document.getElementById("proof-typed").value = ""`),
		chromedp.SendKeys(chromedp.CSS("#proof-typed"), typed),
		chromedp.SendKeys(chromedp.CSS("#proof-code"), codes[1]),
		chromedp.Click(chromedp.CSS("#codes-new")))
	shown := chromedp.Evaluate[bool](`document.getElementById("codes").checkVisibility()`)
	if n := len(strings.Fields(textOf(t, ctx, "codes"))); n != 10 || !get(t, ctx, "look at the new codes", shown) {
		t.Fatalf("the session is over and the page holds %d new recovery codes, want 10 in sight", n)
	}
	signIn(next, "Signed in.")
	if n := len(strings.Fields(textOf(t, ctx, "codes"))); n != 0 || get(t, ctx, "look for the codes", shown) {
		t.Fatalf("the page holds %d recovery codes of the account before the one signed in", n)
	}
}

// backFromTheProvider waits until the browser has been at the provider and the page shows want
// after it, with nothing of the way left in its address.
func backFromTheProvider(t *testing.T, ctx context.Context, want string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		// Between two pages there is none to ask, and the page before has a watched status line.
		got, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.__status ? "" : document.getElementById("status").textContent + " " + location.pathname + location.hash`))
		if err == nil && got == want+" /" {
			watchStatus(t, ctx)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the provider the page shows %q, want %q (%v)", got, want, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// openLink waits for the nth message with a link of that name, counted from 1, opens the link in
// the page and presses the button there. A link that asks for a password is given typed.
func openLink(t *testing.T, logs *lockedBuffer, name string, nth int, typed ...string) []chromedp.Action[chromedp.Void] {
	t.Helper()
	pattern := regexp.MustCompile(regexp.QuoteMeta(exampleURL) + `#\S*` + regexp.QuoteMeta(name) + `=\S+`)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if found := pattern.FindAllString(logs.String(), -1); len(found) >= nth {
			_, fragment, _ := strings.Cut(found[nth-1], "#")
			steps := []chromedp.Action[chromedp.Void]{chromedp.Evaluate[chromedp.Void](fmt.Sprintf("location.hash = %q", fragment))}
			for _, v := range typed {
				steps = append(steps, chromedp.SendKeys(chromedp.CSS("#link-next"), v))
			}
			return append(steps, chromedp.Click(chromedp.CSS("#link-form button")))
		}
		if time.Now().After(deadline) {
			t.Fatalf("no message %d with the link %q in 15s", nth, name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func textOf(t *testing.T, ctx context.Context, id string) string {
	t.Helper()
	return get(t, ctx, "read #"+id, chromedp.Evaluate[string](fmt.Sprintf("document.getElementById(%q).textContent", id)))
}

// codeOf is what an authenticator app shows: RFC 6238 with the parameters every app has.
func codeOf(t *testing.T, shared string, at time.Time) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(shared)
	if err != nil {
		t.Fatalf("the page shows no base32: %v", err)
	}
	mac := hmac.New(sha1.New, raw)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(at.Unix()/30)))
	sum := mac.Sum(nil)
	from := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[from:])&0x7fffffff%1_000_000)
}
