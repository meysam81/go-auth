// Package attempt budgets attempts with fixed windows and keys that name nobody.
//
// A [Limiter] is one named budget. A [PasswordGuard] holds the budgets of
// password sign-in and the order they are hit in. The package never compares a
// credential, never sends mail and never keeps a count: every count is in the
// store the caller passes, and every instant is the caller's.
//
// # Rules
//
//  1. A guessable secret is gated by a Hit before the compare, never by a Peek
//     alone: requests sent at the same moment all pass a Peek (CWE-307).
//  2. A window opens at its first hit and never slides. The end of a refusal is
//     known when it starts, and more hits cannot extend it.
//  3. Only a key that names the account which just succeeded is reset. A source
//     never is: an attacker who signs in to an own account would refill the
//     budget that they spend on others.
//  4. A hit and a mark are committed before the compare, on a store that no
//     transaction of the request can roll back. A sign-in that rolls back on
//     failure would erase its own count and allow unlimited guessing.
//  5. An error of a store refuses the request. So does a count that no open
//     window has: fewer than one hit, or a close at or before now. Password
//     sign-in is then unavailable, never unthrottled. A store's error that
//     carries a sentinel of any package of this module but store.ErrNotFound is
//     kept as text only: a Lift that failed does not read as one that stands.
//  6. [ErrExceeded] is the one refusal of a Limiter. The [Count] comes with it and
//     says when to come back; with any other error it is zero. Begin answers with
//     a [Decision] and not with a refusal, and on any error its [Gate] is zero.
//
// Everything that was not set refuses: a nil or zero Limiter, guard or [Key], a
// Key made by another Limiter, an empty identifier or part, a client address that
// was not resolved (except in Lift, which then resets no pair), a zero now, a zero
// Gate. Such a call reaches no store and records no event. A Key belongs to the
// Limiter that made it, so an application builds each Limiter once, at start-up.
//
// # Password sign-in
//
// Begin peeks at the budgets of the client's networks, hits the pair of
// identifier and narrow network, reads the step-up mark and hits the identifier:
//
//	either network reached              Blocked  until the later close; nothing is spent
//	pair above Pair.Max                 Blocked  until its close; the identifier is not hit
//	identifier above Stop               Closed
//	marked, or identifier above Ceiling Ceiling
//	identifier above Friction           Friction
//	otherwise                           Proceed
//
// Above the ceiling Begin also marks the identifier, before it returns. A mark
// has no window: the identifier stays stepped up until Lift, whatever is reset,
// swept or closed. The store holds the same rows for an identifier that names an
// account and for one that names nobody, so no answer tells which it was
// (CWE-204). This is why the mark is kept by identifier and not on the account.
//
// The order an application keeps. No flow is composed here, so each rule belongs
// in a test of the application.
//
//  1. Normalize the identifier with the function that the account lookup uses:
//     two spellings must share a budget.
//  2. Resolve the client address. One that cannot be resolved is a server error.
//  3. Begin. A request limiter in front, a Limiter hit on every request from one
//     network with a high Max, bounds a burst.
//  4. Blocked: answer "too many attempts" with RetryAt, without looking the
//     account up.
//  5. Look the account up. Then make the same reads for an account and for none,
//     under a fixed subject id that no account holds, and answer that id like an
//     account without a password, never with an error (CWE-204). Its credential
//     epoch is one constant that is not zero: a zero one reads as unanswered,
//     and unknown identifiers alone would get a server error. First read the
//     credential fingerprint that the session is minted against, so a password
//     change during the sign-in refuses the session. Then read the password digest,
//     its version and whether it was invalidated, in one read, so an old digest
//     never meets a new version.
//  6. Compare. Without a digest, and at Closed, do the same work on a dummy one.
//     An error of the compare is a server error. A password that the application
//     invalidated is from here on a mismatch, in the answer and in the counts: any
//     other answer confirms a leaked password to whoever holds it.
//  7. Proceed or Friction, no match: ChargeSources, then "wrong identifier or
//     password".
//  8. Proceed or Friction, match: the account checks, Succeeded, a rehash, which
//     fails closed, the second factor, the session. The checks come only after a
//     match, so a refusal tells a stranger nothing, unless the stranger set the
//     password, as at a sign-up. So answer an account whose address is not verified as
//     in step 7, call ChargeSources with matched true, and mail its link again within
//     the budget of the address alone. The writes of that letter show to a stopwatch.
//     An account refused here gets no Succeeded and no rehash.
//  9. Ceiling or Closed: the same work and one answer for every input, status,
//     body, headers and cookies alike. ChargeSources; set a random value in a
//     __Host- cookie; write one queue row with its SHA-256, the subject, the
//     fingerprint, the password version, the instant of the compare and a flag to
//     send, which is set for a match only. Write nothing else, no rehash among it:
//     a write made only for a right password shows to a stopwatch.
//  10. A worker, off the answer path, drops the rows without the flag. For the
//     others it applies the account checks, spends the step-up mail budget and
//     then issues a one-time token of 256 bits and of a purpose of its own, for
//     at most 10 minutes, bound to the row, voiding the older ones of the
//     subject, and mails it in the fragment of a link. The budget is spent first,
//     so a refused send voids no earlier token.
//  11. Redemption is a POST behind the origin guard. Check the token; compare its
//     binding with the SHA-256 of the cookie in constant time, and refuse a
//     mismatch like a bad token, without spending it; consume it. The password
//     must still have the version of the binding and not be invalidated, and the
//     account checks must pass: otherwise refuse and lift nothing. Then Lift
//     every identifier of the account, and go on with the second factor and the
//     session, with the fingerprint and the password version of the binding and
//     not with ones read now. The password was proved at the compare, not at the
//     click.
//  12. A completed password reset calls Lift for every identifier of the account.
//     Passkey sign-in and account recovery are never closed by a password budget.
//
// The mailed secret is a long token and not a short code: a short code needs a
// budget of its own, which a stranger can spend to lock the owner out. The cookie
// binds it to the browser that typed the password. Without that, whoever holds
// the password has the owner mailed, and the owner's click lifts the step-up for
// them. NIST SP 800-63B-4 does not accept email as an out-of-band authenticator:
// the step-up is a brake on an attacked password, never a second factor.
//
// # Other budgets
//
// A step-up inside a session is a Limiter keyed on the subject, hit before the
// password is compared. It is never the PasswordGuard: a stolen session could
// otherwise close the owner's sign-in.
//
// Each kind of mail has a Limiter keyed on the recipient, hit before sending, and
// one keyed on the source. Over budget nothing is sent, and the answer is the one
// of a mail that was. The step-up mail has a budget of its own: a stranger could
// use up the one of reset mails.
//
// A request limit is a Limiter keyed on [Networks.Strings] and the path. A second
// factor keeps its budget in its own challenge record, because a success there
// gives an attempt back and a [Counter] cannot.
//
// # Stores
//
// Times are kept to the microsecond. Keys compare as bytes and are at most 256
// bytes. Every method that takes an instant refuses a zero one: a window opened
// there is closed for every real now, and nothing would be counted. A replica is
// not a store of this package. The tables of the reference store are
// goauth_attempts(k PRIMARY KEY, n, reset_at) and goauth_attempt_marks(k PRIMARY
// KEY, marked_at).
//
//	Hit     one step for each key: of N concurrent hits the store counts N
//	        INSERT (k, n, reset_at) VALUES (:k, 1, :now + :window)
//	        ON CONFLICT (k) DO UPDATE SET
//	          n = CASE WHEN goauth_attempts.reset_at <= :now
//	            THEN 1 ELSE goauth_attempts.n + 1 END,
//	          reset_at = CASE WHEN goauth_attempts.reset_at <= :now
//	            THEN excluded.reset_at ELSE goauth_attempts.reset_at END
//	        RETURNING n, reset_at
//	Reset   DELETE WHERE k = :k
//	Peek    SELECT n, reset_at WHERE k = :k AND reset_at > :now
//	Sweep   on SQLite:
//	        DELETE WHERE k IN (SELECT k WHERE reset_at <= :before LIMIT :limit)
//	          AND reset_at <= :before
//	        on PostgreSQL:
//	        WITH due AS MATERIALIZED (SELECT k WHERE reset_at <= :before
//	          LIMIT :limit FOR UPDATE SKIP LOCKED)
//	        DELETE WHERE k IN (SELECT k FROM due) AND reset_at <= :before
//	Mark    INSERT ... ON CONFLICT (k) DO NOTHING
//	Marked  SELECT 1 WHERE k IN (...) LIMIT 1
//	Unmark  DELETE WHERE k IN (...)
//
// The CASE expressions of Hit name the table. PostgreSQL refuses a bare column
// there, ambiguous beside excluded (measured on version 17.12). SQLite takes both
// (measured on version 3.54.1).
//
// Sweep must not delete a window that a concurrent Hit reopened after the inner
// select, which refills a budget. SQLite has one writer at a time, so the plain
// form is enough there. PostgreSQL, under read committed, takes the rows with FOR
// UPDATE SKIP LOCKED in a materialized common table expression: a row that
// somebody holds is left for the next run. The plain form keeps the reopened
// window too, by the condition it repeats, but it waits for each row while it
// holds others. Every Hit on those waits with it, and it can end in a deadlock
// with a transaction that takes two keys, or with a second sweep whose plan takes
// the rows in another order (measured on versions 15.20, 17.12 and 19.0).
//
// On Redis, Hit is one script and a TTL collects closed windows in place of
// Sweep. The server must not evict under memory pressure: anyone can create keys,
// and eviction lifts budgets. [Marks] also need persistence there.
//
// Package authtest/attempttest proves a store against this contract.
//
// Hit makes a row for each key before anything is validated, so an application
// runs Sweep, with before at now less the skew of its clocks. A mark costs an
// attacker more than Ceiling attempts and stays until Lift. An application that
// deletes old marks lifts those step-ups.
//
// # Keys, rotation
//
// A key is "v1." and the unpadded base64url of the [keyring.Digest], under the
// purpose of the budget, of [keyring.Frame] of its parts. A Limiter uses the
// purpose attempt.limit.<name>. The guard uses attempt.guard.<name>.pair, .ident,
// .narrow and .wide, and keeps a mark under the .ident key, so no Limiter reaches
// its rows. A row names no identifier and no address while the secrets of the
// ring are secret. Whoever holds them can test a guess, or list all of IPv4.
//
// Promoting a ring key changes every key of a counter: each budget resets once,
// and is doubled while the promotion rolls out. A mark is read under every ring
// key and written again under the active one at the next attempt. Lift also resets
// the counts under every ring key, because one left above the ceiling would mark
// the identifier again. Succeeded resets them under the active key alone: a count
// under another key stands until its window closes. Removing a ring key orphans
// the marks that are still under it.
//
// # Clocks
//
// Windows are decided by the caller's now. A clock that runs ahead closes a
// window early, by the skew and once; one that runs behind, or was set back,
// keeps it open. Skew never opens a window twice.
//
// # Events
//
// A Limiter records audit.AttemptsExceeded with its name for every ErrExceeded,
// which stays one when the event is lost. The guard records it for Blocked, with
// the scope pair or source, and for Ceiling and Closed, with the scope
// identifier; audit.StepUpMarked for a new mark, once per call that marks it, so
// calls that run at the same time each record one; audit.PasswordRefused for
// every attempt that ChargeSources takes. PasswordSucceeded and StepUpLifted are
// recorded before the first write. No event names an identifier, an address or a
// key.
//
// # What it does not do
//
// There is no refund, no decrement, no sliding window, no CAPTCHA, delay or
// notification, and no counter in memory for production: a count for each
// process multiplies the budget by the number of processes.
//
//   - A fixed window admits up to twice its limit across its boundary.
//   - Source budgets are peeked, so that a success does not charge a network that
//     others share. A burst from one source passes until its first failure is
//     charged. The pair and the identifier bound each account exactly.
//   - A caller that hangs up before the answer learns nothing, and is not charged
//     for the source budget when the store gives up with the request. The event is
//     recorded. The pair and the identifier were hit before the compare, and stand.
//   - Only an IPv4-mapped address is taken for its IPv4 address. Behind a
//     translator that maps IPv4 clients into one IPv6 /96, such as 64:ff9b::/96
//     (RFC 6052), all of them are one network and share its budgets, so the
//     failures of one block the others. Resolve the address from in front of it.
//   - Someone who shares the network of the owner shares the pair, and can use it
//     up until it closes. Keep that window short.
//   - Stop bounds guesses and not work: at Closed the application does the same
//     work without the stored password. With Stop, an attacker who keeps the count
//     above it keeps the owner from the step-up mail until the window closes. With
//     [NoStop] the comparisons are unbounded, and safety rests on the one answer.
//   - An attacker at or below Ceiling in every window is never marked. The 100
//     consecutive failures of NIST SP 800-63B-4, section 3.2.2, are not counted
//     across windows. A long window and a low Ceiling keep the rate small.
//   - A Lift beside a Begin of the same identifier can be undone by it, which
//     costs the owner one more step-up.
//   - An account with two identifiers has two budgets and two marks.
//   - The identifier is counted within its window. When that closes the count
//     starts again, while a mark stays.
//   - An unknown identifier, or an account without a password, reads fewer rows
//     than an account with many credentials.
//   - The mailed link works only in the browser that made the attempt. An owner
//     whose mail opens elsewhere copies the link, or resets the password.
//   - Someone who holds the password can void the owner's pending link with a new
//     one, as often as the mail budget allows. Anyone who knows an address can
//     spend the budget of its reset mails, and that of its verification mails: the
//     owner of an address that is not verified gets no link for as long as they go on.
//   - Friction is known before the compare. An application that asks for it only
//     afterwards has added a notice and not a gate.
package attempt
