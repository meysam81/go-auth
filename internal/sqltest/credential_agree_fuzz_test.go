package sqltest

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
)

// As FuzzStoresAgree, for the token, attempt, TOTP and recovery stores: both databases
// answer alike, and what one stores comes back as it was given.
func FuzzCredentialStoresAgree(f *testing.F) {
	const micro = int64(1_700_000_000_000_000)
	f.Add("subject", "purpose", "key", "id", []byte{1}, []byte{2}, uint64(5), uint16(3), micro, micro+1)
	f.Add("\u00e9", "\u2028", "%", "_", bytes.Repeat([]byte{0xff}, 66), []byte{0}, uint64(math.MaxInt64), uint16(0), int64(1), int64(-1))
	f.Add("a ", "", "K", "", []byte{0}, []byte(nil), uint64(math.MaxInt64)+1, uint16(65535), int64(1)<<62, int64(0))
	f.Add("s", "p", strings.Repeat("k", 256), "i", []byte{}, []byte{}, uint64(0), uint16(1), micro, micro)
	// One text that PostgreSQL cannot hold in a call that is right otherwise.
	for _, bad := range []string{"\xff", "\x00"} {
		for at := range 4 {
			text := [4]string{"subject", "purpose", "key", "id"}
			text[at] += bad
			f.Add(text[0], text[1], text[2], text[3], []byte{1}, []byte{2}, uint64(5), uint16(3), micro, micro+1)
		}
	}
	pools := []*pool{onSQLite.migrated(f, options{}), onPostgres.migrated(f, options{})}
	all := make([]stores, 0, len(pools))
	for _, p := range pools {
		all = append(all, newStores(f, p.handle(f)))
	}
	f.Fuzz(func(t *testing.T, subject, purpose, key, id string, raw, binding []byte, step uint64, count uint16, issued, expires int64) {
		seen := make([]string, 0, len(all))
		for i, s := range all {
			for _, table := range []string{"goauth_tokens", "goauth_attempts", "goauth_attempt_marks", "goauth_totp", "goauth_recovery_codes", "goauth_recovery_sheets"} {
				mustExec(t, pools[i], "DELETE FROM "+table)
			}
			pools[i].w.forget()
			made, ends := time.UnixMicro(issued).UTC(), time.UnixMicro(expires).UTC()
			seen = append(seen, strings.Join([]string{
				agreeTokens(t, s, token.Record{Digest: raw, Purpose: token.Purpose(purpose), Subject: subject, Binding: binding, IssuedAt: made, ExpiresAt: ends}),
				agreeAttempts(t, s, key, time.Duration(count)*time.Microsecond),
				agreeTOTP(t, s, totp.Record{Subject: subject, ID: id, Secret: raw, State: totp.Pending, LastStep: step, Failures: int(count), CreatedAt: made, ExpiresAt: ends}),
				agreeRecovery(t, s, recovery.Sheet{Subject: subject, ID: id, Digests: []keyring.Digest{raw, append([]byte{1}, raw...)}, CreatedAt: made}),
			}, "; "))
		}
		if seen[0] != seen[1] {
			t.Fatalf("sqlite   %s\npostgres %s", seen[0], seen[1])
		}
	})
}

// agreeNow is the instant every fuzzed call is made at.
var agreeNow = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

// agreed names the answer of a call: both databases must give the same one.
func agreed(call string, err error) string {
	switch {
	case err == nil:
		return call + " ok"
	case errors.Is(err, store.ErrNotFound):
		return call + " not found"
	case errors.Is(err, store.ErrDuplicate):
		return call + " duplicate"
	}
	return call + " failed"
}

func agreeTokens(t *testing.T, s stores, r token.Record) string {
	t.Helper()
	ctx, digests := t.Context(), []keyring.Digest{{9, 9}, r.Digest}
	insert := s.tokens.Insert(ctx, r, agreeNow)
	found, find := s.tokens.Find(ctx, r.Purpose, digests, agreeNow)
	if find == nil {
		requireSame(t, "the token", found, r, insert)
	}
	if live := r.ExpiresAt.After(agreeNow); insert == nil && (find == nil) != live {
		t.Fatalf("Find of a token that is live %v: %v", live, find)
	}
	spent, consume := s.tokens.Consume(ctx, r.Purpose, digests, agreeNow)
	if consume == nil {
		r.UsedAt = agreeNow
		requireSame(t, "the consumed token", spent, r, insert)
	}
	_, again := s.tokens.Consume(ctx, r.Purpose, digests, agreeNow)
	if again == nil {
		t.Fatal("a token was consumed twice")
	}
	held := s.tokens.Import(ctx, r, digests, agreeNow)
	n, invalidate := s.tokens.Invalidate(ctx, r.Purpose, r.Subject, agreeNow)
	return strings.Join([]string{
		agreed("insert", insert), agreed("find", find), agreed("consume", consume), agreed("again", again), agreed("import", held),
		agreed("invalidate", invalidate), fmt.Sprint(n),
	}, ", ")
}

func agreeAttempts(t *testing.T, s stores, key string, window time.Duration) string {
	t.Helper()
	ctx := t.Context()
	first, hit := s.attempts.Hit(ctx, key, window, agreeNow)
	second, again := s.attempts.Hit(ctx, key, window, agreeNow)
	open, peek := s.attempts.Peek(ctx, key, agreeNow)
	if hit == nil {
		want := 1 // a window of no length is closed when it opens
		if window > 0 {
			want = 2
		}
		if first.N != 1 || second.N != want || !second.ResetAt.Equal(agreeNow.Add(window)) || peek != nil || (open.N == want) != (window > 0) {
			t.Fatalf("two hits in a window of %v count %+v, %+v, and then %+v is open: %v", window, first, second, open, peek)
		}
	}
	mark := s.attempts.Mark(ctx, key, agreeNow)
	marked, look := s.attempts.Marked(ctx, []string{"another", key})
	if marked != (mark == nil && look == nil) {
		t.Fatalf("Mark = %v, and Marked = (%v, %v)", mark, marked, look)
	}
	return strings.Join([]string{agreed("hit", hit), agreed("again", again), agreed("peek", peek), agreed("mark", mark), agreed("marked", look)}, ", ")
}

func agreeTOTP(t *testing.T, s stores, r totp.Record) string {
	t.Helper()
	ctx := t.Context()
	put := s.totps.PutPending(ctx, r, agreeNow)
	pending, read := s.totps.Pending(ctx, r.Subject, agreeNow)
	if read == nil {
		requireSame(t, "the pending record", pending, r, put)
	}
	n, counted, count := s.totps.CountAttempt(ctx, r.Subject, r.ID, 100, agreeNow)
	if counted && n != r.Failures+1 {
		t.Fatalf("%d failures and one more are %d", r.Failures, n)
	}
	enabled, enable := s.totps.Enable(ctx, r.Subject, r.ID, append(keyring.Sealed{1}, r.Secret...), r.LastStep, agreeNow)
	current, held := s.totps.Current(ctx, r.Subject)
	if enabled != (held == nil) {
		t.Fatalf("Enable = (%v, %v), and Current answers %v", enabled, enable, held)
	}
	if enabled {
		want := r
		want.Secret, want.State, want.Failures, want.ConfirmedAt, want.ExpiresAt = append(keyring.Sealed{1}, r.Secret...), totp.Enabled, 0, agreeNow, time.Time{}
		requireSame(t, "the current record", current, want, nil)
	}
	same, advance := s.totps.AdvanceStep(ctx, r.Subject, r.ID, r.LastStep, agreeNow)
	next, onward := s.totps.AdvanceStep(ctx, r.Subject, r.ID, r.LastStep+1, agreeNow)
	if same || next != (enabled && onward == nil) {
		t.Fatalf("after step %d the same one is accepted: %v, and the next: %v, %v", r.LastStep, same, next, onward)
	}
	return strings.Join([]string{
		agreed("put", put), agreed("pending", read), agreed("count", count), fmt.Sprint(counted), agreed("enable", enable), agreed("current", held),
		agreed("advance", advance), agreed("onward", onward),
	}, ", ")
}

func agreeRecovery(t *testing.T, s stores, sheet recovery.Sheet) string {
	t.Helper()
	ctx, code := t.Context(), sheet.Digests[1:]
	replace := s.sheets.Replace(ctx, sheet, agreeNow)
	status, read := s.sheets.Status(ctx, sheet.Subject)
	if (replace == nil) != (read == nil) {
		t.Fatalf("Replace = %v, and Status answers %v", replace, read)
	}
	if read == nil {
		requireSame(t, "the sheet", status, recovery.Status{SheetID: sheet.ID, Remaining: 2, CreatedAt: sheet.CreatedAt}, nil)
	}
	left, spend := s.sheets.Spend(ctx, sheet.Subject, code, agreeNow)
	if spend == nil && left.Remaining != 1 {
		t.Fatalf("%d codes are left of 2", left.Remaining)
	}
	_, again := s.sheets.Spend(ctx, sheet.Subject, code, agreeNow)
	if again == nil || (spend == nil) != (replace == nil) {
		t.Fatalf("Replace = %v, then Spend = %v and once more %v", replace, spend, again)
	}
	return strings.Join([]string{agreed("replace", replace), agreed("status", read), agreed("spend", spend), agreed("again", again)}, ", ")
}
