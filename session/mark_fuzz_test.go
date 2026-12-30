package session_test

import (
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// FuzzReauth_TheMarkOverASequence drives one family as an application that keeps the contract,
// it builds every request from the session as recorded, less what this request
// removed, plus what it proved, and names a passkey that verified now. One kind of
// request breaks it: it is built from the session as it was at the sign-in. truth is
// the set of passkeys that really did verify the user in this session.
//
// Invariants: a recorded mfa has a passkey of truth among the recorded proofs; a
// name that is not among the proofs never changes an outcome; a request gains the mark
// only by a name; the mark is not lost while every recorded passkey stays.
func FuzzReauth_TheMarkOverASequence(f *testing.F) {
	f.Add([]byte{3, 1, 0, 0, 1, 1, 0, 2, 4, 0, 5, 1, 2, 0})
	f.Add([]byte{5, 0, 1, 3, 1, 2, 0, 1, 7, 0, 6, 0})
	f.Add([]byte{15, 2, 2, 1, 2, 0, 9, 3, 0, 0, 0, 1})
	f.Add([]byte{3, 1, 0, 9, 8, 0})              // the passkey that verified is removed, then the request of before
	f.Add([]byte{3, 1, 0, 9, 1, 72, 0, 9, 8, 4}) // and the other one verifies in between
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) < 2 {
			return
		}
		w := newWorld(t, func(c *session.Config) { c.Audit = audit.Discard() })
		key := func(n int) []byte { return []byte{'k', byte(n)} }
		held := map[int]bool{0: true, 1: true, 2: true}
		knows := true
		publish := func() {
			var ids [][]byte
			for n := range 40 {
				if held[n] {
					ids = append(ids, key(n))
				}
			}
			w.creds.change(w.subject, func(s *amr.CredentialState) {
				s.Passkeys = amr.Held(ids...)
				holdTOTP(s)
				if !knows {
					noPassword(s)
				}
			})
		}
		publish()
		// The sign-in: a password, a code and the passkeys of ops[0], one of which verified.
		truth := map[int]bool{}
		var mintKeys []int
		for n := range 3 {
			if ops[0]&(1<<n) != 0 {
				mintKeys = append(mintKeys, n)
			}
		}
		i := w.mint(twoFactor, func(r *session.MintRequest) {
			if len(mintKeys) == 0 {
				return
			}
			r.Methods = append(r.Methods, amr.HWK)
			for _, n := range mintKeys {
				r.Proofs = append(r.Proofs, passkey(key(n)))
			}
			if ops[1]&1 != 0 {
				r.Methods = append(r.Methods, amr.MFA)
				truth[mintKeys[int(ops[1]>>1)%len(mintKeys)]] = true
			}
		})
		family, last := i.Session.Family, i.Token
		atSignIn := w.record(family)
		next := 3

		numberOf := func(p amr.Proof) (int, bool) {
			if p.Kind != amr.PasskeyInput {
				return 0, false
			}
			return int(p.ID[1]), true
		}
		methodsFor := func(methods []amr.Method, proofs []amr.Proof) []amr.Method {
			has := func(k amr.InputKind) bool {
				return slices.ContainsFunc(proofs, func(p amr.Proof) bool { return p.Kind == k })
			}
			out := []amr.Method{}
			for _, m := range methods {
				switch {
				case slices.Contains(out, m):
				case m == amr.PWD && !has(amr.PasswordInput):
				case m == amr.OTP && !has(amr.TOTPInput):
				case m == amr.HWK && !has(amr.PasskeyInput):
				case m == amr.MFA && !has(amr.PasskeyInput):
				default:
					out = append(out, m)
				}
			}
			return out
		}
		check := func(what string, got session.Issued) {
			rec := w.record(family)
			if !slices.Equal(rec.Methods, got.Session.Methods) {
				t.Fatalf("%s: the answer %v, the record %v", what, got.Session.Methods, rec.Methods)
			}
			if !slices.Contains(rec.Methods, amr.MFA) {
				return
			}
			for _, p := range rec.Proofs {
				if n, ok := numberOf(p); ok && truth[n] {
					return
				}
			}
			t.Fatalf("%s: mfa without a backing: methods %v proofs %v truth %v", what, rec.Methods, rec.Proofs, truth)
		}
		for o := 2; o+1 < len(ops) && o < 40; o += 2 {
			op, arg := ops[o]%10, int(ops[o+1])
			rec := w.record(family)
			from := rec // what the next request is built on
			if rec.State != session.StateActive {
				return
			}
			had := slices.Contains(rec.Methods, amr.MFA)
			var keys []int
			for _, p := range rec.Proofs {
				if n, ok := numberOf(p); ok {
					keys = append(keys, n)
				}
			}
			var all []int
			for n := range 40 {
				if held[n] {
					all = append(all, n)
				}
			}
			reauth := func(what string, removed []int, stepped int, verified, alone, lie bool) {
				publish()
				var proofs []amr.Proof
				for _, p := range from.Proofs {
					n, isKey := numberOf(p)
					switch {
					case isKey && (slices.Contains(removed, n) || alone):
					case p.Kind == amr.PasswordInput && !knows:
					default:
						proofs = append(proofs, p)
					}
				}
				methods := slices.Clone(from.Methods)
				var named amr.Proof
				if stepped >= 0 && held[stepped] {
					p := passkey(key(stepped))
					if !slices.ContainsFunc(proofs, func(q amr.Proof) bool { return q.Kind == p.Kind && slices.Equal(q.ID, p.ID) }) {
						proofs = append(proofs, p)
					}
					methods = append(methods, amr.HWK)
					if verified {
						methods = append(methods, amr.MFA)
						named = p
					}
				}
				methods = methodsFor(methods, proofs)
				req := w.stepUp(session.Session{Family: family, Subject: w.subject, Methods: methods, Proofs: proofs}, base)
				req.UserVerified = named
				if lie && named.ID == nil {
					// a name that is not among the proofs
					req.UserVerified = passkey([]byte{'z', byte(arg)})
				}
				before := truth
				if verified && stepped >= 0 && held[stepped] {
					truth = map[int]bool{stepped: true}
					for n := range before {
						truth[n] = true
					}
				}
				stays := true
				for _, n := range keys {
					if !slices.ContainsFunc(proofs, func(q amr.Proof) bool { m, ok := numberOf(q); return ok && m == n }) {
						stays = false
					}
				}
				got, err := w.reauth(req, base)
				if err != nil {
					requireZero(t, what, got)
					truth = before
					return
				}
				last = got.Token
				asked := slices.Contains(methods, amr.MFA)
				want := asked && (named.ID != nil || had && stays && len(keys) > 0)
				if got := slices.Contains(got.Session.Methods, amr.MFA); got != want {
					t.Fatalf("%s: mark %v, want %v (methods asked %v, stays %v, keys %v, named %v, lie %v)", what, got, want, methods, stays, keys, named.ID, lie)
				}
				check(what, got)
			}
			switch op {
			case 0: // remove a passkey of the session or of the account, stepped up with another or itself
				if len(all) == 0 {
					continue
				}
				gone := all[arg%len(all)]
				with := all[(arg>>3)%len(all)]
				held[gone] = false
				// The one removed may be the one stepped up with: it is no longer a proof.
				stepped := with
				if with == gone {
					stepped = -1
				}
				reauth("remove", []int{gone}, stepped, arg&64 != 0, arg&128 != 0, arg&4 != 0)
			case 1: // step up with a passkey
				if len(all) == 0 {
					continue
				}
				reauth("step-up", nil, all[arg%len(all)], arg&64 != 0, false, arg&4 != 0)
			case 2: // step up, passing its proofs alone
				if len(all) == 0 {
					continue
				}
				reauth("alone", nil, all[arg%len(all)], arg&64 != 0, true, arg&4 != 0)
			case 3: // refresh
				got, err := w.tryRefresh(last, base)
				if err != nil {
					continue
				}
				last = got.Token
				if slices.Contains(got.Session.Methods, amr.MFA) != had {
					t.Fatalf("a refresh changed the mark")
				}
				check("refresh", got)
			case 4: // add a passkey and restamp
				if next >= 30 {
					continue
				}
				publish()
				before := w.creds.of(w.subject)
				n := next
				next++
				held[n] = true
				publish()
				got, err := w.restamp(session.RestampRequest{Family: family, Subject: w.subject, Before: before, Added: []amr.Proof{passkey(key(n))}}, base)
				if err != nil {
					continue
				}
				last = got.Token
				if slices.Contains(got.Session.Methods, amr.MFA) != had {
					t.Fatalf("a restamp changed the mark")
				}
				check("restamp", got)
			case 5: // add a passkey, confirm with a ticket
				if next >= 30 {
					continue
				}
				publish()
				before := w.creds.of(w.subject)
				n := next
				next++
				held[n] = true
				publish()
				ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{Family: family, Subject: w.subject, Before: before, Added: []amr.Proof{passkey(key(n))}}, base)
				if err != nil {
					continue
				}
				req := session.ReauthRequest{Family: family, Subject: w.subject, Methods: []amr.Method{amr.HWK}, Proofs: []amr.Proof{passkey(key(n))}, Token: last, Ticket: ticket}
				verified := arg&64 != 0
				old := truth
				if verified {
					req.Methods = append(req.Methods, amr.MFA)
					truth = map[int]bool{n: true}
					for k := range old {
						truth[k] = true
					}
					if arg&1 != 0 {
						req.UserVerified = passkey(key(n))
					}
				}
				got, err := w.reauth(req, base)
				if err != nil {
					truth = old
					continue
				}
				last = got.Token
				want := had && len(keys) > 0 || verified && arg&1 != 0
				if have := slices.Contains(got.Session.Methods, amr.MFA); have != want {
					t.Fatalf("confirm: mark %v, want %v (had %v, keys %v, verified %v)", have, want, had, keys, verified)
				}
				check("confirm", got)
			case 6: // remove the password
				knows = false
				reauth("no password", nil, -1, false, false, arg&4 != 0)
			case 7: // a passkey is removed by someone else: the session is refused or loses the mark
				if len(all) == 0 {
					continue
				}
				gone := all[arg%len(all)]
				held[gone] = false
				publish()
				reauth("removed elsewhere", []int{gone}, -1, false, false, arg&4 != 0)
			case 8: // the request of before: the session of the sign-in, less the passkeys that are gone
				from = atSignIn
				var gone []int
				for _, p := range from.Proofs {
					if n, isKey := numberOf(p); isKey && !held[n] {
						gone = append(gone, n)
					}
				}
				reauth("built before", gone, -1, false, false, arg&4 != 0)
			default: // an empty re-authentication, with a lying name
				reauth("again", nil, -1, false, false, true)
			}
		}
	})
}
