package recovery_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// The result is empty or 16 characters of the alphabet, normalising it again
// changes nothing, and it is what the table of TestNormalise_EveryCharacter says.
func FuzzNormalise(f *testing.F) {
	good := crockford()[16:]
	for _, seed := range []string{
		"", good, recovery.Display(good), strings.ToLower(good), fullWidth(good), good[:15], good + "7", good[:15] + "U", good[:15] + "\xff",
		strings.Repeat("O", 8) + strings.Repeat("l", 8), good[:8] + "\u200b\u3000\u2212" + good[8:],
		good + strings.Repeat(" ", 240), good + strings.Repeat(" ", 241), strings.Repeat("\u017f", 16),
	} {
		f.Add(seed)
	}
	table := typedAs()
	f.Fuzz(func(t *testing.T, s string) {
		var want strings.Builder
		wantOK := len(s) <= 256 && utf8.ValidString(s)
		for _, r := range s {
			as, known := table[r]
			wantOK = wantOK && known
			want.WriteString(as)
		}
		wantOK = wantOK && want.Len() == 16
		got, ok := recovery.Normalise(s)
		if ok != wantOK || ok && got != want.String() || !ok && got != "" {
			t.Fatalf("Normalise(%+q) = %q, %v, want %q, %v", s, got, ok, want.String(), wantOK)
		}
		if !ok {
			return
		}
		if again, ok := recovery.Normalise(got); !ok || again != got {
			t.Fatalf("normalising %q again gives %q, %v", got, again, ok)
		}
		if len(s) < 256 {
			if more, ok := recovery.Normalise(s + "-"); !ok || more != got {
				t.Fatalf("a hyphen behind %+q changes %q to %q, %v", s, got, more, ok)
			}
		}
	})
}

// A fact comes back exactly when the store answered with no error and with a
// status that keeps every rule (CWE-636).
func FuzzSpend_StoreAnswersNeverGrant(f *testing.F) {
	f.Add("sheet", 7, false, uint8(0))
	f.Add("sheet", 0, false, uint8(0))
	f.Add("", 7, false, uint8(0))
	f.Add("sheet", -1, false, uint8(0))
	f.Add("sheet", 19, false, uint8(0))
	f.Add("sheet", 20, false, uint8(0))
	f.Add("sheet", 21, false, uint8(0))
	f.Add("sheet", 7, true, uint8(0))
	f.Add("sheet", 7, false, uint8(1))
	f.Add("sheet", 7, false, uint8(2))
	f.Add("sheet", 7, false, uint8(3))
	m := newManager(f, config(f))
	failures := []error{nil, errStore, store.ErrNotFound, recovery.ErrInvalidCode}
	f.Fuzz(func(t *testing.T, id string, remaining int, zeroTime bool, failure uint8) {
		answer := recovery.Status{SheetID: id, Remaining: remaining, CreatedAt: now}
		if zeroTime {
			answer.CreatedAt = time.Time{}
		}
		down := failures[int(failure)%len(failures)]
		st := &constant{status: answer, err: down}
		sound := down == nil && id != "" && !zeroTime
		code := wrongCode(t)

		fact, err := m.Spend(t.Context(), st, subject, code, now)
		if want := sound && remaining >= 0 && remaining <= 19; (err == nil) != want {
			t.Fatalf("Spend = (%+v, %v) for the answer %+v, %v", fact, err, answer, down)
		}
		if err != nil {
			wantZero(t, "Spend", fact)
		} else if string(fact.Proof.ID) != id || fact.Remaining != remaining || fact.Subject != subject {
			t.Fatalf("the fact %+v is not of the answer %+v", fact, answer)
		}
		if refused := errors.Is(err, recovery.ErrInvalidCode); refused != errors.Is(down, store.ErrNotFound) {
			t.Fatalf("Spend: error = %v for %v", err, down)
		}
		if err := m.Check(t.Context(), st, subject, code, now); (err == nil) != (sound && remaining > 0 && remaining <= 20) {
			t.Fatalf("Check: error = %v for the answer %+v, %v", err, answer, down)
		}
	})
}

// modelSheet is what the oracle knows of a sheet. The codes are nil when they were
// lost with an error.
type modelSheet struct {
	key   string // the active key it was made under
	codes []string
	used  map[string]bool
}

// The managers of one service over time: before a key is promoted, after it, and
// once the old one is gone.
type modelRing struct {
	m      *recovery.Manager
	active string
	keys   []string
}

// FuzzManager_AgainstModel drives the manager with bytes and compares every answer
// with an oracle of plain maps: no code is accepted twice, no fact comes beside an
// error, and no code of a sheet that was replaced or removed is accepted.
func FuzzManager_AgainstModel(f *testing.F) {
	for _, seed := range [][]byte{
		{0, 0, 1, 0, 2, 0, 5, 0, 3, 1, 4, 0},                                      // generated, checked, spent, replayed
		{0, 0, 2, 0, 0, 0, 8, 0, 7, 0, 8, 0, 2, 0},                                // replaced and removed, old codes tried
		{0, 0, 9, 1, 2, 0, 0, 0, 9, 2, 2, 1, 0, 128, 6, 0, 2, 128},                // a key promoted and dropped, two subjects
		{0, 0, 10, 1, 2, 0, 10, 2, 2, 1, 10, 4, 2, 2, 10, 2, 0, 0, 2, 0},          // the store and the log fail
		{0, 0, 11, 0, 2, 0, 11, 9, 2, 1, 12, 0, 10, 4, 12, 0, 10, 6, 0, 0},        // the clock moves, malformed codes
		{0, 0, 2, 0, 2, 1, 2, 2, 2, 3, 2, 4, 2, 5, 2, 6, 2, 7, 2, 0, 10, 2, 7, 0}, // every code spent, a removal unheard
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, ops []byte) {
		s := newScene(t)
		k1, k2 := keyOf(t, "k1"), keyOf(t, "k2")
		rings := make([]modelRing, 0, 3)
		for _, keys := range [][]keyring.Key{{k1, k2}, {k2, k1}, {k2}} {
			ring := modelRing{m: s.instance(t, ringOf(t, keys...)).m, active: keys[0].ID}
			for _, k := range keys {
				ring.keys = append(ring.keys, k.ID)
			}
			rings = append(rings, ring)
		}
		sheets, gone, last := map[string]*modelSheet{}, map[string]string{}, map[string]string{}
		ring, at := rings[0], now
		var lost, wrote, logDown bool // of the next call only
		for ops = ops[:min(len(ops), 128)]; len(ops) >= 2; ops = ops[2:] {
			op, arg := ops[0]%13, int(ops[1]&0x7f)
			people := []string{"account-a", "account-b"}
			who, notWho := people[ops[1]>>7], people[1-ops[1]>>7]
			switch op {
			case 9:
				ring = rings[arg%len(rings)]
				continue
			case 10:
				lost, wrote, logDown = arg&1 != 0, arg&8 != 0, arg&6 != 0
				continue
			case 11:
				at = at.Add(time.Duration(arg-64) * 24 * time.Hour)
				continue
			}

			s.forget()
			s.st.fails, s.st.loses, s.log.down = nil, nil, nil
			if lost && wrote {
				s.st.loses = errStore
			} else if lost {
				s.st.fails = errStore
			}
			if logDown {
				s.log.down = errors.New("the log is down")
			}
			wrote = wrote || !lost // what the store does with the next call

			if op == 0 || op == 7 {
				var err error
				old := sheets[who]
				if op == 0 {
					var g recovery.Generated
					g, err = ring.m.Generate(t.Context(), s.st, who, at)
					if err != nil {
						wantZero(t, "Generate", g)
					}
					if wrote {
						fresh := &modelSheet{key: ring.active, used: map[string]bool{}}
						for _, code := range g.Codes {
							fresh.codes = append(fresh.codes, code.Reveal())
						}
						sheets[who] = fresh
					}
				} else {
					err = ring.m.Remove(t.Context(), s.st, who, at)
					if wrote {
						delete(sheets, who)
					}
				}
				if wrote && old != nil && old.codes != nil {
					gone[who] = old.codes[arg%count]
				}
				if want := lost || logDown; (err != nil) != want || errors.Is(err, errStore) != lost || errors.Is(err, audit.ErrNotRecorded) != (logDown && !lost) {
					t.Fatalf("operation %d: error = %v, the store failed: %v, the log: %v", op, err, lost, logDown)
				}
			} else {
				code, malformed := wrongCode(t), op == 12
				sheet := sheets[who]
				from := sheet
				if op == 6 {
					from = sheets[notWho]
				}
				switch {
				case malformed:
					code = code[:18]
				case op == 5 && last[who] != "":
					code = last[who]
				case op == 8 && gone[who] != "":
					code = gone[who]
				case op != 4 && op != 5 && op != 8 && from != nil && from.codes != nil:
					code = from.codes[arg%count]
				}
				typed := code
				if op == 3 {
					typed = strings.ToLower(strings.ReplaceAll(code, "-", " \u200b"))
				}
				good := sheet != nil && slices.Contains(sheet.codes, code) && !sheet.used[code] && slices.Contains(ring.keys, sheet.key)

				var fact recovery.Verified
				var err error
				if op == 1 {
					err = ring.m.Check(t.Context(), s.st, who, typed, at)
				} else {
					fact, err = ring.m.Spend(t.Context(), s.st, who, typed, at)
				}
				if err != nil {
					wantZero(t, "Spend", fact)
				}
				if op != 1 && good && wrote {
					sheet.used[code] = true
					last[who] = code
				}
				broke := lost && !malformed && (!wrote || good) // a store that answered "not found" answered
				refused := !broke && !good
				unheard := logDown && !broke && (refused || op != 1)
				if (err == nil) != (!broke && !refused && !unheard) || errors.Is(err, errStore) != broke ||
					errors.Is(err, recovery.ErrInvalidCode) != refused || errors.Is(err, audit.ErrNotRecorded) != unheard {
					t.Fatalf("operation %d: error = %v, the oracle says broken %v, refused %v, unheard %v", op, err, broke, refused, unheard)
				}
				if err == nil && op != 1 && (fact.Subject != who || fact.Remaining != count-len(sheet.used)) {
					t.Fatalf("operation %d: the fact %+v, the oracle has %d codes used", op, fact, len(sheet.used))
				}
			}
			lost, wrote, logDown = false, false, false
			for _, each := range people {
				got, err := s.st.MemoryStore.Status(t.Context(), each)
				sheet := sheets[each]
				if (err == nil) != (sheet != nil) || sheet != nil && got.Remaining != count-len(sheet.used) {
					t.Fatalf("operation %d: %s holds %+v (%v), the oracle has %+v", op, each, got, err, sheet)
				}
			}
		}
	})
}
