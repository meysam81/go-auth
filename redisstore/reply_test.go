package redisstore

import (
	"fmt"
	"slices"
	"testing"

	"github.com/redis/go-redis/v9"
)

// faults are answers that no script of ours sends, and that the method must not take
// for a grant, for "not found" or for "nothing to do".
func faults() map[*script][]any {
	step := []any{"x", int64(99), []any{int64(1)}}
	garbage := func(n int) []any { return slices.Repeat([]any{"x"}, n) }
	ids := []any{"x", int64(1), []any{int64(1)}}
	return map[*script][]any{
		putScript: step, createScript: step, activateScript: step, rekeyScript: step, revokeScript: step, setAttrsScript: step,
		takeScript:          {"x", int64(1), []any{}, []any{"p"}, []any{int64(1), "5"}, []any{"p", "x"}, []any{"p", nil}},
		hitScript:           {"x", int64(1), []any{int64(1)}, []any{"1", "5"}, []any{int64(1), "x"}, []any{int64(1), nil}},
		peekScript:          {"x", int64(1), []any{"1"}, []any{"x", "5"}, []any{"1", "x"}, []any{nil, "5"}},
		indexScript:         {"x", int64(1), []any{}, []any{int64(1)}},
		membersScript:       ids,
		oldScript:           ids,
		purgeBeginScript:    ids,
		getScript:           {"x", int64(1), []any{}, garbage(recordLength)},
		lookupScript:        {"x", int64(1), []any{}, garbage(recordLength), garbage(recordLength + rowLength)},
		revokeSubjectScript: {"x", []any{int64(1)}},
		listScript:          {"x", int64(1), []any{"x"}, []any{[]any{int64(-1), []any{}}}, []any{[]any{int64(1), []any{}}}, []any{[]any{int64(0), []any{}}}, []any{[]any{"0", garbage(recordLength)}}},
		rotateScript: {"x", int64(1), []any{}, []any{"1"}, []any{int64(6)}, []any{int64(-1)}, []any{int64(2)}, []any{int64(2), "s", "ZA"},
			[]any{int64(2), nil, "ZA", "3"}, []any{int64(2), "s", "*", "3"}, []any{int64(2), "s", "ZA", "x"}},
		eraseScript: {"x", []any{int64(1)}},
	}
}

func TestReplies_OfAnotherFormAreFaults(t *testing.T) {
	t.Parallel()
	open(t)
	check := func(what string, reply any, method string, is func(redis.Cmder) bool) {
		s := newStores(t)
		all := calls(t, s, s, at)
		c := all[slices.IndexFunc(all, func(c call) bool { return c.name == method })]
		c.prepare(t)
		replaced := false
		w := &watch{say: func(cmd redis.Cmder) (any, bool) {
			replaced = replaced || is(cmd)
			return reply, is(cmd)
		}}
		got, err := c.run(w.in(t.Context()), at)
		infrastructure(t, fmt.Sprintf("%s when %s answers %v", method, what, reply), err)
		if !replaced || !nothing(got) {
			t.Errorf("%s when %s answers %v: %v; it was sent %v", method, what, reply, got, replaced)
		}
	}
	sends := map[string][]*script{
		"FlowStore.Put": {putScript}, "FlowStore.Take": {takeScript}, "Counter.Hit": {hitScript}, "Counter.Peek": {peekScript},
		"SessionStore.Create": {oldScript, createScript}, "SessionStore.Activate": {activateScript}, "SessionStore.Get": {getScript},
		"SessionStore.Lookup": {indexScript, lookupScript}, "SessionStore.Rekey": {rekeyScript}, "SessionStore.Revoke": {revokeScript},
		"SessionStore.RevokeSubject": {membersScript, revokeSubjectScript}, "SessionStore.Rotate": {rotateScript},
		"SessionStore.EraseSuccessors": {eraseScript}, "SessionStore.List": {membersScript, listScript},
		"SessionStore.Purge": {purgeBeginScript}, "SessionStore.SetAttrs": {setAttrsScript},
	}
	table := faults()
	for method, list := range sends {
		for _, sc := range list {
			for _, reply := range table[sc] {
				check(sc.name, reply, method, func(cmd redis.Cmder) bool { return scriptOf(cmd) == sc })
			}
		}
	}
	for _, reply := range []any{"x", []any{"0"}, []any{"0", "x"}, []any{"0", []any{int64(1)}}, []any{int64(0), []any{}}} {
		check("a scan", reply, "SessionStore.EraseSuccessors", func(cmd redis.Cmder) bool { return cmd.Name() == "scan" })
	}
}

// A reply that is no outcome is a fault of the store, also when its low byte is one.
func TestRotate_AnOutcomeBeyondAByteIsAFault(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	f := s.active(t, name(t, "sub-"), at)
	w := &watch{say: func(cmd redis.Cmder) (any, bool) { return []any{int64(257)}, scriptOf(cmd) == rotateScript }}
	got, err := s.sessions.Rotate(w.in(t.Context()), f.rotation(t, f.head(), 1, at), at)
	infrastructure(t, "a reply of 257", err)
	if !nothing(got) {
		t.Errorf("it reads as %v", got)
	}
}
