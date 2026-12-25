package sqlstore

import (
	"testing"
)

func madeUpSteps(readableFrom ...int) []Migration {
	steps := make([]Migration, len(readableFrom))
	for i, readable := range readableFrom {
		steps[i] = Migration{Version: i + 1, ReadableFrom: readable}
	}
	return steps
}

func TestPending_Table(t *testing.T) {
	t.Parallel()
	steps := madeUpSteps(1, 2, 1)
	for _, tc := range []struct {
		name              string
		version, readable int
		first, count      int // of the steps to run
		wantVersion       int
		wantReadable      int
		ok                bool
	}{
		{"none applied", 0, 0, 1, 3, 3, 2, true},
		{"one applied", 1, 1, 2, 2, 3, 2, true},
		{"two applied", 2, 2, 3, 1, 3, 2, true},
		{"all applied", 3, 2, 0, 0, 3, 2, true},
		{"newer, readable from the first", 99, 1, 0, 0, 99, 1, true},
		{"newer, readable from the newest known", 99, 3, 0, 0, 99, 3, true},
		{"newer, readable from the one after", 99, 4, 0, 0, 0, 0, false},
		{"newer, readable from itself", 4, 4, 0, 0, 0, 0, false},
		{"a negative version", -1, -1, 0, 0, 0, 0, false},
		{"a negative version, readable", -1, 1, 0, 0, 0, 0, false},
		{"readable above the version", 1, 2, 0, 0, 0, 0, false},
		{"readable above version 0", 0, 1, 0, 0, 0, 0, false},
		{"readable 0 with a version", 1, 0, 0, 0, 0, 0, false},
		{"readable 0 with a newer version", 99, 0, 0, 0, 0, 0, false},
	} {
		todo, version, readable, err := pending(steps, tc.version, tc.readable)
		if (err == nil) != tc.ok || len(todo) != tc.count || version != tc.wantVersion || readable != tc.wantReadable {
			t.Errorf("%s: pending = (%d steps, %d, %d, %v), want (%d, %d, %d, ok %v)",
				tc.name, len(todo), version, readable, err, tc.count, tc.wantVersion, tc.wantReadable, tc.ok)
			continue
		}
		for i, step := range todo {
			if step.Version != tc.first+i {
				t.Errorf("%s: step %d is version %d, want %d", tc.name, i, step.Version, tc.first+i)
			}
		}
	}
	if todo, version, readable, err := pending(nil, 0, 0); err != nil || todo != nil || version != 0 || readable != 0 {
		t.Errorf("pending without steps = (%v, %d, %d, %v), want nothing to do", todo, version, readable, err)
	}
}

// A release that a narrowing step shut out must stay shut out after an additive one
// (CWE-1329): it would read a column it does not know as one that is not there.
func TestMigrate_ReadableFromNeverFalls(t *testing.T) {
	t.Parallel()
	steps := madeUpSteps(1, 2, 1)
	_, version, readable, err := pending(steps, 0, 0)
	if err != nil || version != 3 || readable != 2 {
		t.Errorf("in one run: (%d, %d, %v), want version 3 readable from 2", version, readable, err)
	}
	version, readable = 0, 0
	for i, want := range []int{1, 2, 2} {
		if _, version, readable, err = pending(steps[:i+1], version, readable); err != nil || version != i+1 || readable != want {
			t.Errorf("run %d of three: (%d, %d, %v), want version %d readable from %d", i+1, version, readable, err, i+1, want)
		}
	}
}
