package sqltest

import (
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

// planOf returns how the database would run a statement, one step to a line.
func (p *pool) planOf(t *testing.T, statement string, args ...any) string {
	t.Helper()
	explain := "EXPLAIN QUERY PLAN "
	if p.d.dialect == sqlstore.Postgres {
		explain = "EXPLAIN "
	}
	rows, err := p.QueryContext(t.Context(), explain+statement, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err is checked
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		into := make([]any, len(columns)) // the text is in the last one
		for i := range into {
			into[i] = new(any)
		}
		var line string
		into[len(into)-1] = &line
		if err = rows.Scan(into...); err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

// Deleting an account and sweeping the counters of challenges read as many rows as they
// delete, and not the whole table: both run beside requests.
func TestPlan_DeletionsReadAnIndex(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 1})
		h := p.handle(t)
		p.w.forget()
		if err := sqlstore.DeleteSubject(t.Context(), h, "s"); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlstore.Sweep(t.Context(), h, t0, 1); err != nil {
			t.Fatal(err)
		}
		events := p.w.events()
		if d.dialect == sqlstore.Postgres { // which reads an empty table whole, whatever indexes it has
			mustExec(t, p, "SET enable_seqscan = off")
		}
		for index, of := range map[string]struct {
			deletes string
			args    []any
		}{
			"goauth_tokens_subject":          {"DELETE FROM goauth_tokens WHERE subject", []any{"s"}},
			"goauth_challenge_counters_ends": {"DELETE FROM goauth_challenge_counters WHERE (subject, class, session)", []any{int64(1), int64(1), int64(1)}},
		} {
			i := slices.IndexFunc(events, func(e event) bool { return strings.Contains(squeeze(e.text), of.deletes) })
			if i < 0 {
				t.Errorf("no statement deletes by %s", index)
				continue
			}
			if plan := p.planOf(t, events[i].text, of.args...); !strings.Contains(plan, index) {
				t.Errorf("%s is not used:\n%s", index, plan)
			}
		}
	})
}
