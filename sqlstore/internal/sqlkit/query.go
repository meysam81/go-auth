package sqlkit

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

// Query is one statement in both placeholder styles.
type Query struct{ marks, numbered string }

// Q returns the statement text, which marks each argument with a question mark.
// Call it once per statement, at package level. It panics on a text that holds
// a quote or a comment: a question mark in there is no argument, and Q does not
// parse SQL to tell.
func Q(text string) Query {
	for _, part := range []string{"'", `"`, "--", "/*"} {
		if strings.Contains(text, part) {
			panic("sqlkit: a statement with a quote or a comment cannot be numbered")
		}
	}
	var b strings.Builder
	n := 0
	for i := range len(text) {
		if text[i] != '?' {
			b.WriteByte(text[i])
			continue
		}
		n++
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(n))
	}
	return Query{marks: text, numbered: b.String()}
}

// Text returns the statement with $1, $2 and so on when numbered is true, as
// PostgreSQL reads it, and with question marks otherwise.
func (q Query) Text(numbered bool) string {
	if numbered {
		return q.numbered
	}
	return q.marks
}

// OneRow reports whether a statement that names one row by a unique key
// affected it. Any count but 0 and 1 is an error.
func OneRow(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	switch {
	case err != nil:
		return false, fmt.Errorf("rows affected: %w", err)
	case n != 0 && n != 1:
		return false, fmt.Errorf("%d rows affected, want 0 or 1", n)
	}
	return n == 1, nil
}
