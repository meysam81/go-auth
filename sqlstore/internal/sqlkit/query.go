package sqlkit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Query is one statement in both placeholder styles.
type Query struct{ marks, numbered string }

// Q returns the statement text, which marks each argument with a question mark.
// Call it once per statement, at package level; [In] calls it for each length of a
// list. It panics on a text that holds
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

// ChangeOne runs a statement that names one row, and answers none when it matched no
// row. A matched row counts also when no value in it changed.
func ChangeOne(ctx context.Context, q Conn, none error, query string, args ...any) error {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	matched, err := OneRow(res)
	if err != nil {
		return err
	}
	if !matched {
		return none
	}
	return nil
}

// ScanOne reads one column of one row; found is false when there is no row.
func ScanOne(row *sql.Row, into any) (found bool, err error) {
	if err = row.Scan(into); errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
