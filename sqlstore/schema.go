package sqlstore

import (
	_ "embed" // the steps are embedded from their files
	"fmt"
	"strings"
)

//go:embed schema_v1.sql
var schemaV1 string

//go:embed schema_v2.sql
var schemaV2 string

// Migration is one append-only schema step.
type Migration struct {
	Version      int // 1, 2, 3 without gaps
	Name         string
	Statements   []string // one statement each
	ReadableFrom int      // the oldest schema version whose code still works after this step
}

// Schema returns every migration, for an application that runs its own migrator:
// copy the statements in order and compare the copy with Schema in a test, so that
// a new step is noticed. Such a database has no goauth_schema table, which is
// [Migrate]'s own: [SchemaVersion] answers 0 for it, and nothing refuses a release
// that is too old for it. Decide that from ReadableFrom.
func Schema(d Dialect) ([]Migration, error) {
	if err := d.check(); err != nil {
		return nil, fmt.Errorf("sqlstore: Schema: %w", err)
	}
	return []Migration{
		{Version: 1, Name: "every store of the library", Statements: statements(schemaV1, d), ReadableFrom: 1},
		{Version: 2, Name: "the subject of a token and the end of a counter's window", Statements: statements(schemaV2, d), ReadableFrom: 1},
	}, nil
}

// versionTable creates the table in which Migrate records the version.
const versionTable = `CREATE TABLE IF NOT EXISTS goauth_schema (
  id            BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  version       BIGINT NOT NULL,
  readable_from BIGINT NOT NULL
);`

// statements splits a PostgreSQL text into its statements, without comments, and
// translates them for d.
func statements(text string, d Dialect) []string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		code, _, _ := strings.Cut(line, "--")
		if code = strings.TrimRight(code, " \n"); code != "" {
			b.WriteString(code + "\n")
		}
	}
	var out []string
	for statement := range strings.SplitSeq(b.String(), ";") {
		if statement = strings.TrimSpace(statement); statement != "" {
			out = append(out, translate(statement, d))
		}
	}
	return out
}

var sqliteTypes = strings.NewReplacer("BYTEA", "BLOB", "BIGINT", "INTEGER", ` COLLATE "C"`, "")

func translate(statement string, d Dialect) string {
	if d == Postgres {
		return statement
	}
	statement = sqliteTypes.Replace(statement)
	if strings.HasPrefix(statement, "CREATE TABLE") {
		statement += " STRICT"
	}
	return statement
}
