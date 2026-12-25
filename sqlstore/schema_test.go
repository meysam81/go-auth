package sqlstore_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

func schemaOf(t *testing.T, d sqlstore.Dialect) []sqlstore.Migration {
	t.Helper()
	steps, err := sqlstore.Schema(d)
	if err != nil {
		t.Fatalf("Schema: %v", err)
	}
	if len(steps) == 0 {
		t.Fatal("Schema returned no step")
	}
	return steps
}

func TestSchema_RefusesUnknownDialect(t *testing.T) {
	t.Parallel()
	for _, d := range []sqlstore.Dialect{sqlstore.DialectUnset, 3, 255} {
		steps, err := sqlstore.Schema(d)
		requireRefusal(t, "Schema of an unknown dialect", err, "Schema: unknown dialect")
		if steps != nil {
			t.Errorf("Schema of dialect %d returned steps beside its error", d)
		}
	}
}

func TestSchema_OneStatementEach(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		for _, step := range schemaOf(t, d) {
			if step.Name == "" || len(step.Statements) == 0 {
				t.Errorf("step %d has the name %q and %d statements", step.Version, step.Name, len(step.Statements))
			}
			for _, statement := range step.Statements {
				if statement != strings.TrimSpace(statement) || !strings.HasPrefix(statement, "CREATE ") && !strings.HasPrefix(statement, "ALTER ") {
					t.Errorf("step %d holds %q, want a statement that starts with CREATE or ALTER", step.Version, statement)
				}
				for _, part := range []string{";", "--", "/*"} {
					if strings.Contains(statement, part) {
						t.Errorf("step %d holds a statement with %q: %s", step.Version, part, statement)
					}
				}
			}
		}
	}
}

func TestSchema_TwoCallsShareNothing(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		first, want := schemaOf(t, d), schemaOf(t, d)[0].Statements[0]
		first[0].Statements[0], first[0].Version = "DROP TABLE users", 7
		if again := schemaOf(t, d); again[0].Statements[0] != want || again[0].Version != 1 {
			t.Errorf("a change to one answer of Schema shows in the next: version %d, %q", again[0].Version, again[0].Statements[0])
		}
	}
}

func TestSchema_VersionsHaveNoGap(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		for i, step := range schemaOf(t, d) {
			if step.Version != i+1 {
				t.Errorf("step %d has version %d", i+1, step.Version)
			}
		}
	}
	if len(schemaOf(t, sqlstore.SQLite)) != len(schemaOf(t, sqlstore.Postgres)) {
		t.Error("the dialects differ in their number of steps")
	}
}

// Zero would let every old release in.
func TestSchema_ReadableFromBounds(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		for _, step := range schemaOf(t, d) {
			if step.ReadableFrom < 1 || step.ReadableFrom > step.Version {
				t.Errorf("step %d is readable from %d, want 1 to %d", step.Version, step.ReadableFrom, step.Version)
			}
		}
	}
}

var addColumn = regexp.MustCompile(`(?is)\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?\w+\s+(.*)`)

// breaksOldInserts reports whether a statement adds a column that the inserts of an
// older release do not fill and cannot leave out.
func breaksOldInserts(statement string) bool {
	if !strings.HasPrefix(strings.ToUpper(statement), "ALTER TABLE") {
		return false
	}
	added := addColumn.FindStringSubmatch(statement)
	if added == nil {
		return false
	}
	column := strings.ToUpper(strings.Join(strings.Fields(added[1]), " "))
	return strings.Contains(column, "NOT NULL") && !strings.Contains(column, "DEFAULT")
}

func TestSchema_AddedColumnsAreNullableOrDefaulted(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		for _, step := range schemaOf(t, d)[1:] {
			for _, statement := range step.Statements {
				if breaksOldInserts(statement) {
					t.Errorf("step %d adds a column that an older release's insert leaves out: %s", step.Version, statement)
				}
			}
		}
	}
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		for statement, want := range map[string]bool{
			"ALTER TABLE goauth_flows ADD COLUMN x BIGINT NOT NULL":           true,
			"alter table goauth_flows add x bigint\n  not  null":              true,
			"ALTER TABLE goauth_flows ADD COLUMN x BIGINT":                    false,
			"ALTER TABLE goauth_flows ADD COLUMN x BIGINT DEFAULT 1":          false,
			"ALTER TABLE goauth_flows ADD COLUMN x BIGINT NOT NULL DEFAULT 1": false,
		} {
			if got := breaksOldInserts(statement); got != want {
				t.Errorf("breaksOldInserts(%q) = %v, want %v", statement, got, want)
			}
		}
	})
}

func TestSchema_SQLiteText(t *testing.T) {
	t.Parallel()
	for _, step := range schemaOf(t, sqlstore.SQLite) {
		for _, statement := range step.Statements {
			for _, part := range []string{"BYTEA", "BIGINT", "COLLATE"} {
				if strings.Contains(statement, part) {
					t.Errorf("step %d holds %s, which only PostgreSQL reads: %s", step.Version, part, statement)
				}
			}
			if strings.HasPrefix(statement, "CREATE TABLE") != strings.HasSuffix(statement, ") STRICT") {
				t.Errorf("step %d: a table, and nothing else, ends in STRICT: %s", step.Version, statement)
			}
		}
	}
}

// An application with a migrator of its own copies the steps. With the version table
// in them, Migrate would later take its database for an empty one.
func TestSchema_NeverNamesTheMigratorsTable(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		for _, step := range schemaOf(t, d) {
			for _, statement := range step.Statements {
				if strings.Contains(statement, "goauth_schema") {
					t.Errorf("step %d names the migrator's own table: %s", step.Version, statement)
				}
			}
		}
	}
}

// squeeze drops comments, and every difference in white space.
func squeeze(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		code, _, _ := strings.Cut(line, "--")
		b.WriteString(code + " ")
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func TestSchema_DocumentedTextIsTheSchema(t *testing.T) {
	t.Parallel()
	design, err := os.ReadFile("../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(design), "```sql\nCREATE TABLE goauth_schema")
	block, _, closed := strings.Cut(block, "```")
	if !found || !closed || strings.Contains(block, "goauth_schema") {
		t.Fatal("docs/design.md has no schema that starts with goauth_schema and names it once")
	}
	var documented []string
	for statement := range strings.SplitSeq(squeeze("CREATE TABLE goauth_schema"+block), ";") {
		if statement = strings.TrimSpace(statement); statement != "" {
			documented = append(documented, statement)
		}
	}
	want := []string{strings.TrimSuffix(strings.Replace(squeeze(sqlstore.VersionTable), " IF NOT EXISTS", "", 1), ";")}
	for _, step := range schemaOf(t, sqlstore.Postgres) {
		for _, statement := range step.Statements {
			want = append(want, squeeze(statement))
		}
	}
	if !slices.Equal(documented, want) {
		t.Errorf("docs/design.md documents another schema than the package creates:\n%s\nwant\n%s", strings.Join(documented, "\n"), strings.Join(want, "\n"))
	}
	tables, indexes := 0, 0
	for _, statement := range documented {
		switch {
		case strings.HasPrefix(statement, "CREATE TABLE "):
			tables++
		case strings.HasPrefix(statement, "CREATE INDEX "), strings.HasPrefix(statement, "CREATE UNIQUE INDEX "):
			indexes++
		}
	}
	if tables != 15 || indexes != 11 {
		t.Errorf("docs/design.md documents %d tables and %d indexes, want 15 and 11", tables, indexes)
	}
}
