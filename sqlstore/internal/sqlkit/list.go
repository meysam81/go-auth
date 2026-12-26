package sqlkit

import "strings"

// list stands for the values of a list in a statement text.
const list = "(...)"

// In returns the statement text with a question mark for each of n values in the place
// of its one "(...)". database/sql has no argument that is a list. It panics on a text
// without one list, or for a list of no value, which SQL cannot write: the caller
// answers that one without a statement.
func In(text string, n int) Query {
	if strings.Count(text, list) != 1 || n < 1 {
		panic("sqlkit: a statement with one list and at least one value for it is needed")
	}
	return Q(strings.Replace(text, list, "(?"+strings.Repeat(", ?", n-1)+")", 1))
}
