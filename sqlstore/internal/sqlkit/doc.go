// Package sqlkit holds what sqlstore and the packages below it share: the text
// of a statement in both placeholder styles, the statement that changes one row
// and the read of one value, the encoding of values into columns, the rule for
// subjects and the lock on one.
//
// Its errors say what is wrong with a value and never repeat the value. The
// caller adds its own name and that of its method. A stored value that does not
// decode is an error, never a zero value.
//
// # Adding a store
//
// internal/sqltest runs every store on SQLite and PostgreSQL. A new store adds
// its rows to two tables there:
//
//   - methods, in methods_test.go: one row for each exported method that takes a
//     context, with its outcomes and the statements each one runs. The tests of
//     refusals, of a failure at every event and of traces run over it. A unit that
//     begins with a lock of its own names it in lock, and a method whose call
//     needs a row of its own to succeed stores it in ready.
//   - checkedTables, in conflicts_test.go: one row for each database table, with
//     the values its columns refuse and allow.
//
// It also gets a field in stores and a line in newStores, both in suites_test.go,
// a test there that runs its suite, its broken statements in variants_test.go, and
// the names of its tables in storeTables, in methods_test.go, so that what a failed
// call leaves behind shows.
//
// A new package that holds a store is added to storePackages, in methods_test.go.
// The test that no exported call is missing from methods reads only the packages
// listed there, so one that is left out goes unnoticed.
//
// The order of the rows and of the packages means nothing. Keep the rows of one
// store together, and put those of two stores that are written at the same time
// in different places.
package sqlkit
