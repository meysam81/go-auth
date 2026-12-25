// Package sqltest runs sqlstore on SQLite and PostgreSQL. It is a module of its own,
// so that no database driver enters the dependencies of the library, and it holds
// nothing but tests.
//
// Under the race detector, name the timeout:
//
//	go test -race -parallel 4 -timeout 25m ./...
//
// One run took 2 to 3 minutes on 12 cores with other work beside it, and nearly 10 on
// the same cores at a load of up to 40 (Go 1.26.12, SQLite 3.54.1, PostgreSQL 15.20 and
// 19.0). The default of go test is 10 minutes, which -count=3 can pass: give that one
// -timeout 40m.
package sqltest
