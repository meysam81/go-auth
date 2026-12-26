// Package sqltest runs sqlstore on SQLite and PostgreSQL. It is a module of its own,
// so that no database driver enters the dependencies of the library, and it holds
// nothing but tests.
//
// Under the race detector, name the timeout:
//
//	go test -race -parallel 4 -timeout 40m ./...
//
// One run took 11 minutes on 4 cores of a machine at a load of 6 to 12, and 17 with a
// server that syncs its disk (Go 1.26.12, SQLite 3.54.1, PostgreSQL 15.20, 17.12 and
// 19.0). The default of go test is 10 minutes. Give -count=3 a -timeout of 90m.
package sqltest
