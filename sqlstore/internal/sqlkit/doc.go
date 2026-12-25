// Package sqlkit holds what sqlstore and the packages below it share: the text
// of a statement in both placeholder styles, the encoding of values into
// columns, the rule for subjects and the lock on one.
//
// Its errors say what is wrong with a value and never repeat the value. The
// caller adds its own name and that of its method.
package sqlkit
