// Package hashtest proves the two password writes of an application, which the
// library cannot make: the one that keeps a rehash and the one that sets, changes
// or removes a password. [Suite] runs their contract against your password
// column, and [NewMemoryStore] is a correct one to write tests and examples
// with. Use it in tests only.
package hashtest
