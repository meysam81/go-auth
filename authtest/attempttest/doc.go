// Package attempttest proves the stores of package attempt: an
// [attempt.Counter] and, where the store has them, [attempt.Peeker],
// [attempt.Sweeper] and [attempt.Marks]. [Suite] runs the storage contract
// against your store, and [NewMemoryStore] is a correct one to write tests and
// examples with. Use it in tests only.
package attempttest
