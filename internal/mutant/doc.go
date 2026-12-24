// Package mutant proves that a conformance suite catches what it says it does.
//
// [Run] runs a suite against stores with one rule broken each, and fails for
// every one the suite lets through. [Seam] runs one store call inside another,
// so a suite forces the interleaving that a read followed by a write loses.
// [Races] holds a harness to what it declares about its raced methods.
//
// It imports testing: use it in tests only.
package mutant
