package tokentest

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// named gives b, whose methods share a fault, its row in the table.
func named(name, fails string, b broken) broken {
	b.name, b.fails = name, fails
	return b
}

// brokenStores holds at least one store for each rule the suite guards.
func brokenStores() []broken {
	return slices.Concat(brokenConsumes(), brokenRecords(), brokenInserts(), brokenReplaces(), brokenInvalidates(), brokenRefusals(), brokenFinds(), brokenImports(), brokenLocks())
}

func brokenConsumes() []broken {
	const twoLive = "ConsumeTwoLiveMatches_GrantsNeither"
	return []broken{
		// A token is spent once.
		{name: "ConsumeNeverMarks", fails: "SecondConsumeIsNotFound", consume: findWhere(isLive)},
		{name: "ConsumeNotFoundIsAlsoDuplicate", fails: "SecondConsumeIsNotFound", consume: consumeThen(func(_ *brokenStore, _ []keyring.Digest, _ time.Time, r token.Record, err error) (token.Record, error) {
			if errors.Is(err, store.ErrNotFound) {
				err = errors.Join(err, store.ErrDuplicate)
			}
			return r, err
		})},
		{name: "ConsumeRefusalMatchesNothing", fails: "SecondConsumeIsNotFound", consume: consumeThen(func(_ *brokenStore, _ []keyring.Digest, _ time.Time, r token.Record, err error) (token.Record, error) {
			if err != nil {
				err = errConflict
			}
			return r, err
		})},
		{name: "ConsumeSelectsThenUpdates", fails: "InterleavedConsume/OneWinner", seam: "Consume", consume: consumeInSteps(false, meetOnDigest, writesNothingElse)},
		{name: "ConsumeTwoKeysInTwoSteps", fails: "InterleavedConsume/TwoKeys", seam: "Consume", consume: consumeTwoKeysInTwoSteps},
		{name: "ConsumeMarksAfterInvalidate", fails: "InterleavedConsume/InvalidateInside", seam: "Consume", consume: consumeInSteps(true, letInFor("Invalidate"), writesNothingElse)},
		{name: "ConsumeWritesStaleSubject", fails: "InterleavedConsume/ReplaceInside", seam: "Consume", consume: consumeInSteps(true, letInFor("Replace"), writeStale)},
		// Declared atomic and not: only real concurrency can catch these.
		{name: "ConsumeRacesUndeclared", fails: "ConcurrentConsume_OneWinner", undeclared: true, consume: consumeInSteps(false, meetOnDigest, writesNothingElse)},
		{name: "ConsumeTwoKeysRacesUndeclared", fails: "ConcurrentConsume_TwoKeysNoWinner", undeclared: true, consume: consumeTwoKeysInTwoSteps},
		{name: "ConsumeRacesInvalidateUndeclared", fails: "ConcurrentConsumeAndInvalidate", undeclared: true, other: "Invalidate", consume: consumeInSteps(true, letInFor("Invalidate"), writesNothingElse)},
		{name: "ConsumeWritesStaleSubjectUndeclared", fails: "ConcurrentConsumeAndReplace", undeclared: true, other: "Replace", consume: consumeInSteps(true, letInFor("Replace"), writeStale)},

		// Which records match.
		{name: "ConsumeOtherPurposeMarksAndHides", fails: "OtherPurposeLeavesTokenUsable", consume: marksRefused(func(r *token.Record, now time.Time) bool { return r.ExpiresAt.After(now) })},
		{name: "ConsumeIgnoresPurpose", fails: "OtherPurposeLeavesTokenUsable", consume: consumeWhere(func(r *token.Record, _ token.Purpose, now time.Time) bool { return isLive(r, r.Purpose, now) })},
		{name: "ConsumeMatchesPurposePrefix", fails: "OtherPurposeLeavesTokenUsable", consume: consumeWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			return overlaps(string(r.Purpose), string(p)) && isLive(r, r.Purpose, now)
		})},
		{name: "ConsumePurposeWildcard", fails: "OtherPurposeLeavesTokenUsable", consume: consumeWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			same := len(r.Purpose) == len(p)
			for i := 0; same && i < len(p); i++ {
				same = p[i] == '_' || p[i] == r.Purpose[i]
			}
			return same && isLive(r, r.Purpose, now)
		})},
		{name: "ConsumeIgnoresExpiry", fails: "ExpiredIsNotFound", consume: consumeWhere(func(r *token.Record, p token.Purpose, _ time.Time) bool { return r.Purpose == p && r.UsedAt.IsZero() })},
		{name: "ConsumeExpiryInclusive", fails: "ExpiryBoundary", consume: consumeWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			return r.Purpose == p && r.UsedAt.IsZero() && !r.ExpiresAt.Before(now)
		})},
		{name: "ConsumeExpiresEarly", fails: "ExpiryBoundary", consume: consumeWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			return isLive(r, p, now.Add(time.Millisecond))
		})},
		{name: "ConsumeRefusesLaterIssued", fails: "InstantsDecideNotTheWallClock", consume: consumeWhere(issuedByNow)},
		{name: "ConsumeUnknownAnswersNil", fails: "UnknownIsNotFound", consume: consumeThen(func(s *brokenStore, digests []keyring.Digest, _ time.Time, r token.Record, err error) (token.Record, error) {
			s.do(func() {
				if !s.held(digests...) {
					err = nil
				}
			})
			return r, err
		})},
		{name: "DigestsMatchByPrefix", fails: "UnknownIsNotFound", consume: onLookup((*brokenStore).rightConsume, func(s *brokenStore, digests []keyring.Digest) []keyring.Digest {
			var out []keyring.Digest
			s.do(func() {
				for _, asked := range digests {
					for held := range s.records {
						if overlaps(held, string(asked)) {
							out = append(out, keyring.Digest(held))
						}
					}
				}
			})
			return out
		})},

		// A refusal writes nothing.
		{name: "ConsumeExpiredMarks", fails: "RefusedConsumeWritesNothing", consume: marksRefused(func(r *token.Record, now time.Time) bool { return !r.ExpiresAt.After(now) })},
		{name: "ConsumeOtherPurposeMarks", fails: "RefusedConsumeWritesNothing", consume: marksRefused(func(r *token.Record, now time.Time) bool { return r.ExpiresAt.After(now) })},

		// One secret with two live records, whose owner nobody can tell.
		{name: "ConsumePicksFirstMatch", fails: twoLive, consume: notAtZero(readPicking(isLive, true, pickFirst))},
		{name: "ConsumePicksLastMatch", fails: twoLive, consume: notAtZero(readPicking(isLive, true, pickLast))},
		{name: "ConsumePicksOfOneSubject", fails: twoLive, consume: notAtZero(readPicking(isLive, true, pickOfOneSubject))},
		{name: "ConsumePicksAcrossSubjects", fails: twoLive, consume: notAtZero(readPicking(isLive, true, pickAcrossSubjects))},
		{name: "ConsumeRefusesTwoAndSpendsNeither", fails: twoLive, consume: refusesTwo(func([]token.Record) []token.Record { return nil })},
		{name: "ConsumeRefusesTwoAndSpendsFirst", fails: twoLive, consume: refusesTwo(func(matches []token.Record) []token.Record { return matches[:1] })},
		{name: "ConsumeRefusesTwoAndSpendsLast", fails: twoLive, consume: refusesTwo(func(matches []token.Record) []token.Record { return matches[1:] })},
		{name: "ConsumeMarksFirstMatchOnly", fails: twoLive, consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			for _, d := range digests {
				if r, err := s.rightConsume(p, []keyring.Digest{d}, now); !errors.Is(err, store.ErrNotFound) {
					return r, err
				}
			}
			return token.Record{}, store.ErrNotFound
		}},
		// A change of keys in flight: the held digest is not the first one.
		{name: "ConsumeStopsAtFirstMiss", fails: "ConsumeMatchesAnyDigest", consume: onLookup((*brokenStore).rightConsume, func(s *brokenStore, digests []keyring.Digest) []keyring.Digest {
			n := 0
			s.do(func() {
				for n < len(digests) && s.held(digests[n]) {
					n++
				}
			})
			return digests[:n]
		})},
		{name: "ConsumeLooksOnlyForTwoDigests", fails: "ConsumeMatchesAnyDigest", consume: onLookup((*brokenStore).rightConsume, func(_ *brokenStore, digests []keyring.Digest) []keyring.Digest { return digests[:min(2, len(digests))] })},
		{name: "ConsumeUsedHidesLive", fails: "ConsumeMatchesAnyDigest", consume: hiddenBy((*brokenStore).rightConsume, wasUsed)},
		{name: "ConsumeExpiredHidesLive", fails: "ConsumeMatchesAnyDigest", consume: hiddenBy((*brokenStore).rightConsume, hasExpired)},
		{name: "ConsumeCountsDeadMatches", fails: "ConsumeMatchesAnyDigest", consume: countsDead((*brokenStore).rightConsume)},
		// A record is one however often its digest is listed, and two are two.
		{name: "ConsumeCountsDigests", fails: "ConsumeRepeatedDigest_IsOneRecord", consume: countsDigests((*brokenStore).rightConsume)},
		{name: "ConsumeRepeatHidesTwoLive", fails: "ConsumeRepeatedDigest_IsOneRecord", consume: repeatHidesTwo(true)},
	}
}

// countsDigests refuses a record whose digest was listed more than once, as if each
// place in the list were a record.
func countsDigests(read readFunc) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		r, err := read(s, p, digests, now)
		listed := 0
		for _, d := range digests {
			if err == nil && bytes.Equal(d, r.Digest) {
				listed++
			}
		}
		if listed > 1 {
			return token.Record{}, store.ErrNotFound
		}
		return r, err
	}
}

// repeatHidesTwo grants the first of two records when the list repeats a digest.
func repeatHidesTwo(mark bool) readFunc {
	return notAtZero(func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		pick := theOne
		if len(distinct(digests)) < len(digests) {
			pick = pickFirst
		}
		return readPicking(isLive, mark, pick)(s, p, digests, now)
	})
}

// refusesTwo is a Consume that refuses two live matches and spends those that
// spends returns of them.
func refusesTwo(spends func(matches []token.Record) []token.Record) readFunc {
	return notAtZero(func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		var matches []token.Record
		s.do(func() {
			matches = s.live(p, digests, now)
			marked := matches
			if len(matches) > 1 {
				marked = spends(matches)
			}
			for i := range marked {
				s.mark(string(marked[i].Digest), now)
			}
		})
		return theOne(matches)
	})
}

// countsDead refuses a live record when another one is held, dead or not.
func countsDead(read readFunc) readFunc {
	return func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
		held := 0
		s.do(func() {
			for _, d := range digests {
				if s.held(d) {
					held++
				}
			}
		})
		if held > 1 {
			return token.Record{}, store.ErrNotFound
		}
		return read(s, p, digests, now)
	}
}

// marksRefused is a Consume that marks the unused records it refused for the
// reason why describes.
func marksRefused(why func(r *token.Record, now time.Time) bool) readFunc {
	return consumeThen(func(s *brokenStore, digests []keyring.Digest, now time.Time, r token.Record, err error) (token.Record, error) {
		s.do(func() {
			for _, d := range digests {
				if held, ok := s.records[string(d)]; ok && err != nil && held.UsedAt.IsZero() && why(&held, now) {
					s.mark(string(d), now)
				}
			}
		})
		return r, err
	})
}

// What a record keeps, and how digests and instants compare.
func brokenRecords() []broken {
	dropBinding := onRecord(func(r token.Record, _ time.Time) token.Record { r.Binding = nil; return r })
	zoneBehind := onNow(func(now time.Time) time.Time {
		if _, offset := now.Zone(); offset < 0 {
			return wallClock(now)
		}
		return now
	})
	zoneAhead := onNow(func(now time.Time) time.Time {
		if _, offset := now.Zone(); offset > 0 {
			return wallClock(now)
		}
		return now
	})
	const instants = "InstantsDecideNotTheWallClock"
	usedAt := onNow(func(now time.Time) time.Time { return now })
	usedAt.consume = consumeThen(func(_ *brokenStore, _ []keyring.Digest, _ time.Time, r token.Record, err error) (token.Record, error) {
		r.UsedAt = time.Now()
		return r, err
	})
	return []broken{
		{name: "StoredRecordNeverComesBack", fails: "InsertThenConsume", insert: func(_ *brokenStore, r token.Record, now time.Time) error { return refuse("insert", r.Subject, now) }},
		named("BindingDropped", "RoundTripsEveryField", dropBinding),
		{name: "ReplaceDropsBinding", fails: "RoundTripsEveryField", replace: dropBinding.replace},
		{name: "ImportDropsBinding", fails: "RoundTripsEveryField", imports: dropBinding.imports},
		{name: "ConsumeDropsBinding", fails: "RoundTripsEveryField", consume: dropBindingOf((*brokenStore).rightConsume)},
		{name: "FindDropsBinding", fails: "RoundTripsEveryField", find: dropBindingOf((*brokenStore).rightFind)},
		named("InstantsDropZone", "RoundTripsEveryField", onRecord(func(r token.Record, _ time.Time) token.Record {
			r.IssuedAt, r.ExpiresAt = wallClock(r.IssuedAt), wallClock(r.ExpiresAt)
			return r
		})),
		named("InstantsCutToMillisecond", "RoundTripsEveryField", onRecord(func(r token.Record, _ time.Time) token.Record {
			r.IssuedAt, r.ExpiresAt = r.IssuedAt.Truncate(time.Millisecond), r.ExpiresAt.Truncate(time.Millisecond)
			return r
		})),
		named("IssuedAtIsNow", "RoundTripsEveryField", onRecord(func(r token.Record, now time.Time) token.Record { r.IssuedAt = now; return r })),
		named("SubjectDropped", "RoundTripsEveryField", onRecord(func(r token.Record, _ time.Time) token.Record { r.Subject = ""; return r })),
		{name: "ReplaceForcesUnused", fails: "UsedRecordStaysUsed", replace: func(s *brokenStore, r token.Record, now time.Time) error {
			r.UsedAt = time.Time{}
			return s.rightReplace(r, now)
		}},
		{name: "ImportForcesUnused", fails: "UsedRecordStaysUsed", imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			r.UsedAt = time.Time{}
			return s.rightImport(r, digests, now)
		}},
		named("InsertForcesUnused", "UsedRecordStaysUsed", onRecord(func(r token.Record, _ time.Time) token.Record { r.UsedAt = time.Time{}; return r })),
		{name: "NilBindingRefused", fails: "EmptyBinding", insert: func(s *brokenStore, r token.Record, now time.Time) error {
			if r.Binding == nil {
				return errors.New("a column that is not null")
			}
			return s.rightInsert(r, now)
		}},
		named("BindingTruncated", "SizeFloors", onRecord(func(r token.Record, _ time.Time) token.Record {
			r.Binding = r.Binding[:min(len(r.Binding), 1<<10-1)]
			return r
		})),
		named("DigestTruncated", "SizeFloors", onDigests(func(d keyring.Digest) keyring.Digest { return d[:min(len(d), 65)] })),
		named("PurposeTruncated", "SizeFloors", onPurpose(func(p token.Purpose) token.Purpose { return p[:min(len(p), 47)] })),

		named("DigestsFoldCase", "DigestsCompareAsBytes", onDigests(lowerASCII)),
		named("DigestsFoldBase64Case", "DigestsCompareAsBytes", onDigests(func(d keyring.Digest) keyring.Digest {
			return keyring.Digest(strings.ToLower(base64.StdEncoding.EncodeToString(d)))
		})),
		named("DigestsEndAtNUL", "DigestsCompareAsBytes", onDigests(func(d keyring.Digest) keyring.Digest {
			whole, _, _ := bytes.Cut(d, []byte{0})
			return whole
		})),

		named("StoreClock", instants, onNow(func(time.Time) time.Time { return time.Now() })),
		named("UsedAtByStoreClock", instants, usedAt),
		named("NowDropsZoneBehindUTC", instants, zoneBehind),
		named("NowDropsZoneAheadOfUTC", instants, zoneAhead),
		{name: "ConsumeDropsZoneBehindUTC", fails: instants, consume: zoneBehind.consume},
		{name: "ConsumeDropsZoneAheadOfUTC", fails: instants, consume: zoneAhead.consume},
		{name: "FindDropsZoneBehindUTC", fails: instants, find: zoneBehind.find},
		{name: "FindDropsZoneAheadOfUTC", fails: instants, find: zoneAhead.find},
		{name: "InvalidateDropsZoneBehindUTC", fails: instants, invalidate: zoneBehind.invalidate},
		{name: "InvalidateDropsZoneAheadOfUTC", fails: instants, invalidate: zoneAhead.invalidate},
	}
}

func brokenInserts() []broken {
	return []broken{
		{name: "InsertRevokesOlder", fails: "InsertKeepsOlder", insert: (*brokenStore).rightReplace},
		{name: "InsertOverwrites", fails: "InsertHeldDigest_ErrDuplicate", insert: insertUnless(func(_, _ *token.Record) bool { return false })},
		{name: "InsertUniquePerSubject", fails: "InsertHeldDigest_ErrDuplicate", insert: insertUnless(func(held, r *token.Record) bool { return held.Subject == r.Subject })},
		{name: "InsertUniquePerPurpose", fails: "InsertHeldDigest_ErrDuplicate", insert: insertUnless(func(held, r *token.Record) bool { return held.Purpose == r.Purpose })},
		{name: "InsertUniqueAmongUnused", fails: "InsertHeldDigest_ErrDuplicate", insert: insertUnless(func(held, _ *token.Record) bool { return held.UsedAt.IsZero() })},
		{name: "InsertRefusedOverwrites", fails: "InsertHeldDigest_ErrDuplicate", insert: thenOnDuplicate((*brokenStore).rightInsert, func(s *brokenStore, r token.Record) { s.records[string(r.Digest)] = clone(r) })},
		{name: "InsertRefusedClearsMark", fails: "InsertHeldDigest_ErrDuplicate", insert: thenOnDuplicate((*brokenStore).rightInsert, clearMark)},
		{name: "InsertReadThenWrite", fails: "InterleavedInsert/OneWinner", seam: "Insert", insert: insertInSteps},
		{name: "InsertRacesUndeclared", fails: "ConcurrentInsert_OneWinner", undeclared: true, insert: insertInSteps},
	}
}

func brokenReplaces() []broken {
	return []broken{
		{name: "ReplaceLeavesOlder", fails: "ReplaceLeavesOnlyTheNew", replace: replaceWhere(func(_, _ *token.Record, _ time.Time) bool { return false })},
		{name: "ReplaceLeavesExpired", fails: "ReplaceLeavesOnlyTheNew", replace: replaceWhere(func(held, r *token.Record, now time.Time) bool { return liveOf(held, r.Purpose, r.Subject, now) })},
		{name: "ReplaceLeavesLaterIssued", fails: "ReplaceLeavesOnlyTheNew", replace: replaceWhere(func(held, r *token.Record, now time.Time) bool {
			return held.Purpose == r.Purpose && held.Subject == r.Subject && !held.IssuedAt.After(now)
		})},
		{name: "ReplaceIgnoresSubject", fails: "ReplaceKeepsOthers", replace: replaceWhere(func(held, r *token.Record, _ time.Time) bool { return held.Purpose == r.Purpose })},
		{name: "ReplaceIgnoresPurpose", fails: "ReplaceKeepsOthers", replace: replaceWhere(func(held, r *token.Record, _ time.Time) bool { return held.Subject == r.Subject })},
		{name: "ReplaceDuplicateRevokes", fails: "ReplaceHeldDigest_ChangesNothing", replace: func(s *brokenStore, r token.Record, now time.Time) error {
			err := s.rightReplace(r, now)
			if errors.Is(err, store.ErrDuplicate) {
				s.do(func() { s.spend(r.Purpose, r.Subject, now) })
			}
			return err
		}},
		{name: "ReplaceRefusedClearsMark", fails: "ReplaceHeldDigest_ChangesNothing", replace: thenOnDuplicate((*brokenStore).rightReplace, clearMark)},
		{name: "ReplaceEndsTheNewToo", fails: "ReplaceLeavesOnlyTheNew", replace: func(s *brokenStore, r token.Record, now time.Time) error {
			err := s.rightReplace(r, now)
			if err == nil {
				s.do(func() { s.spend(r.Purpose, r.Subject, now) })
			}
			return err
		}},
		{name: "ReplaceEndsOneOlder", fails: "ReplaceLeavesOnlyTheNew", replace: func(s *brokenStore, r token.Record, now time.Time) error {
			if err := refuse("replace", r.Subject, now); err != nil {
				return err
			}
			return s.doErr(func() error {
				if s.held(r.Digest) {
					return store.ErrDuplicate
				}
				marked := false
				s.spendWhere(now, func(held *token.Record) bool {
					first := !marked && of(r.Purpose, r.Subject)(held)
					marked = marked || first
					return first
				}, never)
				return s.add(r)
			})
		}},
		{name: "ReplaceReadsThenWrites", fails: "InterleavedReplace/OneLeft", seam: "Replace", replace: replaceReadsThenWrites},
		{name: "ReplaceSameDigestTwice", fails: "InterleavedReplace/SameDigest", seam: "Replace", replace: replaceSameDigestTwice},
		{name: "ReplaceMarksThenInserts", fails: "InterleavedReplace/InvalidateInside", seam: "Replace", replace: replaceMarksThenInserts},
		{name: "ReplaceRacesUndeclared", fails: "ConcurrentReplace_OneLeft", undeclared: true, replace: replaceReadsThenWrites},
		{name: "ReplaceSameDigestUndeclared", fails: "ConcurrentReplace_SameDigestOneWinner", undeclared: true, replace: replaceSameDigestTwice},
		{name: "ReplaceMarksThenInsertsUndeclared", fails: "ConcurrentReplaceAndInvalidate", undeclared: true, other: "Invalidate", replace: replaceMarksThenInserts},
	}
}

func brokenInvalidates() []broken {
	anything := func(*token.Record, token.Purpose, string, time.Time) bool { return true }
	nothing := func(*token.Record, token.Purpose, string, time.Time) bool { return false }
	countsThenMarks := invalidateInSteps(false, func(s *brokenStore, subject string) { s.meet(subject) }, writesNothingElse)
	marksAfterConsume := invalidateInSteps(true, func(s *brokenStore, subject string) { s.letIn("Consume", subject) }, writesNothingElse)
	writesStale := invalidateInSteps(true, func(s *brokenStore, subject string) { s.letIn("Replace", subject) }, writeStale)
	return []broken{
		{name: "InvalidateMarksNothing", fails: "InvalidateSpendsAndCounts", invalidate: invalidateWhere(nothing, liveOf)},
		{name: "InvalidateCountsNothing", fails: "InvalidateSpendsAndCounts", invalidate: invalidateWhere(ofSubject, nothing)},
		{name: "InvalidateCountsExpired", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(ofSubject, func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && r.UsedAt.IsZero()
		})},
		{name: "InvalidateCountsUsed", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(ofSubject, func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && r.ExpiresAt.After(now)
		})},
		{name: "InvalidateCountInclusive", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(ofSubject, func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && r.UsedAt.IsZero() && !r.ExpiresAt.Before(now)
		})},
		{name: "InvalidateLeavesLaterIssued", fails: "InvalidateSpendsAndCounts", invalidate: invalidateWhere(func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && !r.IssuedAt.After(now)
		}, liveOf)},
		{name: "InvalidateLeavesExpired", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(liveOf, liveOf)},
		{name: "InvalidateLeavesExpiringNow", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && !r.ExpiresAt.Equal(now)
		}, liveOf)},
		{name: "InvalidateLeavesLongExpired", fails: "InvalidateCountsLiveOnly", invalidate: invalidateWhere(func(r *token.Record, p token.Purpose, subject string, now time.Time) bool {
			return ofSubject(r, p, subject, now) && !r.ExpiresAt.Before(now)
		}, liveOf)},
		{name: "InvalidateIgnoresSubject", fails: "InvalidateKeepsOthers", invalidate: invalidateWhere(func(r *token.Record, p token.Purpose, _ string, _ time.Time) bool { return r.Purpose == p }, liveOf)},
		{name: "InvalidateIgnoresPurpose", fails: "InvalidateKeepsOthers", invalidate: invalidateWhere(func(r *token.Record, _ token.Purpose, subject string, _ time.Time) bool { return r.Subject == subject }, liveOf)},
		{name: "InvalidateMarksEverything", fails: "InvalidateKeepsOthers", invalidate: invalidateWhere(anything, liveOf)},
		{name: "InvalidateCountsThenMarks", fails: "InterleavedInvalidate/CountedOnce", seam: "Invalidate", invalidate: countsThenMarks},
		{name: "InvalidateMarksAfterConsume", fails: "InterleavedInvalidate/ConsumeInside", seam: "Invalidate", invalidate: marksAfterConsume},
		{name: "InvalidateWritesStaleSubject", fails: "InterleavedInvalidate/ReplaceInside", seam: "Invalidate", invalidate: writesStale},
		{name: "InvalidateRacesUndeclared", fails: "ConcurrentInvalidate_CountsOnce", undeclared: true, invalidate: countsThenMarks},
		{name: "InvalidateMarksAfterConsumeUndeclared", fails: "ConcurrentConsumeAndInvalidate", undeclared: true, other: "Consume", invalidate: marksAfterConsume},
		{name: "InvalidateWritesStaleSubjectUndeclared", fails: "ConcurrentReplaceAndInvalidate", undeclared: true, other: "Replace", invalidate: writesStale},
	}
}

// A zero now and a subject outside the rule are refused, by an error that is no
// answer about a token.
func brokenRefusals() []broken {
	const zeroNow, badSubject = "ZeroNowRefused", "SubjectOutsideTheRuleRefused"
	zero := accepting(func(_ string, now time.Time) bool { return now.IsZero() })
	empty := accepting(func(subject string, _ time.Time) bool { return subject == "" })
	return []broken{
		{name: "InsertAcceptsZeroNow", fails: zeroNow, insert: zero.insert},
		{name: "ReplaceAcceptsZeroNow", fails: zeroNow, replace: zero.replace},
		{name: "ConsumeAcceptsZeroNow", fails: zeroNow, consume: zero.consume},
		{name: "InvalidateAcceptsZeroNow", fails: zeroNow, invalidate: zero.invalidate},
		{name: "FindAcceptsZeroNow", fails: zeroNow, find: zero.find},
		{name: "ImportAcceptsZeroNow", fails: zeroNow, imports: zero.imports},
		{name: "ConsumeZeroNowIsNotFound", fails: zeroNow, consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			if now.IsZero() {
				return token.Record{}, store.ErrNotFound
			}
			return s.rightConsume(p, digests, now)
		}},
		{name: "ConsumeZeroNowLeaksRecord", fails: zeroNow, consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightConsume(p, digests, now)
			s.do(func() {
				if now.IsZero() {
					r = clone(s.records[string(digests[0])])
				}
			})
			return r, err
		}},
		{name: "InvalidateZeroNowCounts", fails: zeroNow, invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error) {
			n, err := s.rightInvalidate(p, subject, now)
			if now.IsZero() {
				n = 1
			}
			return n, err
		}},
		{name: "InvalidateZeroNowAnswersNil", fails: zeroNow, invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error) {
			if now.IsZero() {
				return 0, nil
			}
			return s.rightInvalidate(p, subject, now)
		}},
		{name: "InsertRefusedAtZeroNowWrites", fails: zeroNow, insert: func(s *brokenStore, r token.Record, now time.Time) error {
			err := s.rightInsert(r, now)
			if now.IsZero() {
				s.do(func() { s.records[string(r.Digest)] = clone(r) })
			}
			return err
		}},

		{name: "ReplaceRefusedAtZeroNowRevokes", fails: zeroNow, replace: func(s *brokenStore, r token.Record, now time.Time) error {
			err := s.rightReplace(r, now)
			if now.IsZero() {
				s.do(func() { s.spend(r.Purpose, r.Subject, r.IssuedAt) })
			}
			return err
		}},
		{name: "ConsumeRefusedAtZeroNowSpends", fails: zeroNow, consume: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightConsume(p, digests, now)
			s.do(func() {
				if now.IsZero() {
					s.mark(string(digests[0]), time.Now())
				}
			})
			return r, err
		}},
		{name: "InvalidateRefusedAtZeroNowSpends", fails: zeroNow, invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error) {
			n, err := s.rightInvalidate(p, subject, now)
			if now.IsZero() {
				s.do(func() { s.spend(p, subject, time.Now()) })
			}
			return n, err
		}},

		{name: "InsertAcceptsEmptySubject", fails: badSubject, insert: empty.insert},
		{name: "ReplaceAcceptsEmptySubject", fails: badSubject, replace: empty.replace},
		{name: "ImportAcceptsEmptySubject", fails: badSubject, imports: empty.imports},
		{name: "InvalidateAcceptsEmptySubject", fails: badSubject, invalidate: empty.invalidate},
		named("AcceptsEmptySubject", badSubject, empty),
		named("AcceptsLongSubject", badSubject, accepting(func(subject string, _ time.Time) bool { return len(subject) > maxSubject })),
		named("CountsCharacters", badSubject, accepting(func(subject string, _ time.Time) bool {
			return len(subject) > maxSubject && utf8.RuneCountInString(subject) <= maxSubject
		})),
		named("AcceptsInvalidUTF8", badSubject, accepting(func(subject string, _ time.Time) bool { return !utf8.ValidString(subject) })),
		named("AcceptsNUL", badSubject, accepting(func(subject string, _ time.Time) bool { return strings.ContainsRune(subject, 0) })),
		{name: "InsertRefusedForSubjectWrites", fails: badSubject, insert: func(s *brokenStore, r token.Record, now time.Time) error {
			err := s.rightInsert(r, now)
			if !now.IsZero() && refuse("insert", r.Subject, now) != nil {
				s.do(func() { s.records[string(r.Digest)] = clone(r) })
			}
			return err
		}},
		{name: "InvalidateRefusedForSubjectCounts", fails: badSubject, invalidate: func(s *brokenStore, p token.Purpose, subject string, now time.Time) (int, error) {
			n, err := s.rightInvalidate(p, subject, now)
			if err != nil && !now.IsZero() {
				n = 1
			}
			return n, err
		}},
	}
}

func brokenFinds() []broken {
	const twoLive = "FindTwoLiveMatches_GrantsNeither"
	return []broken{
		{name: "FindSpends", fails: "FindNeverSpends", find: (*brokenStore).rightConsume},
		{name: "FindFirstDigestOnly", fails: "FindMatchesAnyDigest", find: onLookup((*brokenStore).rightFind, func(_ *brokenStore, digests []keyring.Digest) []keyring.Digest { return digests[:1] })},
		{name: "FindLastDigestOnly", fails: "FindMatchesAnyDigest", find: onLookup((*brokenStore).rightFind, func(_ *brokenStore, digests []keyring.Digest) []keyring.Digest { return digests[len(digests)-1:] })},
		{name: "FindEndDigestsOnly", fails: "FindMatchesAnyDigest", find: onLookup((*brokenStore).rightFind, func(_ *brokenStore, digests []keyring.Digest) []keyring.Digest {
			return []keyring.Digest{digests[0], digests[len(digests)-1]}
		})},
		{name: "FindUsedHidesLive", fails: "FindMatchesAnyDigest", find: hiddenBy((*brokenStore).rightFind, wasUsed)},
		{name: "FindExpiredHidesLive", fails: "FindMatchesAnyDigest", find: hiddenBy((*brokenStore).rightFind, hasExpired)},
		{name: "FindCountsDeadMatches", fails: "FindMatchesAnyDigest", find: countsDead((*brokenStore).rightFind)},
		{name: "FindPicksFirstMatch", fails: twoLive, find: notAtZero(readPicking(isLive, false, pickFirst))},
		{name: "FindPicksLastMatch", fails: twoLive, find: notAtZero(readPicking(isLive, false, pickLast))},
		{name: "FindPicksOfOneSubject", fails: twoLive, find: notAtZero(readPicking(isLive, false, pickOfOneSubject))},
		{name: "FindPicksAcrossSubjects", fails: twoLive, find: notAtZero(readPicking(isLive, false, pickAcrossSubjects))},
		{name: "FindRefusedSpends", fails: twoLive, find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightFind(p, digests, now)
			if errors.Is(err, store.ErrNotFound) {
				return s.rightConsume(p, digests, now)
			}
			return r, err
		}},
		{name: "FindCountsDigests", fails: "FindRepeatedDigest_IsOneRecord", find: countsDigests((*brokenStore).rightFind)},
		{name: "FindRepeatHidesTwoLive", fails: "FindRepeatedDigest_IsOneRecord", find: repeatHidesTwo(false)},
		{name: "FindRefusesLaterIssued", fails: "InstantsDecideNotTheWallClock", find: findWhere(issuedByNow)},
		{name: "FindReturnsUsed", fails: "FindRefusals", find: findWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			return r.Purpose == p && r.ExpiresAt.After(now)
		})},
		{name: "FindExpiryInclusive", fails: "FindRefusals", find: findWhere(func(r *token.Record, p token.Purpose, now time.Time) bool {
			return r.Purpose == p && r.UsedAt.IsZero() && !r.ExpiresAt.Before(now)
		})},
		{name: "FindIgnoresPurpose", fails: "FindRefusals", find: findWhere(func(r *token.Record, _ token.Purpose, now time.Time) bool { return isLive(r, r.Purpose, now) })},
		{name: "FindUnknownAnswersNil", fails: "FindRefusals", find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightFind(p, digests, now)
			if errors.Is(err, store.ErrNotFound) {
				err = nil
			}
			return r, err
		}},
		{name: "FindAnswersUsedMark", fails: "FindNeverSpends", find: func(s *brokenStore, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
			r, err := s.rightFind(p, digests, now)
			r.UsedAt = now
			return r, err
		}},
	}
}

// importThenOnDuplicate is a right Import that runs damage when it refused.
func importThenOnDuplicate(damage func(s *brokenStore, r token.Record, digests []keyring.Digest)) importFunc {
	return func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
		err := s.rightImport(r, digests, now)
		if errors.Is(err, store.ErrDuplicate) {
			s.do(func() { damage(s, r, digests) })
		}
		return err
	}
}

func brokenImports() []broken {
	const held = "ImportHeldDigest_ErrDuplicate"
	return []broken{
		{name: "ImportStoresNothing", fails: "ImportThenConsume", imports: func(_ *brokenStore, r token.Record, _ []keyring.Digest, now time.Time) error {
			return refuse("import", r.Subject, now)
		}},
		{name: "ImportLooksOnlyAtItsSubject", fails: held, imports: importUnlessHeld(func(old, r *token.Record) bool { return old.Subject == r.Subject })},
		{name: "ImportLooksOnlyAtItsPurpose", fails: held, imports: importUnlessHeld(func(old, r *token.Record) bool { return old.Purpose == r.Purpose })},
		{name: "ImportLooksOnlyForTwoDigests", fails: held, imports: func(s *brokenStore, r token.Record, digests []keyring.Digest, now time.Time) error {
			return s.rightImport(r, digests[:min(2, len(digests))], now)
		}},
		{name: "ImportLooksOnlyForItsOwn", fails: held, imports: func(s *brokenStore, r token.Record, _ []keyring.Digest, now time.Time) error {
			return s.rightInsert(r, now)
		}},
		{name: "ImportLooksOnlyAtUnused", fails: held, imports: importUnless(func(r *token.Record, _ time.Time) bool { return r.UsedAt.IsZero() })},
		{name: "ImportLooksOnlyAtUnexpired", fails: held, imports: importUnless(func(r *token.Record, now time.Time) bool { return r.ExpiresAt.After(now) })},
		{name: "ImportRefusedClearsMark", fails: held, imports: importThenOnDuplicate(func(s *brokenStore, _ token.Record, digests []keyring.Digest) {
			for _, d := range digests {
				clearMark(s, token.Record{Digest: d})
			}
		})},
		{name: "ImportRefusedWrites", fails: held, imports: importThenOnDuplicate(func(s *brokenStore, r token.Record, _ []keyring.Digest) {
			if !s.held(r.Digest) {
				s.records[string(r.Digest)] = clone(r)
			}
		})},
		{name: "ImportReadsThenWrites", fails: "InterleavedImport/OneWinner", seam: "Import", imports: importInSteps(overwrite)},
		{name: "ImportUniqueIndexOnly", fails: "InterleavedImport/TwoKeys", seam: "Import", imports: importInSteps(func(s *brokenStore, r token.Record) error { return s.add(r) })},
		{name: "ImportRacesUndeclared", fails: "ConcurrentImport_OneWinner", undeclared: true, imports: importInSteps(overwrite)},
		{name: "ImportUniqueIndexUndeclared", fails: "ConcurrentImport_TwoKeysOneWinner", undeclared: true, imports: importInSteps(func(s *brokenStore, r token.Record) error { return s.add(r) })},
	}
}

// The lock of the subject comes first, is one per subject, and lasts to the end
// of the unit.
func brokenLocks() []broken {
	rows := make([]broken, 0, len(allMethods)+8)
	for _, method := range allMethods {
		rows = append(rows, broken{name: method + "WithoutLock", fails: "UnitHoldsTheSubjectLock/" + method, locks: &lockFaults{without: method}})
	}
	return append(rows,
		broken{name: "LockPerPurpose", fails: "UnitHoldsTheSubjectLock/Replace", locks: &lockFaults{perPurpose: true}},
		broken{name: "LockEndsWithTheMethod", fails: "UnitConsumeThenInvalidate_ReplaceWaits", locks: &lockFaults{endsEarly: true}},
		broken{name: "WaitEndsInAnError", fails: "UnitHoldsTheSubjectLock/Insert", locks: &lockFaults{failsAfterWait: true}},
		broken{name: "ConsumeCommitsAlone", fails: "UnitRollsBack", locks: &lockFaults{commitsAlone: "Consume"}},
		broken{name: "InsertCommitsAlone", fails: "UnitRollsBack", locks: &lockFaults{commitsAlone: "Insert"}},
		broken{name: "InvalidateCommitsAlone", fails: "UnitRollsBack", locks: &lockFaults{commitsAlone: "Invalidate"}},
		broken{name: "UnitDoesNotSeeItsOwnWrites", fails: "UnitConsumeThenInvalidate_ReplaceWaits", locks: &lockFaults{blind: true}},
		broken{name: "ReplaceRefusedKeepsItsWrites", fails: "UnitRefusedReplaceLeavesNothing", locks: &lockFaults{keepsRefused: true}},
	)
}

func TestMutants(t *testing.T) {
	t.Parallel()
	stores := brokenStores()
	mutants := make([]mutant.Mutant, 0, len(stores))
	for i := range stores {
		mutants = append(mutants, mutant.Mutant{Name: stores[i].name, Fails: stores[i].fails, Suite: stores[i].suite()})
	}
	mutant.Run(t, mutants...)
}

// The parts of the broken stores are right when put together without a fault,
// so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	reads := broken{consume: consumeWhere(isLive), find: findWhere(isLive)}
	writes := broken{
		insert:     insertUnless(func(_, _ *token.Record) bool { return true }),
		replace:    replaceWhere(func(held, r *token.Record, _ time.Time) bool { return of(r.Purpose, r.Subject)(held) }),
		invalidate: invalidateWhere(ofSubject, liveOf),
		imports:    importUnless(func(*token.Record, time.Time) bool { return true }),
	}
	same := func(_ *brokenStore, digests []keyring.Digest) []keyring.Digest { return digests }
	lookups := broken{
		consume: onLookup(marksRefused(func(*token.Record, time.Time) bool { return false }), same),
		find:    onLookup((*brokenStore).rightFind, same),
	}
	spends := broken{consume: refusesTwo(func(matches []token.Record) []token.Record { return matches })}
	for _, b := range []broken{
		{name: "Nothing"},
		{name: "Locks", locks: &lockFaults{}},
		named("Records", "", onRecord(func(r token.Record, _ time.Time) token.Record { return r })),
		named("Digests", "", onDigests(func(d keyring.Digest) keyring.Digest { return d })),
		named("Purposes", "", onPurpose(func(p token.Purpose) token.Purpose { return p })),
		named("Now", "", onNow(func(now time.Time) time.Time { return now })),
		named("Refusals", "", accepting(func(string, time.Time) bool { return false })),
		named("Reads", "", reads),
		named("Writes", "", writes),
		named("LookUps", "", lookups),
		named("Spends", "", spends),
	} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			b.suite()(t)
		})
	}
}

// A subtest that no broken store fails is not known to catch anything.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	caught := make(map[string]bool)
	for _, b := range brokenStores() { //nolint:gocritic // rangeValCopy: a test
		caught[b.fails] = true
	}
	for _, m := range misuses() {
		caught[m.Fails] = true
	}
	want := []string{"Harness", "Capabilities"}
	for _, tc := range subtests() {
		if tc.name != "UnitHoldsTheSubjectLock" {
			want = append(want, tc.name)
			continue
		}
		for _, method := range allMethods {
			want = append(want, tc.name+"/"+method)
		}
	}
	for _, m := range raced {
		want = append(want, "Interleaved"+m.method)
		for _, sc := range m.scenarios {
			want = append(want, "Interleaved"+m.method+"/"+sc.name)
		}
	}
	for _, name := range want {
		if !caught[name] {
			t.Errorf("no broken store fails the subtest %s", name)
		}
	}
}
