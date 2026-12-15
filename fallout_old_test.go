package main

import (
	"slices"
	"testing"
	"time"
)

// A catch whose release the registry published more than a week before hopper
// first saw it is a sample added after the fact: it leaves the Fallout log, its
// weekly count and the Review queue. A release with no published date, or one
// published within the week, stays.
func TestFalloutOldRelease(t *testing.T) {
	week := falloutWeekOf(falloutTestNow, falloutTestNow)
	fresh := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "fresh", time.Hour)
	unknown := hostileRow(testSHABare, "pypi", "python", "O2(CaEu)", "undated", 2*time.Hour)
	recent := hostileRow(testSHAHero[:63]+"1", "npm", "javascript", "O1(C)", "recent", 3*time.Hour)
	old := hostileRow(testSHABare[:63]+"2", "npm", "javascript", "O1(C)", "old", 4*time.Hour)
	fresh.Published = fresh.AnalyzedAt.Add(-time.Hour)
	recent.Published = recent.AnalyzedAt.Add(-falloutMaxAge)
	old.Published = old.AnalyzedAt.Add(-falloutMaxAge - time.Second)

	got := falloutRowsInWindow([]feedRow{fresh, unknown, recent, old}, week, falloutAny, sensDefault)
	var shas []string
	for _, r := range got {
		shas = append(shas, r.Package)
	}
	if want := []string{"fresh", "undated", "recent"}; !slices.Equal(shas, want) {
		t.Errorf("log holds %v, want %v: only the release older than a week before first seen leaves", shas, want)
	}
	if got := falloutMisses(&old, sensDefault); got != nil {
		t.Errorf("falloutMisses(old) = %v, want none: it is not a near miss", got)
	}
	// A row that misses a bar is a near miss, unless its release is old.
	near := old
	near.LLMGrade = ""
	if got := falloutMisses(&near, sensDefault); got == nil {
		t.Fatal("test row clears every bar; it must miss one to be a near miss")
	}
	if got := reviewRows([]feedRow{near}, week, false); len(got) != 0 {
		t.Errorf("Review holds %d old releases, want 0", len(got))
	}
	near.Published = time.Time{}
	if got := reviewRows([]feedRow{near}, week, false); len(got) != 1 {
		t.Errorf("Review holds %d undated near misses, want 1", len(got))
	}
}
