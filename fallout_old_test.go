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

// A dataset the walk imports long after it was collected is no catch: its
// bytes kept their old mtime. Such a file (2026-12-20: a MalJS sample from
// 2025-07 and a MalwareBazaar 2025-12 dump, both first analyzed that day)
// leaves the Malware log, the Fallout log and Review, and never claims "1st",
// though no feed cited it. One whose bytes landed within the week stays.
func TestFalloutOldModTime(t *testing.T) {
	week := falloutWeekOf(falloutTestNow, falloutTestNow)
	corpus := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "corpus", time.Hour)
	corpus.ModTime = time.Date(2025, 7, 25, 7, 49, 49, 0, time.UTC)
	corpus.LabelBad = true
	fresh := hostileRow(testSHABare, "npm", "javascript", "O1(C)", "fresh", 2*time.Hour)
	fresh.ModTime = fresh.AnalyzedAt.Add(-falloutMaxAge)
	fresh.LabelBad = true

	if fresh.FirstSeenHere() {
		t.Error("fresh uncited catch claims first without evidence")
	}
	if corpus.FirstSeenHere() {
		t.Error("corpus import claims 1st")
	}
	for name, got := range map[string][]feedRow{
		"Malware": malwareRows([]feedRow{corpus, fresh}, sensDefault),
		"Fallout": falloutRowsInWindow([]feedRow{corpus, fresh}, week, falloutAny, sensDefault),
	} {
		if len(got) != 1 || got[0].Package != "fresh" {
			t.Errorf("%s holds %d rows, want the fresh one alone", name, len(got))
		}
	}
	// Folded into a release, the oldest artifact's mtime speaks for it.
	folded := foldReleaseGroup([]feedRow{fresh, corpus})
	if !folded.ModTime.Equal(corpus.ModTime) {
		t.Errorf("folded ModTime %v, want the oldest %v", folded.ModTime, corpus.ModTime)
	}
}

func TestDualUseExcludedFromFalloutAndMalware(t *testing.T) {
	week := falloutWeekOf(falloutTestNow, falloutTestNow)
	dual := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "pentest-tool", time.Hour)
	dual.DualUse = true
	hostile := hostileRow(testSHABare, "npm", "javascript", "O1(C)", "stealer", 2*time.Hour)

	for name, got := range map[string][]feedRow{
		"Fallout": falloutRowsInWindow([]feedRow{dual, hostile}, week, falloutAny, sensDefault),
		"Malware": malwareRows([]feedRow{dual, hostile}, sensDefault),
	} {
		if len(got) != 1 || got[0].Package != "stealer" {
			t.Errorf("%s holds %+v, want only stealer", name, got)
		}
	}
	dual.LLMGrade = ""
	if got := reviewRows([]feedRow{dual}, week, false); len(got) != 0 {
		t.Errorf("Review holds %d dual-use rows, want 0", len(got))
	}
}
