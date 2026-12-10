package main

import (
	"slices"
	"testing"
	"time"
)

func TestPackageSearchPURLs(t *testing.T) {
	for _, tc := range []struct {
		name string
		want []string
	}{
		{"litellm", []string{"pkg:pypi/litellm", "pkg:conda/litellm", "pkg:alpm/arch/litellm"}},
		{"curl", []string{"pkg:apk/wolfi/curl", "pkg:rpm/fedora/curl", "pkg:alpm/arch/curl"}},
		{"pub.ext", []string{"pkg:vscode-extension/pub/ext?repository_url=https:%2F%2Fopen-vsx.org"}},
		{"@scope/pkg", []string{"pkg:npm/%40scope/pkg"}},
		{"my_project", []string{"pkg:pypi/my-project"}},
		{"vendor/package", []string{"pkg:composer/vendor/package"}},
		{"org.example:library", []string{"pkg:maven/org.example/library"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// What hopper's facets offer: canonical ecosystems, registry sources.
			got := packageSearchPURLs(tc.name, []string{"python", "arch", "linux"}, []string{"conda", "arch", "wolfi", "fedora", "openvsx", "urlhaus"})
			for _, purl := range tc.want {
				if !slices.Contains(got, purl) {
					t.Errorf("missing identity %q in %v", purl, got)
				}
			}
			if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
				t.Fatalf("candidates must be sorted and unique: %v", got)
			}
		})
	}
	for _, term := range []string{"", "two words", "line\nbreak"} {
		if got := packageSearchPURLs(term, nil, nil); len(got) != 0 {
			t.Errorf("free text %q produced identities %v", term, got)
		}
	}
}

// TestSpliceFeedRows checks that a head splice replaces exactly the span the
// head read covers: a row the head no longer returns drops out, older rows
// are kept as they were, and nothing is doubled.
func TestSpliceFeedRows(t *testing.T) {
	since := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	row := func(sha string, at time.Time) cachedFeedSample {
		return cachedFeedSample{SHA256: sha, CreatedAt: at}
	}
	old := []cachedFeedSample{
		row("relabeled", since.Add(30*time.Minute)), // in the head span, gone from the head read
		row("kept", since.Add(10*time.Minute)),      // in the head span, read again
		row("boundary", since),                      // at since: the head's, by hopper's >= bound
		row("older", since.Add(-time.Minute)),
		row("oldest", since.Add(-time.Hour)),
	}
	head := []cachedFeedSample{
		row("new", since.Add(50*time.Minute)),
		row("kept", since.Add(10*time.Minute)),
		row("boundary", since),
	}
	got := spliceFeedRows(head, old, since, false)
	var shas []string
	for i := range got {
		shas = append(shas, got[i].SHA256)
	}
	if want := []string{"new", "kept", "boundary", "older", "oldest"}; !slices.Equal(shas, want) {
		t.Errorf("spliced = %v, want %v", shas, want)
	}

	long := make([]cachedFeedSample, feedLimit)
	for i := range long {
		long[i] = row("old", since.Add(-time.Duration(i+1)*time.Second))
	}
	if got := spliceFeedRows(head, long, since, true); len(got) != feedLimit {
		t.Errorf("capped splice = %d rows, want %d", len(got), feedLimit)
	}
	if got := spliceFeedRows(head, long, since, false); len(got) != feedLimit+len(head) {
		t.Errorf("windowed splice = %d rows, want %d", len(got), feedLimit+len(head))
	}
}
