package main

// The first entry format, still served at the URLs published before /v2:
// readers match on its title text, so it does not change.

import (
	"strings"
	"time"
)

// atomReview is how an entry carries a review's ruling, as list rows do with
// a red flag or a green check: a mark closing the title, which every reader
// shows, and a category a reader can filter on. ok is false for a row no
// review settled.
func atomReview(row *feedRow) (mark string, category atomCategory, ok bool) {
	switch {
	case row.ReviewedBad:
		return " 🚩", atomCategory{Term: "reviewed-bad", Label: "Reviewed: bad"}, true
	case row.ReviewedGood:
		return " ✅", atomCategory{Term: "reviewed-good", Label: "Reviewed: good"}, true
	}
	return "", atomCategory{}, false
}

// atomEntryV1 renders row as the unversioned feeds always have.
func atomEntryV1(row *feedRow, base string) atomEntry {
	title := row.Headline() + " (" + row.Classification
	if row.Ecosystem != "" {
		title += " · " + row.Ecosystem
	}
	title += ")"
	summary := row.Why
	if summary == "" && len(row.TopTraits) > 0 {
		ids := make([]string, len(row.TopTraits))
		for i, trait := range row.TopTraits {
			ids[i] = trait.ID
		}
		summary = "Traits: " + strings.Join(ids, ", ") + "."
	}
	if summary == "" {
		summary = "Classified " + row.Classification + " by litmus analysis."
	}
	if row.Users != "" {
		summary += " Marketplace reach: " + row.Users + " installs."
	}
	summary += " sha256: " + row.SHA256
	entry := atomEntry{
		Title:   title,
		ID:      "urn:sha256:" + row.SHA256,
		Updated: row.AnalyzedAt.UTC().Format(time.RFC3339),
		Links:   []atomLink{{Href: base + "/" + row.SHA256, Rel: "alternate", Type: "text/html"}},
		Summary: summary,
	}
	if mark, category, ok := atomReview(row); ok {
		entry.Title += mark
		entry.Categories = []atomCategory{category}
	}
	return entry
}
