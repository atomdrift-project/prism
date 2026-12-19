package main

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

// The unversioned feeds keep the titles, summaries and ids subscribers have.
func TestBuildAtomFeedV1(t *testing.T) {
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	rows := []feedRow{
		{
			SHA256:         testSHAHero,
			Filename:       "ext.crx",
			Package:        "kpeiokhfmoigdhgmiippgkbnilhmmoim",
			Version:        "5.2.1",
			RegistryTitle:  "Volume Max",
			Users:          "412,033",
			Classification: "hostile",
			Ecosystem:      "chrome",
			Why:            "posts every visited URL to a hardcoded endpoint",
			ReviewedBad:    true,
			AnalyzedAt:     now.Add(-2 * time.Hour),
		},
		// No LLM rationale: the summary degrades to the trait chips.
		{
			SHA256:         testSHABare,
			Filename:       testSHABare + ".elf",
			Classification: "hostile",
			Ecosystem:      "linux",
			ReviewedGood:   true,
			TopTraits: []feedTrait{
				{ID: "persist.systemd-unit", Full: "objectives/persist/systemd-unit", Crit: "hostile"},
			},
			AnalyzedAt: now.Add(-3 * time.Hour),
		},
		// Neither rationale nor traits: the classification is the summary.
		{
			SHA256:         testSHARow,
			Filename:       "bare.bin",
			Classification: "hostile",
			AnalyzedAt:     now.Add(-4 * time.Hour),
		},
	}
	out, err := buildAtomFeed(malwareFeedV1, rows, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"<title>Volume Max 5.2.1 (hostile · chrome) 🚩</title>",
		`<category term="reviewed-bad" label="Reviewed: bad"></category>`,
		`<category term="reviewed-good" label="Reviewed: good"></category>`,
		"urn:sha256:" + testSHAHero,
		"https://sha256.is/" + testSHAHero,
		"<title>OpenHash: Malware</title>",
		`href="https://sha256.is/malware.atom" rel="self"`,
		`href="https://sha256.is/malware" rel="alternate"`,
		"posts every visited URL to a hardcoded endpoint",
		"Marketplace reach: 412,033 installs.",
		"Traits: persist.systemd-unit.",
		"Classified hostile by litmus analysis.",
		rows[0].AnalyzedAt.Format(time.RFC3339), // feed updated = newest row
	} {
		if !strings.Contains(got, want) {
			t.Errorf("atom feed missing %q", want)
		}
	}
	// Well-formed: the document round-trips through the same structs.
	var doc atomDoc
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(doc.Entries))
	}
	// A row no review settled carries neither mark nor category.
	if e := doc.Entries[2]; strings.ContainsAny(e.Title, "🚩✅") || len(e.Categories) != 0 {
		t.Errorf("unreviewed entry = %q with %d categories, want no review mark", e.Title, len(e.Categories))
	}
	if !strings.HasSuffix(doc.Entries[1].Title, ") ✅") {
		t.Errorf("reviewed-good title = %q, want a closing check", doc.Entries[1].Title)
	}

	// The entry cap bounds the document, not the snapshot.
	many := make([]feedRow, atomFeedLimit+10)
	for i := range many {
		many[i] = rows[0]
	}
	out, err = buildAtomFeed(malwareFeedV1, many, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	doc = atomDoc{}
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Entries) != atomFeedLimit {
		t.Errorf("entries = %d, want cap %d", len(doc.Entries), atomFeedLimit)
	}
}

func TestFalloutAtomFeedV1Identity(t *testing.T) {
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	rows := []feedRow{{SHA256: testSHAHero, Filename: "x.tgz", Classification: "hostile", AnalyzedAt: now}}
	out, err := buildAtomFeed(falloutFeedV1, rows, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"<title>OpenHash: Fallout</title>",
		"<id>https://sha256.is/fallout</id>",
		`href="https://sha256.is/fallout.atom" rel="self"`,
		`href="https://sha256.is/fallout" rel="alternate"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("fallout feed missing %q", want)
		}
	}
}

// Nothing of the newer format leaks into the unversioned feeds.
func TestAtomFeedV1OmitsV2Fields(t *testing.T) {
	rows := []feedRow{{SHA256: testSHAHero, PURLBase: "pkg:npm/x", Package: "x", Version: "1.0.0", Ecosystem: "javascript", Classification: "hostile", Why: "steals tokens", AnalyzedAt: falloutTestNow}}
	out, err := buildAtomFeed(malwareFeedV1, rows, "https://sha256.is", falloutTestNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"<rights>", "scheme=", "purl", "[npm]", "/v2/"} {
		if strings.Contains(string(out), unwanted) {
			t.Errorf("unversioned feed contains %q", unwanted)
		}
	}
}
