package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// feedCodeByName gives each sightings feed, spelled as pkgparse.SightingFeed
// spells it, the two letters used for it. A vendor's several feeds share its code.
var feedCodeByName = map[string]string{
	"abuse.ch":          "AB",
	"aikido":            "AK",
	"aikido-wordpress":  "AK",
	"backstabbers":      "BK",
	"bitbison":          "BB",
	"bleepingcomputer":  "BC",
	"circl-osint":       "CI",
	"clamav":            "CA",
	"compendium":        "CP",
	"datadog":           "DD",
	"elastic":           "EL",
	"extsentry":         "EX",
	"falhumaid":         "FH",
	"filescan":          "FS",
	"ghsa":              "GH",
	"guarddog":          "GD",
	"kmsec":             "KM",
	"lpm":               "LP",
	"malext":            "MX",
	"malshare":          "MS",
	"malshare-manifest": "MS",
	"malware":           "MW",
	"malwarebazaar":     "MB",
	"manifest":          "MF",
	"opensourcemalware": "OM",
	"osm":               "OM",
	"ossf":              "PR",
	"osv":               "OV",
	"rl":                "RL",
	"rogueauthority":    "RA",
	"safedep":           "SD",
	"securityaffairs":   "SA",
	"socket":            "SO",
	"stepsecurity":      "SS",
	"supplychain":       "SC",
	"thehackersnews":    "HN",
	"trailofbits":       "TB",
	"triage":            "TR",
	"tweetfeed":         "TF",
	"urlhaus":           "UH",
	"virussign":         "VS",
	"virustotal":        "VT",
	"vscode":            "VC",
	"vsmarketplace-pr":  "VP",
	"vsxsentry":         "VX",
	"vulnetix":          "VN",
	"vxug":              "VU",
	"wordfence":         "WF",
	"wormsign":          "WS",
}

// Public feeds may be credited by name. Keys use the same canonical spelling
// as feedCodeByName; other feeds remain encoded, including unknown ones.
var publicFeedNames = map[string]string{
	"datadog":   "Datadog",
	"extsentry": "ExtSentry",
	"ghsa":      "GitHub Advisory Database",
	"ossf":      "OSSF",
	"tweetfeed": "TweetFeed",
	"vsxsentry": "VSXSentry",
	"wormsign":  "WormSign",
}

// otherFeed is the code of every feed feedCodeByName lacks. Letters made from
// its name could be another feed's, and credit the wrong one.
const otherFeed = "XX"

// feedCodeList returns distinct sorted display names or codes for feeds.
func feedCodeList(feeds []string) []string {
	codes := make([]string, 0, len(feeds))
	for _, f := range feeds {
		name := pkgparse.SightingFeed(f)
		code, ok := publicFeedNames[name]
		if !ok {
			code, ok = feedCodeByName[name]
		}
		if !ok {
			code = otherFeed
		}
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return slices.Compact(codes)
}

// feedCodes lists the codes of feeds, sorted, each once: "AK, OM".
func feedCodes(feeds []string) string {
	return strings.Join(feedCodeList(feeds), ", ")
}

// sightingCodes returns the distinct sorted feed labels that sighted the
// sample, folding in ClamAV ("CA") when ClamAV rated the file hostile.
//
//nolint:gocritic // value receiver matches feedRow template methods
func (r feedRow) sightingCodes() []string {
	var raw []string
	if len(r.Accusers) > 0 {
		raw = append(raw, r.Accusers...)
	} else if len(r.Feeds) > 0 {
		raw = append(raw, r.Feeds...)
	}
	if r.ClamAVHostile {
		raw = append(raw, "clamav")
	}
	return feedCodeList(raw)
}

// SightedBy lists the labels of the feeds that sighted the file: those that
// accuse it, or, when none is known to, every feed hopper files it under, plus
// ClamAV ("CA") when ClamAV rated it hostile.
//
//nolint:gocritic // value receiver required by html/template, as on FirstSeenHere
func (r feedRow) SightedBy() string {
	return strings.Join(r.sightingCodes(), ", ")
}

// SightingCount returns the number of distinct sources that sighted the file
// (including ClamAV), or 0 when uncited or cleared benign by review.
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) SightingCount() int {
	if r.ReviewedGood || (!r.Corroborated && !r.ClamAVHostile) {
		return 0
	}
	if !r.Corroborated {
		return 1 // ClamAV alone
	}
	if len(r.Accusers) == 0 && len(r.Feeds) == 0 {
		if r.ClamAVHostile {
			return 2 // unnamed external feed + ClamAV
		}
		return 1 // unnamed external feed
	}
	return len(r.sightingCodes())
}

// HeatLevel maps SightingCount onto the Geiger/thermal visual tier:
// 0 (none), 1, 2, 3, 4 (for 4–5), or 6 (for 6+).
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) HeatLevel() int {
	switch n := r.SightingCount(); {
	case n <= 0:
		return 0
	case n <= 3:
		return n
	case n <= 5:
		return 4
	default:
		return 6
	}
}

// SightedTip formats the hover tooltip for the sightings heat index.
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) SightedTip() string {
	n := r.SightingCount()
	if n == 0 {
		return ""
	}
	by := r.SightedBy()
	switch {
	case by == "":
		return "Sighted by an external threat feed"
	case len(r.Accusers) == 0 && len(r.Feeds) == 0 && r.Corroborated && r.ClamAVHostile:
		return fmt.Sprintf("Sighted by %d sources (including %s)", n, by)
	case n == 1:
		return "Sighted by 1 source: " + by
	default:
		return fmt.Sprintf("Sighted by %d sources: %s", n, by)
	}
}
