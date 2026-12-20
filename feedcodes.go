package main

import (
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// feedCodeByName gives each sightings feed, spelled as pkgparse.SightingFeed
// spells it, the two letters the lists show for it. They credit a feed to
// whoever knows it without putting a vendor's name on the page. A vendor's
// several feeds share its code.
var feedCodeByName = map[string]string{
	"abuse.ch":          "AB",
	"aikido":            "AK",
	"aikido-wordpress":  "AK",
	"backstabbers":      "BK",
	"bleepingcomputer":  "BC",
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

// otherFeed is the code of every feed feedCodeByName lacks. Letters made from
// its name could be another feed's, and credit the wrong one.
const otherFeed = "XX"

// feedCodes lists the codes of feeds, sorted, each once: "AK, OM".
func feedCodes(feeds []string) string {
	codes := make([]string, 0, len(feeds))
	for _, f := range feeds {
		code, ok := feedCodeByName[pkgparse.SightingFeed(f)]
		if !ok {
			code = otherFeed
		}
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return strings.Join(slices.Compact(codes), ", ")
}

// SightedBy lists the codes of the feeds that sighted the file: those that
// accuse it, or, when none is known to, every feed hopper files it under.
//
//nolint:gocritic // value receiver required by html/template, as on FirstSeenHere
func (r feedRow) SightedBy() string {
	if len(r.Accusers) > 0 {
		return feedCodes(r.Accusers)
	}
	return feedCodes(r.Feeds)
}
