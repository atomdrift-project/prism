package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

const ribbonSize = 7

type packageRelease struct {
	Version, SHA256, Crit string
	ID                    int64
}

type releasePill struct {
	Version, SHA256, Crit                   string
	URL, CompareURL, Direction, Description string
	Active, Compared, SelectedPair          bool
}

type releaseRibbon struct {
	Name, Ecosystem, Latest, Prev, Next, All string
	Pills                                    []releasePill
	Package                                  []ProvenanceRow
}

// The package index is shared by all its detail pages. Never present a
// clipped page of recent scans as a complete version history: a rescan or
// backfill need not be the latest release.
func packageReleases(ctx context.Context, base string) []packageRelease {
	st := hopperStore.Load()
	if st == nil || releasesCache == nil || base == "" {
		return nil
	}
	name := store.NameOf(base)
	releases, err := releasesCache.FetchTTL(ctx, name, verdictTTL, func(ctx context.Context) ([]packageRelease, error) {
		if err := dbBreaker.allowBestEffort(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, parentLookupTimeout)
		defer cancel()
		start := time.Now()
		rows, err := st.Feed(ctx, &store.FeedQuery{Name: name, TopLevel: true, Limit: store.MaxFeedLimit})
		if err != nil {
			recordDep(ctx, "hopper-db", "releases", "error", start)
			return nil, err
		}
		recordDep(ctx, "hopper-db", "releases", "ok", start)
		if len(rows) == store.MaxFeedLimit {
			return nil, nil
		}
		return orderedReleases(rows), nil
	})
	if err != nil {
		return nil
	}
	return releases
}

func orderedReleases(rows []store.FeedRow) []packageRelease {
	byVersion := make(map[string]packageRelease)
	for i := range rows {
		row := &rows[i]
		if row.Version == "" {
			continue
		}
		crit := verdictCrit(servedClass(row), row.Label == hopper.ReviewDualUse)
		// Prefer the highest-risk artifact; Feed returns newest first on ties.
		if old, found := byVersion[row.Version]; found && critOrder(old.Crit) >= critOrder(crit) {
			continue
		}
		byVersion[row.Version] = packageRelease{row.Version, hex.EncodeToString(row.SHA256), crit, row.ID}
	}
	releases := make([]packageRelease, 0, len(byVersion))
	for _, r := range byVersion {
		releases = append(releases, r)
	}
	slices.SortFunc(releases, func(a, b packageRelease) int {
		return cmp.Or(compareVersions(a.Version, b.Version), strings.Compare(a.Version, b.Version))
	})
	return releases
}

func releaseWindow(releases []packageRelease, current packageRelease) (window []packageRelease, at int) {
	at = slices.IndexFunc(releases, func(r packageRelease) bool { return r.Version == current.Version })
	if at < 0 || len(releases) < 2 {
		return nil, -1
	}
	start := max(0, min(at-ribbonSize/2, len(releases)-ribbonSize))
	window = slices.Clone(releases[start:min(start+ribbonSize, len(releases))])
	// Retain the exact file the reader opened, even for a multi-file release.
	window[at-start] = current
	return window, at - start
}

func releaseURL(sha string, drift bool) string {
	if drift {
		return "/" + sha + "?tab=drift"
	}
	return "/" + sha
}

func (p *releasePill) connect(prev packageRelease) {
	p.CompareURL = releaseURL(p.SHA256, true) + "&from=" + prev.SHA256
	a, b := critOrder(prev.Crit), critOrder(p.Crit)
	var risk string
	switch {
	case a == 0 || b == 0:
		risk = "Unknown risk"
	case b > a:
		p.Direction, risk = "rise", "Risk increased"
	case b < a:
		p.Direction, risk = "fall", "Risk decreased"
	default:
		risk = "Same verdict"
	}
	p.Description = prev.Version + " → " + p.Version + " · " + risk
}

func newRibbon(base string, releases, window []packageRelease, at int, drift bool) *releaseRibbon {
	eco, name, _, _ := purlCoords(base)
	bar := &releaseRibbon{Name: name, Ecosystem: eco, All: allVersionsURL(base)}
	var previous packageRelease
	for i, r := range window {
		pill := releasePill{Version: r.Version, SHA256: r.SHA256, Crit: r.Crit, URL: releaseURL(r.SHA256, drift), Active: i == at}
		if i > 0 {
			pill.connect(previous)
			if i == at+1 {
				pill.CompareURL = releaseURL(window[at].SHA256, true) + "&to=" + r.SHA256
			}
		}
		bar.Pills = append(bar.Pills, pill)
		previous = r
	}
	if at > 0 {
		bar.Prev = bar.Pills[at-1].URL
	}
	if at+1 < len(window) {
		bar.Next = bar.Pills[at+1].URL
	}
	if last := releases[len(releases)-1]; last.Version != window[at].Version {
		bar.Latest = releaseURL(last.SHA256, drift)
	}
	return bar
}

func allVersionsURL(base string) string {
	path := purlIndexURL(base)
	if path == "" || strings.Contains(path, "?") {
		return path
	}
	return path + "?versions=all"
}

// Only compare adjacent releases or a scanner's recorded pair. Never
// reuse judgments with a different baseline.
func compareFrom(record *driftRecord, baseline string) *driftRecord {
	if record != nil && record.Baseline == baseline {
		return record
	}
	return &driftRecord{Baseline: baseline}
}

func (bar *releaseRibbon) compare(ctx context.Context, res *storedResult, at int, from, to string) *driftView {
	active := bar.Pills[at].SHA256
	current := *res
	if current.Drift != nil && current.Drift.Baseline == active {
		current.Drift = nil
	}
	previous := at > 0 && from == bar.Pills[at-1].SHA256
	if at+1 < len(bar.Pills) && !previous {
		next := bar.Pills[at+1].SHA256
		forward := to == next || at == 0 && current.Drift == nil
		if !forward && current.Drift == nil {
			target := lookupDriftTarget(ctx, active, res.PURLBase, logger)
			forward = target != nil && target.SHA256 == next
		}
		if forward {
			after, err := loadParentSample(ctx, next)
			if err != nil {
				return &driftView{driftRecord: &driftRecord{}, Status: "Next release unavailable."}
			}
			after.Drift = compareFrom(after.Drift, active)
			bar.Pills[at+1].Compared = true
			bar.Pills[at+1].SelectedPair = true
			return compareDrift(ctx, &after, res)
		}
	}
	if at > 0 {
		prev := &bar.Pills[at-1]
		if current.Drift == nil || previous {
			current.Drift = compareFrom(current.Drift, prev.SHA256)
		}
		if current.Drift.Baseline == prev.SHA256 {
			bar.Pills[at].SelectedPair = true
			prev.Compared = true
		}
	}
	return loadDrift(ctx, &current)
}

func prepareRibbon(r *http.Request, res *storedResult, data *resultData) {
	if res.PURLBase == "" || res.Version == "" {
		return
	}
	releases := packageReleases(r.Context(), res.PURLBase)
	window, at := releaseWindow(releases, packageRelease{Version: res.Version, SHA256: data.SHA256, Crit: data.RiskLevel})
	if at < 0 {
		return
	}
	q := r.URL.Query()
	drift := q.Get("tab") == "drift"
	data.Ribbon = newRibbon(res.PURLBase, releases, window, at, drift)
	data.ShortProv = slices.DeleteFunc(data.ShortProv, func(g ProvenanceGroup) bool {
		if g.Title != "Package" {
			return false
		}
		data.Ribbon.Package = slices.DeleteFunc(g.Rows, func(row ProvenanceRow) bool { return row.Label == "Versions" })
		return true
	})
	data.HasDrift = true
	if drift {
		data.Drift = data.Ribbon.compare(r.Context(), res, at, q.Get("from"), q.Get("to"))
	}
}
