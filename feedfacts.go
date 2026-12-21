package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// feedFacts is what a malware corpus said about a sample when forager took
// it, read from the feed record of its provenance sidecar: one titled group of
// the Provenance tab. The zero value is a feed prism does not read, or a
// record without a document.
type feedFacts struct {
	Title string
	Rows  []ProvenanceRow
}

// listCap bounds how many items a row lists; the rest are counted.
const listCap = 8

// readFeedFacts reads the feed record forager wrote for a corpus sample,
// dispatching on its format. Every value is the feed's own text, shown as
// text; only URLs that pass webURL become links.
func readFeedFacts(format string, raw json.RawMessage) feedFacts {
	if len(raw) == 0 {
		return feedFacts{}
	}
	switch format {
	case "urlhaus.v2":
		var doc struct {
			Payload json.RawMessage `json:"payload"`
			URL     json.RawMessage `json:"url"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return feedFacts{}
		}
		return feedFacts{"URLhaus", urlhausRows(doc.Payload, doc.URL)}
	case "urlhaus.payload.v1":
		return feedFacts{"URLhaus", urlhausRows(raw, nil)}
	case "bazaar.v1":
		return feedFacts{"MalwareBazaar", bazaarRows(raw)}
	case "triage.v1":
		return feedFacts{"tria.ge", triageRows(raw)}
	default:
		return feedFacts{}
	}
}

// urlhausRows reads URLhaus's payload record and, when forager kept it, its
// record of the URL the payload was fetched from.
func urlhausRows(payload, urlRecord json.RawMessage) []ProvenanceRow {
	var p struct {
		Signature looseString `json:"signature"`
		FileType  looseString `json:"file_type"`
		FirstSeen looseString `json:"firstseen"`
		LastSeen  looseString `json:"lastseen"`
		URLs      []struct {
			Status looseString `json:"url_status"`
		} `json:"urls"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return nil
	}
	// The URL record is optional: an old sidecar has none, and one that does
	// not parse leaves the payload's rows standing.
	var u urlhausURLRecord
	if len(urlRecord) > 0 && json.Unmarshal(urlRecord, &u) != nil {
		u = urlhausURLRecord{}
	}
	status, distributed := u.URLStatus, ""
	if len(p.URLs) > 0 {
		status = cmp.Or(status, p.URLs[0].Status)
		online := 0
		for _, o := range p.URLs {
			if o.Status == "online" {
				online++
			}
		}
		distributed = fmt.Sprintf("%d (%d online)", len(p.URLs), online)
	}
	var listed []string
	for list, verdict := range u.Blacklists {
		if verdict != "" && verdict != "not listed" {
			listed = append(listed, list+": "+string(verdict))
		}
	}
	slices.Sort(listed)
	takedown := ""
	if s, err := strconv.Atoi(string(u.Takedown)); err == nil && s > 0 {
		takedown = (time.Duration(s) * time.Second).String()
	}
	return []ProvenanceRow{
		{Label: "Signature", Value: string(p.Signature)},
		{Label: "Threat", Value: string(u.Threat)},
		{Label: "Tags", Value: capList(strs(u.Tags))},
		{Label: "File type", Value: string(p.FileType)},
		{Label: "Reporter", Value: string(u.Reporter)},
		{Label: "Host", Value: string(u.Host), Mono: true},
		{Label: "URL status", Value: string(status)},
		{Label: "Blocklists", Value: capList(listed)},
		{Label: "Taken down after", Value: takedown},
		{Label: "Distribution URLs", Value: distributed},
		{Label: "URL added", Value: string(u.DateAdded)},
		{Label: "Payload first seen", Value: string(p.FirstSeen)},
		{Label: "Payload last seen", Value: string(p.LastSeen)},
	}
}

// urlhausURLRecord is URLhaus's record of a distribution URL (POST /v1/url/).
type urlhausURLRecord struct {
	Blacklists map[string]looseString `json:"blacklists"`
	URLStatus  looseString            `json:"url_status"`
	Host       looseString            `json:"host"`
	DateAdded  looseString            `json:"date_added"`
	Threat     looseString            `json:"threat"`
	Reporter   looseString            `json:"reporter"`
	Takedown   looseString            `json:"takedown_time_seconds"`
	Tags       []looseString          `json:"tags"`
}

// bazaarRows reads MalwareBazaar's record of a sample: get_info's full
// record, or the summary its listing gives.
func bazaarRows(raw json.RawMessage) []ProvenanceRow {
	var b struct {
		VendorIntel    map[string]json.RawMessage `json:"vendor_intel"`
		Signature      looseString                `json:"signature"`
		FileName       looseString                `json:"file_name"`
		FileType       looseString                `json:"file_type"`
		Reporter       looseString                `json:"reporter"`
		OriginCountry  looseString                `json:"origin_country"`
		FirstSeen      looseString                `json:"first_seen"`
		LastSeen       looseString                `json:"last_seen"`
		DeliveryMethod looseString                `json:"delivery_method"`
		Comment        looseString                `json:"comment"`
		Intelligence   struct {
			Downloads looseString   `json:"downloads"`
			Uploads   looseString   `json:"uploads"`
			ClamAV    []looseString `json:"clamav"`
		} `json:"intelligence"`
		YARA []struct {
			Name looseString `json:"rule_name"`
		} `json:"yara_rules"`
		Tags []looseString `json:"tags"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return nil
	}
	yara := make([]string, 0, len(b.YARA))
	for _, r := range b.YARA {
		yara = append(yara, string(r.Name))
	}
	return []ProvenanceRow{
		{Label: "Signature", Value: string(b.Signature)},
		{Label: "Tags", Value: capList(strs(b.Tags))},
		{Label: "Submitted as", Value: string(b.FileName), Mono: true},
		{Label: "File type", Value: string(b.FileType)},
		{Label: "Delivery", Value: strings.ReplaceAll(string(b.DeliveryMethod), "_", " ")},
		{Label: "Reporter", Value: string(b.Reporter)},
		{Label: "Origin country", Value: string(b.OriginCountry)},
		{Label: "Vendor verdicts", Value: capList(vendorVerdicts(b.VendorIntel))},
		{Label: "YARA", Value: capList(yara), Mono: true},
		{Label: "ClamAV", Value: capList(strs(b.Intelligence.ClamAV)), Mono: true},
		{Label: "Downloads", Value: string(b.Intelligence.Downloads)},
		{Label: "Comment", Value: string(b.Comment)},
		{Label: "First seen", Value: string(b.FirstSeen)},
		{Label: "Last seen", Value: string(b.LastSeen)},
	}
}

// vendorVerdicts reads MalwareBazaar's vendor_intel, a map from vendor to its
// record (or a list of records) in that vendor's own shape, down to what each
// called the sample: "Triage: cobaltstrike".
func vendorVerdicts(intel map[string]json.RawMessage) []string {
	var out []string
	for vendor, raw := range intel {
		var rec map[string]any
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
			var recs []map[string]any
			if json.Unmarshal(raw, &recs) != nil || len(recs) == 0 {
				continue
			}
			rec = recs[0]
		} else if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		said := ""
		for _, key := range []string{"malware_family", "family_name", "threat_name", "verdict", "detection", "status"} {
			if s, ok := rec[key].(string); ok && strings.TrimSpace(s) != "" {
				said = strings.TrimSpace(s)
				break
			}
		}
		if said != "" {
			out = append(out, vendor+": "+said)
		}
	}
	slices.Sort(out)
	return out
}

// triageRows reads tria.ge's search hit, summary and, when forager kept it,
// overview of an analysis.
func triageRows(raw json.RawMessage) []ProvenanceRow {
	var doc struct {
		Search struct {
			Submitted looseString `json:"submitted"`
		} `json:"search"`
		Summary struct {
			Tasks map[string]struct {
				Tags []looseString `json:"tags"`
			} `json:"tasks"`
			Score  looseString `json:"score"`
			Target looseString `json:"target"`
		} `json:"summary"`
		Overview struct {
			Analysis struct {
				Family []looseString `json:"family"`
				Tags   []looseString `json:"tags"`
			} `json:"analysis"`
			Signatures []triageSignature `json:"signatures"`
			Extracted  []struct {
				Config struct {
					Botnet looseString   `json:"botnet"`
					C2     []looseString `json:"c2"`
				} `json:"config"`
			} `json:"extracted"`
		} `json:"overview"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	// The overview has the analysis's own family and tags; without it, the
	// tasks' tags carry both, the family as "family:<name>".
	families, tags := strs(doc.Overview.Analysis.Family), strs(doc.Overview.Analysis.Tags)
	if len(families) == 0 && len(tags) == 0 {
		for _, task := range doc.Summary.Tasks {
			for _, tag := range task.Tags {
				if family, ok := strings.CutPrefix(string(tag), "family:"); ok {
					families = append(families, family)
				} else {
					tags = append(tags, string(tag))
				}
			}
		}
	}
	sigs := slices.Clone(doc.Overview.Signatures)
	slices.SortStableFunc(sigs, func(a, b triageSignature) int {
		return atoi(b.Score) - atoi(a.Score)
	})
	sigNames := make([]string, 0, len(sigs))
	for _, s := range sigs {
		sigNames = append(sigNames, string(s.Name))
	}
	var c2, botnets []string
	for _, e := range doc.Overview.Extracted {
		c2 = append(c2, strs(e.Config.C2)...)
		botnets = append(botnets, string(e.Config.Botnet))
	}
	score := ""
	if doc.Summary.Score != "" {
		score = string(doc.Summary.Score) + "/10"
	}
	return []ProvenanceRow{
		{Label: "Score", Value: score},
		{Label: "Family", Value: capList(uniq(families))},
		{Label: "Tags", Value: capList(uniq(tags))},
		{Label: "C2", Value: capList(uniq(c2)), Mono: true},
		{Label: "Botnet", Value: capList(uniq(botnets)), Mono: true},
		{Label: "Signatures", Value: capList(sigNames)},
		{Label: "Submitted as", Value: string(doc.Summary.Target), Mono: true},
		{Label: "Submitted", Value: string(doc.Search.Submitted)},
	}
}

// triageSignature is one behaviour tria.ge's analysis matched; the strongest
// are listed first.
type triageSignature struct {
	Name  looseString `json:"name"`
	Score looseString `json:"score"`
}

// looseString reads a JSON string, number or bool as its text and null as
// empty: feeds spell the same field either way ("1" and 1), and one field of
// the wrong type must not cost the rest of the record.
type looseString string

func (s *looseString) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case string:
		*s = looseString(strings.TrimSpace(v))
	case float64:
		*s = looseString(strconv.FormatFloat(v, 'f', -1, 64))
	case bool:
		*s = looseString(strconv.FormatBool(v))
	default:
		*s = ""
	}
	return nil
}

func strs(in []looseString) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, string(s))
		}
	}
	return out
}

// uniq drops empty and repeated items, keeping first appearances in order.
func uniq(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// capList joins up to listCap items and counts the rest.
func capList(items []string) string {
	if len(items) <= listCap {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:listCap], ", ") + fmt.Sprintf(" and %d more", len(items)-listCap)
}

func atoi(s looseString) int {
	n, err := strconv.Atoi(string(s))
	if err != nil {
		return 0
	}
	return n
}
