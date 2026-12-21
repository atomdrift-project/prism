package main

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

// rowValues maps each row that has a value to it.
func rowValues(rows []ProvenanceRow) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		if r.Value != "" {
			out[r.Label] = r.Value
		}
	}
	return out
}

func TestReadFeedFacts(t *testing.T) {
	t.Parallel()
	// The payload record as URLhaus served it for a sample on smaug.
	urlhausPayload := `{"query_status":"ok","sha256_hash":"143748c0fac50e77863f44814775d9df326961354f029b0f4ce31570df37369e",
		"file_type":"zip","file_size":"1394813","signature":null,"firstseen":"2026-12-20 07:56:44","lastseen":null,"url_count":"1",
		"urls":[{"url_id":"4243044","url":"https:\/\/raw.githubusercontent.com\/WHAZAZA\/x.zip","url_status":"online",
		"urlhaus_reference":"https:\/\/urlhaus.abuse.ch\/url\/4243044\/","filename":"x.zip","firstseen":"2026-12-20","lastseen":null}]}`
	urlhausURL := `{"query_status":"ok","url_status":"offline","host":"tiacreation.club","date_added":"2026-12-21 01:44:02 UTC",
		"threat":"malware_download","blacklists":{"spamhaus_dbl":"not listed","surbl":"listed"},"reporter":"abuse_ch",
		"larted":"true","takedown_time_seconds":7260,"tags":["php","redirect"]}`
	// The search hit and summary tria.ge served for a sample on smaug, with
	// an overview in the shape of /overview.json.
	triage := `{"search":{"id":"260823-x16shaba84","kind":"file","filename":"FBjj","submitted":"2026-08-23T19:20:14Z"},
		"summary":{"sample":"260823-x16shaba84","target":"FBjj","score":10,
			"tasks":{"260823-x16shaba84-static1":{"kind":"static","tags":["trojan","backdoor","family:cobaltstrike"],"score":10}}}}`
	triageOverview := strings.TrimSuffix(triage, "}") + `,"overview":{"analysis":{"score":10,"family":["cobaltstrike"],"tags":["family:cobaltstrike","backdoor"]},
		"signatures":[{"name":"Detects Cobaltstrike","score":10},{"name":"Suspicious use of SetWindowsHookEx","score":3},{"name":"Cobaltstrike beacon","score":"10"}],
		"extracted":[{"config":{"family":"cobaltstrike","botnet":"100000","c2":["192.0.2.7:443","192.0.2.7:443","198.51.100.2:80"]}}]}}`
	bazaar := `{"sha256_hash":"aa","file_name":"Invoice_0193.exe","file_type":"exe","reporter":"abuse_ch","origin_country":"NL",
		"signature":"AgentTesla","first_seen":"2026-12-19 10:00:00","last_seen":null,"tags":["AgentTesla","exe"],
		"delivery_method":"email_attachment","intelligence":{"clamav":["SecuriteInfo.com.Trojan.X"],"downloads":"41","uploads":"1","mail":null},
		"yara_rules":[{"rule_name":"AgentTesla_v3","author":"x"}],
		"vendor_intel":{"Triage":{"malware_family":"agenttesla","score":"10"},"ANY.RUN":[{"verdict":"Malicious activity"}],"ReversingLabs":{"threat_name":"Win32.Trojan.AgentTesla"},"Spamhaus_HBL":[{"detection":"not_listed_nothing"}],"Empty":{}}}`

	for _, tc := range []struct {
		name, format, raw, title string
		want                     map[string]string
	}{
		{"urlhaus payload only", "urlhaus.payload.v1", urlhausPayload, "URLhaus", map[string]string{
			"File type": "zip", "URL status": "online", "Distribution URLs": "1 (1 online)", "Payload first seen": "2026-12-20 07:56:44",
		}},
		{"urlhaus with URL record", "urlhaus.v2", `{"payload":` + urlhausPayload + `,"url":` + urlhausURL + `}`, "URLhaus", map[string]string{
			"Threat": "malware_download", "Tags": "php, redirect", "Host": "tiacreation.club", "URL status": "offline",
			"Blocklists": "surbl: listed", "Taken down after": "2h1m0s", "Reporter": "abuse_ch",
		}},
		{"bazaar get_info", "bazaar.v1", bazaar, "MalwareBazaar", map[string]string{
			"Signature": "AgentTesla", "Submitted as": "Invoice_0193.exe", "Delivery": "email attachment", "YARA": "AgentTesla_v3",
			"Vendor verdicts": "ANY.RUN: Malicious activity, ReversingLabs: Win32.Trojan.AgentTesla, Spamhaus_HBL: not_listed_nothing, Triage: agenttesla",
			"Downloads":       "41", "Origin country": "NL",
		}},
		{"triage summary only", "triage.v1", triage, "tria.ge", map[string]string{
			"Score": "10/10", "Family": "cobaltstrike", "Tags": "trojan, backdoor", "Submitted as": "FBjj",
		}},
		{"triage with overview", "triage.v1", triageOverview, "tria.ge", map[string]string{
			"Family": "cobaltstrike", "C2": "192.0.2.7:443, 198.51.100.2:80", "Botnet": "100000",
			"Signatures": "Detects Cobaltstrike, Cobaltstrike beacon, Suspicious use of SetWindowsHookEx",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			facts := readFeedFacts(tc.format, json.RawMessage(tc.raw))
			if facts.Title != tc.title {
				t.Fatalf("title = %q, want %q", facts.Title, tc.title)
			}
			got := rowValues(facts.Rows)
			for label, want := range tc.want {
				if got[label] != want {
					t.Errorf("%s = %q, want %q", label, got[label], want)
				}
			}
		})
	}

	for _, tc := range []struct{ format, raw string }{
		{"npm.packument", `{"name":"x"}`},
		{"bazaar.v1", ``},
		{"bazaar.v1", `not json`},
		{"urlhaus.v2", `[]`},
	} {
		if facts := readFeedFacts(tc.format, json.RawMessage(tc.raw)); len(rowValues(facts.Rows)) != 0 {
			t.Errorf("%s %q gave rows %v", tc.format, tc.raw, facts.Rows)
		}
	}
}

// A field of an unexpected type costs that field, not the record.
func TestReadFeedFactsToleratesTypes(t *testing.T) {
	t.Parallel()
	got := rowValues(readFeedFacts("bazaar.v1", json.RawMessage(`{"signature":"X","tags":null,"intelligence":{"downloads":12},"yara_rules":null}`)).Rows)
	if got["Signature"] != "X" || got["Downloads"] != "12" {
		t.Errorf("rows = %v", got)
	}
}

func TestCapList(t *testing.T) {
	t.Parallel()
	items := strings.Split("a b c d e f g h i j", " ")
	if got := capList(items); got != "a, b, c, d, e, f, g, h and 2 more" {
		t.Errorf("capList = %q", got)
	}
	if got := capList(items[:2]); got != "a, b" {
		t.Errorf("capList = %q", got)
	}
}

// A sample a claim from elsewhere asked forager for keeps the corpus's record
// as its registry record; the facts come from there, the "Via" link from the
// claim. One its corpus's own listing found keeps that record as its feed.
func TestCorpusFactsFromEitherSlot(t *testing.T) {
	const triage = `{"format":"triage.v1","url":"https://tria.ge/260729-abcdefghij",` +
		`"raw":{"summary":{"score":10,"target":"payload.exe"},"overview":{"analysis":{"family":["asyncrat"]}}}}`
	cited := storedResultFromSample(&store.Sample{Provenance: []byte(`{"feed":{"format":"hopper.sighting.v1",` +
		`"url":"https://www.virustotal.com/gui/file/x","raw":{"source":"safedep"}},"registry":` + triage + `}`)}, "payload.exe", nil)
	listed := storedResultFromSample(&store.Sample{Provenance: []byte(`{"feed":` + triage + `}`)}, "payload.exe", nil)
	for name, res := range map[string]storedResult{"cited": cited, "listed": listed} {
		if res.FeedFacts.Title != "tria.ge" || !strings.Contains(strings.Join(slices.Collect(maps.Values(rowValues(res.FeedFacts.Rows))), " "), "asyncrat") {
			t.Errorf("%s: facts = %+v", name, res.FeedFacts)
		}
	}
	if cited.FeedURL != "https://www.virustotal.com/gui/file/x" {
		t.Errorf("cited: via = %q, want the claim's", cited.FeedURL)
	}
}
