package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

type hashEvidence struct {
	Reference *hashReference `json:"reference,omitempty"`
	Source    string         `json:"source,omitempty"`
	Claim     string         `json:"claim,omitempty"`
	Basis     string         `json:"basis,omitempty"`
	Note      string         `json:"note,omitempty"`
}

type hashReference struct {
	Dataset    string         `json:"dataset"`
	Release    string         `json:"release"`
	Identities []hashIdentity `json:"identities"`
	Truncated  bool           `json:"truncated,omitempty"`
}

type hashIdentity struct {
	Size            *int64 `json:"size_bytes,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	Product         string `json:"product,omitempty"`
	ProductVersion  string `json:"product_version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	OperatingSystem string `json:"operating_system,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	ApplicationType string `json:"application_type,omitempty"`
}

//nolint:govet // fieldalignment: embedded LookupRecord must stay first for embeddedstructfieldcheck
type hashReferenceReply struct {
	hopper.LookupRecord

	VerdictSource     string         `json:"verdict_source"`
	Severity          string         `json:"severity"`
	Evidence          []hashEvidence `json:"evidence"`
	EvidenceTruncated bool           `json:"evidence_truncated"`
}

func hopperReferenceJSON(ctx context.Context, path string, result any) error {
	if hopperClient == nil || hopperAPIAddr == "" {
		return hopper.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	endpoint, query, _ := strings.Cut(path, "?")
	requestURL := backendURL(hopperAPIAddr, endpoint)
	if query != "" {
		requestURL += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, http.NoBody)
	if err != nil {
		return err
	}
	authorizeHopper(req)
	resp, err := hopperClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort
	if resp.StatusCode == http.StatusNotFound {
		return hopper.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hopper answered %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(result)
}

func hashReferenceLookup(ctx context.Context, sha string) (*hashReferenceReply, error) {
	var reply hashReferenceReply
	if err := hopperReferenceJSON(ctx, "/v1/lookup?sha256="+sha, &reply); err != nil {
		return nil, err
	}
	if reply.SHA256 == nil || *reply.SHA256 != sha {
		return nil, hopper.ErrNotFound
	}
	for i, evidence := range reply.Evidence {
		if ref := evidence.Reference; ref != nil {
			if len(ref.Identities) > 1 {
				ref.Identities = ref.Identities[:1]
				ref.Truncated = true
			}
		} else if evidence.Source != "clamav-db" {
			reply.Evidence[i] = hashEvidence{Claim: evidence.Claim, Basis: evidence.Basis}
		}
	}
	return &reply, nil
}

func (reply *hashReferenceReply) catalogVerdict() bool {
	return reply.State == "reference" && reply.Severity == "benign" && reply.VerdictSource != "" &&
		reply.FiresAt == nil && reply.EngineVersion == nil && reply.Reviewed == nil && !weakSighting(&reply.LookupRecord)
}

func (reply *hashReferenceReply) addEvidence(answer *lookupAnswer, useCatalogVerdict bool) {
	answer.Evidence = reply.Evidence
	answer.EvidenceTruncated = reply.EvidenceTruncated
	if useCatalogVerdict && answer.Status == "unanalyzed" && reply.catalogVerdict() {
		answer.Status, answer.Severity, answer.VerdictSource = "analyzed", reply.Severity, reply.VerdictSource
	}
}

func (e hashEvidence) Label() string {
	switch e.Source {
	case "nsrl":
		return "NSRL"
	case "openbsd":
		return "OpenBSD"
	case "clamav-db":
		return "ClamAV"
	case "":
		return "Threat intelligence"
	default:
		return e.Source
	}
}

func serveHashReference(w http.ResponseWriter, r *http.Request, sha string) bool {
	details, err := hashReferenceLookup(r.Context(), sha)
	if err != nil || len(details.Evidence) == 0 {
		return false
	}
	answer := answerAtPolicy(sha, &details.LookupRecord, nil, store.Opinion{}, fprSelection{})
	details.addEvidence(&answer, true)
	message := "Sighting evidence"
	for _, evidence := range answer.Evidence {
		if evidence.Reference != nil {
			message = "Catalog match"
			break
		}
	}
	if answer.Severity != "unknown" {
		message += " · " + answer.Severity
	}
	w.Header().Set("Cache-Control", "no-store")
	renderError(w, r, http.StatusOK, errorData{
		Title: "Hash lookup", Message: message, Detail: sha, Evidence: details.Evidence,
	})
	return true
}
