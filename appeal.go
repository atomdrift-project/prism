package main

// Appeals: asking for a second look at a hostile verdict.
//
// A reader who believes a hostile verdict is wrong can say so from the result
// page: Appeal, in the actions menu, asks whether to report the sample as a
// false positive, and a yes files an appeal with Beamline (POST /v1/appeal), which
// queues the bytes for priority human/LLM review. Beamline authenticates the
// caller, so prism presents its own bearer token, found where every client of
// ours keeps one (~/.tok/beamline) unless configured otherwise; without one the
// route answers 503 and the page never offers the question.
//
// The route is gated like refresh: a CSRF token bound to the "appeal" action
// and a global token bucket. Beamline also rate-limits each caller, and its 429
// is passed through so the browser can say "try again shortly".

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
)

// appealTimeout bounds one Beamline appeal call. Beamline gives each worker
// 12 seconds (APPEAL_TIMEOUT_MS) and moves to the next when one hangs, so this
// allows a hung worker and a healthy one after it; shorter, and one hung
// worker fails every report until Beamline's breaker opens. An appeal that
// lands after this gave up is still filed, and a retry answers "queued".
const appealTimeout = 30 * time.Second

// appealLimiter caps aggregate appeal pressure at 1/sec sustained with a burst
// of 5, under Beamline's own per-caller limit of 2/sec.
var appealLimiter = newTokenBucket(1.0, 5)

// beamlineToken is the bearer token prism presents to Beamline: an internal
// team's, minted in dash, so Beamline believes the Atomdrift-Origin of its
// uploads and admits its appeals. Empty disables appeals, and files uploads as
// api's rather than the website's. It is never logged.
var beamlineToken string

// errAppealRateLimited reports that Beamline refused an appeal with 429.
var errAppealRateLimited = errors.New("beamline rate-limited the appeal")

// appealReply is Beamline's answer to POST /v1/appeal. Status is one of queued,
// upheld, cleared, unanalyzed, or unavailable; Cause explains unavailable.
// Worker is the postdoc host that answered, from X-Beamline-Worker; empty when
// none did (Beamline found every worker unreachable).
type appealReply struct {
	Status string `json:"status"`
	Cause  string `json:"cause"`
	Worker string `json:"-"`
}

// loadBeamlineToken resolves the Beamline bearer token: the file at path
// (--beamline-token-file, which systemd fills from a credential), else
// BEAMLINE_TOKEN, else ~/.tok/beamline, where every client of ours keeps its
// token and the Bastille deploy installs prism's. A token file's first
// non-empty line is the token, as hopper's clients read theirs. It logs where
// the token came from, or that appeals are off and where it looked.
func loadBeamlineToken(path string) string {
	if path != "" {
		token, err := hopper.ReadTokenFile(path)
		if err == nil {
			logger.Info("false-positive appeals enabled", "token_source", "--beamline-token-file")
			return token
		}
		logger.Warn("no token in --beamline-token-file; trying BEAMLINE_TOKEN and ~/.tok/beamline", "path", path, "error", err)
	}
	if token := strings.TrimSpace(os.Getenv("BEAMLINE_TOKEN")); token != "" {
		logger.Info("false-positive appeals enabled", "token_source", "BEAMLINE_TOKEN")
		return token
	}
	if home, err := os.UserHomeDir(); err == nil {
		if token, err := hopper.ReadTokenFile(filepath.Join(home, ".tok", "beamline")); err == nil {
			logger.Info("false-positive appeals enabled", "token_source", "~/.tok/beamline")
			return token
		}
	}
	logger.Warn("false-positive appeals disabled: no Beamline token",
		"looked_in", "--beamline-token-file, $BEAMLINE_TOKEN, ~/.tok/beamline")
	return ""
}

// requestAppeal files an appeal of sha's verdict with Beamline on behalf of
// the visitor at ip and returns its answer. The address is how the operators
// answering appeals tell one visitor from another (our token appeals for all
// of them); one that does not parse is left out rather than sent. A Beamline
// 429 is reported as errAppealRateLimited.
func requestAppeal(ctx context.Context, sha, ip string) (appealReply, error) {
	// beamlineAnalyzeURL normalizes the configured base; swap its path and
	// query for the appeal endpoint's.
	u, err := url.Parse(beamlineAnalyzeURL())
	if err != nil || u.Host == "" {
		return appealReply{}, errors.New("beamline API URL is invalid")
	}
	u.Path = strings.TrimSuffix(u.Path, "/v1/analyze") + "/v1/appeal"
	query := url.Values{"sha256": {sha}}
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" {
		query.Set("ip", addr.Unmap().String())
	}
	u.RawQuery = query.Encode()

	reqCtx, cancel := context.WithTimeout(ctx, appealTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, u.String(), http.NoBody)
	if err != nil {
		return appealReply{}, fmt.Errorf("build beamline appeal request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+beamlineToken)
	req.Header.Set("Accept", "application/json")

	start := time.Now()
	resp, err := beamlineClient.Do(req)
	if err != nil {
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, fmt.Errorf("beamline appeal request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, fmt.Errorf("read beamline appeal response: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, errAppealRateLimited
	default:
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, fmt.Errorf("beamline appeal status %d (worker %q): %s",
			resp.StatusCode, resp.Header.Get("X-Beamline-Worker"), strings.TrimSpace(string(body)))
	}

	reply := appealReply{Worker: resp.Header.Get("X-Beamline-Worker")}
	if err := json.Unmarshal(body, &reply); err != nil {
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, fmt.Errorf("decode beamline appeal response: %w", err)
	}
	switch reply.Status {
	case "queued", "upheld", "cleared", "unanalyzed", "unavailable":
	default:
		recordDep(ctx, "beamline-api", "appeal", "error", start)
		return appealReply{}, fmt.Errorf("beamline appeal returned unknown status %q", reply.Status)
	}
	recordDep(ctx, "beamline-api", "appeal", "ok", start)
	return reply, nil
}

// handleAppeal files a reader's false-positive report for a sample with
// Beamline, gated by a CSRF token for the "appeal" action and a global rate
// limit, and relays Beamline's status to the browser as {"status": S}.
func handleAppeal(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	reqLogger := logger.With("sha256", sha, "client_ip", clientIP(r), "action", "appeal")

	if !validSHA256(sha) {
		writeJSONError(w, http.StatusBadRequest, "invalid_sha", "invalid SHA256")
		return
	}
	if beamlineToken == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "appeal_unavailable", "false-positive reports are not enabled")
		return
	}
	// The legitimate body is `csrf_token=<~70 bytes>`, as for refresh.
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_form", "malformed request")
		return
	}
	if !csrfValid(r, "appeal", r.FormValue("csrf_token")) {
		writeJSONError(w, http.StatusForbidden, "bad_csrf", "CSRF token missing or expired; reload the page and try again")
		return
	}
	if !appealLimiter.Allow() {
		reqLogger.Warn("appeal rate-limited")
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "too many reports; wait a moment")
		return
	}
	reply, err := requestAppeal(r.Context(), sha, clientIP(r))
	if errors.Is(err, errAppealRateLimited) {
		reqLogger.Warn("appeal rate-limited by beamline")
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "too many reports; wait a moment")
		return
	}
	if err != nil {
		reqLogger.Error("appeal: beamline request failed", "error", err)
		writeJSONError(w, http.StatusBadGateway, "appeal_failed", "failed to file the report")
		return
	}
	if reply.Status == "unavailable" {
		reqLogger.Warn("appeal unavailable", "cause", reply.Cause, "worker", reply.Worker)
	} else {
		reqLogger.Info("appeal answered", "status", reply.Status, "worker", reply.Worker)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": reply.Status}) //nolint:errcheck,errchkjson // map[string]string is JSON-safe
}
