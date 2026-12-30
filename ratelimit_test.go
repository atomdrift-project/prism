package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimiterBurstThenShed(t *testing.T) {
	// 5 requests per minute: burst of 5, then ~1 every 12s.
	rl := newRateLimiter(5, time.Minute)
	now := time.Unix(1_700_000_000, 0)

	// The burst is admitted.
	for i := range 5 {
		if ok, _ := rl.allow("1.2.3.4", now); !ok {
			t.Fatalf("request %d within burst should be allowed", i+1)
		}
	}
	// The 6th, with no time elapsed, is shed with a positive Retry-After.
	ok, retry := rl.allow("1.2.3.4", now)
	if ok {
		t.Fatal("request beyond burst should be shed")
	}
	if retry <= 0 {
		t.Fatalf("shed request must report a positive Retry-After, got %v", retry)
	}

	// A different client has its own bucket and is unaffected.
	if ok, _ := rl.allow("5.6.7.8", now); !ok {
		t.Fatal("a distinct client IP must not share another's bucket")
	}

	// After one refill interval (window/limit = 12s) a token is back.
	if ok, _ := rl.allow("1.2.3.4", now.Add(12*time.Second)); !ok {
		t.Fatal("a token should replenish after the refill interval")
	}
}

func TestRateLimiterDisabled(t *testing.T) {
	if rl := newRateLimiter(0, time.Minute); rl != nil {
		t.Error("non-positive limit must disable limiting (nil)")
	}
	if rl := newRateLimiter(10, 0); rl != nil {
		t.Error("non-positive window must disable limiting (nil)")
	}
}

func TestRateLimiterMiddleware(t *testing.T) {
	rl := newRateLimiter(1, time.Minute)
	var served int
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served++
		w.WriteHeader(http.StatusOK)
	}))

	call := func(path string) int {
		r := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		r.Header.Set("Cf-Connecting-Ip", "9.9.9.9")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	if got := call("/file/abc"); got != http.StatusOK {
		t.Fatalf("first request: got %d, want 200", got)
	}
	if got := call("/file/abc"); got != http.StatusTooManyRequests {
		t.Fatalf("second request over limit: got %d, want 429", got)
	}
	// Exempt paths bypass the limiter even when the bucket is empty.
	if got := call("/static/app.css"); got != http.StatusOK {
		t.Fatalf("exempt path should never be limited: got %d, want 200", got)
	}
	if got := call("/_/health"); got != http.StatusOK {
		t.Fatalf("health check should never be limited: got %d, want 200", got)
	}
	if got := call("/favicon.ico"); got != http.StatusOK {
		t.Fatalf("favicon is a static asset and must not count: got %d, want 200", got)
	}
	if got := call("/_/stats"); got != http.StatusOK {
		t.Fatalf("masthead stats poll is page chrome and must not count: got %d, want 200", got)
	}
	if got := call("/file/abc/members"); got != http.StatusOK {
		t.Fatalf("members hydration must not count: got %d, want 200", got)
	}
}

func TestRateLimiterIgnoresPageChrome(t *testing.T) {
	// Default production budget: 10 document requests per 10 minutes.
	// A realistic three-page browse (feed + two archive samples) used to
	// trip the challenge because favicon, stats, members, and RUM each
	// drew from the same burst as the HTML.
	rl := newRateLimiter(10, 10*time.Minute)
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	call := func(method, path, accept string) int {
		r := httptest.NewRequest(method, path, http.NoBody)
		r.Header.Set("Cf-Connecting-Ip", "8.8.8.8")
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	pageLoad := func(htmlPath, sha string) {
		t.Helper()
		if got := call(http.MethodGet, htmlPath, "text/html"); got != http.StatusOK {
			t.Fatalf("%s: got %d, want 200", htmlPath, got)
		}
		if got := call(http.MethodGet, "/favicon.ico", "image/*"); got != http.StatusOK {
			t.Fatalf("favicon during %s: got %d, want 200", htmlPath, got)
		}
		if strings.HasPrefix(htmlPath, "/file/") {
			if got := call(http.MethodGet, "/file/"+sha+"/members", "application/json"); got != http.StatusOK {
				t.Fatalf("members during %s: got %d, want 200", htmlPath, got)
			}
			if got := call(http.MethodPost, "/file/"+sha+"/rum", "application/json"); got != http.StatusOK {
				t.Fatalf("rum during %s: got %d, want 200", htmlPath, got)
			}
		} else if got := call(http.MethodGet, "/_/stats", "application/json"); got != http.StatusOK {
			t.Fatalf("stats during %s: got %d, want 200", htmlPath, got)
		}
	}

	pageLoad("/", "")
	pageLoad("/file/aaa", "aaa")
	pageLoad("/file/bbb", "bbb")

	// The next HTML navigation is the 4th document request and must still
	// pass; chrome from the three loads must not have spent the burst.
	if got := call(http.MethodGet, "/file/ccc", "text/html"); got != http.StatusOK {
		t.Fatalf("4th page view after chrome-heavy loads: got %d, want 200", got)
	}
}

func TestRateLimiterNilPassThrough(t *testing.T) {
	var rl *rateLimiter // disabled
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for range 100 {
		r := httptest.NewRequest(http.MethodGet, "/file/abc", http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("nil limiter must pass through every request, got %d", w.Code)
		}
	}
}

func browserRequest(ip string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/file/abc", http.NoBody)
	r.Header.Set("Cf-Connecting-Ip", ip)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	return r
}

func TestBotReasonDetection(t *testing.T) {
	const (
		chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		safariUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
		browserA = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	)
	tests := []struct {
		name   string
		ua     string
		accept string
		mode   string
		lang   string
		want   string
	}{
		{"chrome navigation", chromeUA, browserA, "navigate", "en-US,en;q=0.9", ""},
		{"safari navigation", safariUA, browserA, "navigate", "en-GB", ""},
		{"empty ua", "", browserA, "navigate", "en-US", "ua"},
		{"curl ua", "curl/8.10.1", "*/*", "", "", "ua"},
		{"playwright ua", "Mozilla/5.0 Playwright/1.50", browserA, "navigate", "en-US", "ua"},
		{"spoofed chrome with wildcard accept", chromeUA, "*/*", "navigate", "en-US", "accept"},
		{"spoofed chrome with bare text/html", chromeUA, "text/html", "navigate", "en-US", "accept"},
		{"spoofed chrome with json accept", chromeUA, "application/json", "navigate", "en-US", "accept"},
		{"spoofed chrome missing fetch metadata", chromeUA, browserA, "", "en-US", "fetch_meta"},
		{"spoofed chrome missing accept-language", chromeUA, browserA, "navigate", "", "lang"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/file/abc", http.NoBody)
			if tt.ua != "" {
				r.Header.Set("User-Agent", tt.ua)
			}
			if tt.accept != "" {
				r.Header.Set("Accept", tt.accept)
			}
			if tt.mode != "" {
				r.Header.Set("Sec-Fetch-Mode", tt.mode)
			}
			if tt.lang != "" {
				r.Header.Set("Accept-Language", tt.lang)
			}
			if got := botReason(r); got != tt.want {
				t.Errorf("botReason() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTabFetchUsesBrowserRateLimits(t *testing.T) {
	const page = "/file/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		path, site, agent, want string
	}{
		{page + "/view", "same-origin", "Mozilla/5.0 Chrome/140.0.0.0", ""},
		{page + "/view", "cross-site", "Mozilla/5.0 Chrome/140.0.0.0", "accept"},
		{page + "/view", "same-origin", "testbot", "ua"},
		{page + "/download", "same-origin", "Mozilla/5.0 Chrome/140.0.0.0", "accept"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, http.NoBody)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Accept-Language", "en-US")
		r.Header.Set("Sec-Fetch-Site", tc.site)
		r.Header.Set("Sec-Fetch-Mode", "same-origin")
		r.Header.Set("Sec-Fetch-Dest", "empty")
		r.Header.Set("User-Agent", tc.agent)
		if got := botReason(r); got != tc.want {
			t.Errorf("%s (%s, %s): got %q, want %q", tc.path, tc.site, tc.agent, got, tc.want)
		}
		if botControlExempt(r) || rateLimitExempt(tc.path) {
			t.Errorf("%s must still count toward the request limits", tc.path)
		}
	}
}

func TestBotTarpitSlowsWithoutKilling(t *testing.T) {
	rl := newRateLimiter(20, time.Minute)
	const delay = 40 * time.Millisecond
	rl.configureBotControl(delay, 2, 8, 0)
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Genuine browser navigation is not delayed.
	start := time.Now()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, browserRequest("1.1.1.1"))
	if w.Code != http.StatusOK {
		t.Fatalf("browser status = %d, want 200", w.Code)
	}
	if elapsed := time.Since(start); elapsed >= delay {
		t.Errorf("browser was delayed by %v (delay=%v)", elapsed, delay)
	}

	// Spoofed Chrome with non-browser Accept is slowed down but still gets 200.
	botReq := browserRequest("2.2.2.2")
	botReq.Header.Set("Accept", "*/*")
	start = time.Now()
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, botReq)
	if bw.Code != http.StatusOK {
		t.Fatalf("bot status = %d, want 200 (slowed, not killed)", bw.Code)
	}
	if elapsed := time.Since(start); elapsed < delay {
		t.Errorf("bot returned in %v, want >= %v", elapsed, delay)
	}

	// A visitor with a valid pass cookie bypasses the tarpit even without browser headers.
	pw := httptest.NewRecorder()
	issuePass(pw, reqWithIP("/x", "3.3.3.3"))
	passReq := reqWithIP("/file/abc", "3.3.3.3")
	passReq.AddCookie(pw.Result().Cookies()[0])
	start = time.Now()
	prw := httptest.NewRecorder()
	h.ServeHTTP(prw, passReq)
	if prw.Code != http.StatusOK {
		t.Fatalf("pass-cookie status = %d, want 200", prw.Code)
	}
	if elapsed := time.Since(start); elapsed >= delay {
		t.Errorf("pass-cookie visitor was delayed by %v", elapsed)
	}
}

func TestBotTarpitAbortsOnClientCancel(t *testing.T) {
	rl := newRateLimiter(20, time.Minute)
	rl.configureBotControl(time.Second, 2, 8, 0)
	var called atomic.Bool
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Store(true)
		w.WriteHeader(http.StatusOK)
	}))

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/file/abc", http.NoBody)
	r.Header.Set("Cf-Connecting-Ip", "4.4.4.4")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != statusClientClosedRequest {
		t.Errorf("canceled bot status = %d, want %d", w.Code, statusClientClosedRequest)
	}
	if called.Load() {
		t.Error("downstream handler must not run after client canceled during bot delay")
	}
	if got := rl.botWaiting.Load(); got != 0 {
		t.Errorf("botWaiting = %d after cancel, want 0", got)
	}
}

func TestBotTarpitConcurrencyAndQueueCap(t *testing.T) {
	rl := newRateLimiter(100, time.Minute)
	// Concurrency 1, max 1 waiting: 1st enters handler, 2nd waits for slot,
	// 3rd overflows wait queue and gets 429 immediately.
	rl.configureBotControl(0, 1, 1, 0)

	entered := make(chan struct{})
	release := make(chan struct{})
	var inFlight, maxInFlight atomic.Int32
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	// 1st bot grabs the sole execution slot.
	wg.Go(func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, reqWithIP("/file/a", "10.0.0.1"))
		if w.Code != http.StatusOK {
			t.Errorf("bot 1 status = %d, want 200", w.Code)
		}
	})
	<-entered

	// 2nd bot fills the 1-deep wait queue.
	wg.Go(func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, reqWithIP("/file/b", "10.0.0.2"))
		if w.Code != http.StatusOK {
			t.Errorf("bot 2 status = %d, want 200", w.Code)
		}
	})
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if rl.botWaiting.Load() == 1 {
			break
		}
	}

	// 3rd bot hits the wait-queue cap and is shed immediately with 429.
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, reqWithIP("/file/c", "10.0.0.3"))
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("bot 3 overflow status = %d, want 429", w3.Code)
	}
	if w3.Header().Get("Retry-After") == "" {
		t.Error("queue-overflow 429 must include Retry-After")
	}

	close(release)
	wg.Wait()
	if got := maxInFlight.Load(); got != 1 {
		t.Errorf("max concurrent bots = %d, want 1", got)
	}
	if got := rl.botWaiting.Load(); got != 0 {
		t.Errorf("botWaiting after drain = %d, want 0", got)
	}
}

func TestAnonGlobalLimitsDistributedFlood(t *testing.T) {
	rl := newRateLimiter(20, time.Minute)
	// Aggregate unverified-browser limit: 1 rps (burst 2).
	rl.configureBotControl(0, 0, 0, 1.0)
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// First 2 distinct IPs consume the aggregate burst.
	for i := range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, browserRequest("192.0.2."+strconv.Itoa(i+1)))
		if w.Code != http.StatusOK {
			t.Fatalf("burst request %d: got %d, want 200", i+1, w.Code)
		}
	}

	// 3rd distinct IP is shed with the solvable HTML challenge page.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, browserRequest("192.0.2.99"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over aggregate limit: got %d, want 429", w.Code)
	}
	if !strings.Contains(w.Body.String(), "/_/challenge") {
		t.Error("over-limit browser should get the solvable challenge page")
	}

	// A human with a valid pass cookie still browses unthrottled during the flood.
	pw := httptest.NewRecorder()
	issuePass(pw, reqWithIP("/x", "192.0.2.200"))
	r := browserRequest("192.0.2.200")
	r.AddCookie(pw.Result().Cookies()[0])
	hw := httptest.NewRecorder()
	h.ServeHTTP(hw, r)
	if hw.Code != http.StatusOK {
		t.Fatalf("verified human during flood: got %d, want 200", hw.Code)
	}
}

func TestBotControlExemptRoutes(t *testing.T) {
	rl := newRateLimiter(100, time.Minute)
	const delay = 40 * time.Millisecond
	rl.configureBotControl(delay, 2, 8, 0)
	h := rl.limit(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	sha := strings.Repeat("a", 64)
	tests := []struct {
		name      string
		path      string
		accept    string
		ua        string
		wantDelay bool
	}{
		{"homepage uptime monitor", "/", "*/*", "UptimeRobot/2.0", false},
		{"malware atom feed", "/malware.atom", "application/atom+xml", "newsboat/2.36", false},
		{"fallout atom feed", "/fallout.atom", "*/*", "Feedly/1.0", false},
		{"v2 atom feed", "/v2/malware.atom", "*/*", "curl/8.10.1", false},
		{"legacy atom feed", "/feed.atom", "*/*", "curl/8.10.1", false},
		{"robots.txt", "/robots.txt", "*/*", "SemrushBot/7", false},
		{"sha.json API", "/" + sha + ".json", "application/json", "curl/8.10.1", false},
		{"file sha.json API", "/file/" + sha + ".json", "*/*", "curl/8.10.1", false},
		{"content-negotiated sha JSON API", "/" + sha, "application/json", "curl/8.10.1", false},
		{"content-negotiated sha curl default", "/" + sha, "*/*", "curl/8.10.1", false},
		{"sha HTML page scraped by bot", "/" + sha, "text/html", "Mozilla/5.0 Chrome/140.0.0.0", true},
		{"sha download scraped by bot", "/" + sha + ".dl", "*/*", "curl/8.10.1", true},
		{"firehose HTML scraped by bot", "/firehose", "text/html", "Mozilla/5.0 Chrome/140.0.0.0", true},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := reqWithIP(tt.path, "198.51.100."+strconv.Itoa(i+1))
			r.Header.Set("Accept", tt.accept)
			r.Header.Set("User-Agent", tt.ua)
			start := time.Now()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			elapsed := time.Since(start)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if tt.wantDelay && elapsed < delay {
				t.Errorf("expected bot delay >= %v, got %v", delay, elapsed)
			}
			if !tt.wantDelay && elapsed >= delay {
				t.Errorf("exempt route was delayed by %v (delay=%v)", elapsed, delay)
			}
		})
	}
}
