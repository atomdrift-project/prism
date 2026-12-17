package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	cases := []struct {
		in   string
		want slog.Level
		ok   bool
	}{
		{"debug", slog.LevelDebug, true},
		{"DEBUG", slog.LevelDebug, true},
		{" info ", slog.LevelInfo, true},
		{"warn", slog.LevelWarn, true},
		{"warning", slog.LevelWarn, true},
		{"error", slog.LevelError, true},
		{"", slog.LevelInfo, false},
		{"trace", slog.LevelInfo, false},
	}
	for _, tc := range cases {
		got, ok := parseLogLevel(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseLogLevel(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRequestLoggerConciseOneLiner(t *testing.T) {
	var buf bytes.Buffer
	prev := logger
	logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	t.Cleanup(func() { logger = prev })

	h := requestLogger(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte("hello")); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "https://sha256.is/abc?x=1", http.NoBody)
	req.RemoteAddr = "203.0.113.5:12345"
	req.Header.Set("Referer", "https://example.com/secret-ref")
	req.Header.Set("User-Agent", "Mozilla/5.0 SuperVerboseAgent")
	h.ServeHTTP(httptest.NewRecorder(), req)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 log line, got %d:\n%s", len(lines), buf.String())
	}
	line := lines[0]
	for _, want := range []string{
		"level=INFO",
		"msg=http",
		"method=GET",
		"host=sha256.is",
		`path="/abc?x=1"`,
		"status=201",
		"ms=",
		"bytes=5",
		"ip=203.0.113.5",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("request log line missing %q:\n%s", want, line)
		}
	}
	for _, unwanted := range []string{"referer=", "user_agent=", "proto=", "bytes_in="} {
		if strings.Contains(line, unwanted) {
			t.Errorf("request log line unexpectedly contains %q:\n%s", unwanted, line)
		}
	}
}

func TestRequestLoggerSuppressesNoisyPathsAtInfo(t *testing.T) {
	var buf bytes.Buffer
	prev := logger
	logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	t.Cleanup(func() { logger = prev })

	h := requestLogger(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/_/health", "/_/metrik", "/static/app.js", "/favicon.ico"} {
		req := httptest.NewRequest(http.MethodGet, "https://sha256.is"+path, http.NoBody)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected noisy paths to log at Debug only, got:\n%s", buf.String())
	}
}
