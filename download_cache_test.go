package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestFileDownloadCacheHitMissAndShardLayout(t *testing.T) {
	dir := t.TempDir()
	dc, err := newFileDownloadCache(dir, 1024*1024, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newFileDownloadCache: %v", err)
	}
	defer dc.Close()

	payload := []byte("hello atomdrift download cache")
	sha := sha256Hex(payload)

	var calls atomic.Int32
	loader := func(_ context.Context, dst io.Writer) error {
		calls.Add(1)
		_, err := dst.Write(payload)
		return err
	}

	// Miss populates the cache.
	f, info, err := dc.fetch(context.Background(), sha, loader)
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	got, err := io.ReadAll(f)
	if closeErr := f.Close(); closeErr != nil {
		t.Errorf("close first: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("read first: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("first payload = %q, want %q", got, payload)
	}
	if info.Size() != int64(len(payload)) {
		t.Fatalf("info.Size() = %d, want %d", info.Size(), len(payload))
	}
	if calls.Load() != 1 {
		t.Fatalf("loader calls = %d, want 1", calls.Load())
	}

	// Verify 2-level shard path on disk.
	wantPath := filepath.Join(dir, sha[:2], sha[2:4], sha)
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected sharded file at %s: %v", wantPath, err)
	}

	// Second fetch is a cache hit and does not invoke loader.
	f2, _, err := dc.fetch(context.Background(), sha, loader)
	if err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	got2, err := io.ReadAll(f2)
	if closeErr := f2.Close(); closeErr != nil {
		t.Errorf("close second: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("read second: %v", err)
	}
	if !bytes.Equal(got2, payload) {
		t.Fatalf("second payload = %q, want %q", got2, payload)
	}
	if calls.Load() != 1 {
		t.Fatalf("loader calls after hit = %d, want 1", calls.Load())
	}
}

func TestFileDownloadCacheRejectsSHAMismatch(t *testing.T) {
	dir := t.TempDir()
	dc, err := newFileDownloadCache(dir, 1024*1024, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newFileDownloadCache: %v", err)
	}
	defer dc.Close()

	wantSHA := sha256Hex([]byte("expected bytes"))
	_, _, err = dc.fetch(context.Background(), wantSHA, func(_ context.Context, dst io.Writer) error {
		_, err := io.WriteString(dst, "corrupted bytes")
		return err
	})
	if err == nil {
		t.Fatal("expected sha256 mismatch error, got nil")
	}
	if dc.has(wantSHA) {
		t.Fatal("corrupted file must not be committed to cache")
	}
	entries, err := os.ReadDir(dc.tmpDir)
	if err != nil {
		t.Fatalf("readdir tmp: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected tmp dir to be empty after mismatch, found %d files", len(entries))
	}
}

func TestFileDownloadCacheSingleflightAndWaiterCancel(t *testing.T) {
	dir := t.TempDir()
	dc, err := newFileDownloadCache(dir, 1024*1024, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newFileDownloadCache: %v", err)
	}
	defer dc.Close()

	payload := []byte("shared singleflight payload")
	sha := sha256Hex(payload)

	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	loader := func(_ context.Context, dst io.Writer) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		_, err := dst.Write(payload)
		return err
	}

	// Start a leader whose own context will be cancelled mid-flight, plus
	// 4 concurrent waiters that stay alive.
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		f, _, err := dc.fetch(leaderCtx, sha, loader)
		if f != nil {
			if closeErr := f.Close(); closeErr != nil {
				t.Errorf("close leader: %v", closeErr)
			}
		}
		leaderDone <- err
	}()

	<-started

	const waiters = 4
	var wg sync.WaitGroup
	errs := make(chan error, waiters)
	for range waiters {
		wg.Go(func() {
			f, _, err := dc.fetch(context.Background(), sha, loader)
			if err != nil {
				errs <- err
				return
			}
			b, err := io.ReadAll(f)
			if closeErr := f.Close(); closeErr != nil {
				errs <- closeErr
				return
			}
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(b, payload) {
				errs <- errors.New("payload mismatch")
			}
		})
	}

	// Cancel the first caller; it must return immediately without aborting the
	// shared download for the other waiters.
	cancelLeader()
	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled leader err = %v, want context.Canceled", err)
	}

	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("waiter failed: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("loader called %d times, want 1 (singleflight)", calls.Load())
	}
}

func TestFileDownloadCacheLRUEvictionAndStaleTmpCleanup(t *testing.T) {
	dir := t.TempDir()
	// Budget: 250 bytes, lowWater: 225 bytes. Three 100-byte blobs exceed budget.
	dc, err := newFileDownloadCache(dir, 250, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newFileDownloadCache: %v", err)
	}
	defer dc.Close()
	dc.touchInterval = 0 // always refresh mtime on open for this test

	put := func(b []byte, age time.Duration) string {
		sha := sha256Hex(b)
		f, _, err := dc.fetch(context.Background(), sha, func(_ context.Context, dst io.Writer) error {
			_, err := dst.Write(b)
			return err
		})
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		ts := time.Now().Add(-age)
		if err := os.Chtimes(dc.blobPath(sha), ts, ts); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
		return sha
	}

	oldBlob := put(bytes.Repeat([]byte("a"), 100), 3*time.Hour)
	midBlob := put(bytes.Repeat([]byte("b"), 100), 2*time.Hour)

	// Touch oldBlob so it becomes newest; midBlob is now the LRU victim.
	f, _, err := dc.open(oldBlob)
	if err != nil || f == nil {
		t.Fatalf("open oldBlob: f=%v err=%v", f, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oldBlob: %v", err)
	}

	// Create a stale .tmp file that sweep should clean up.
	staleTmp := filepath.Join(dc.tmpDir, "orphan.tmp")
	if err := os.WriteFile(staleTmp, []byte("junk"), 0o600); err != nil {
		t.Fatalf("write stale tmp: %v", err)
	}
	staleTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(staleTmp, staleTime, staleTime); err != nil {
		t.Fatalf("chtimes stale tmp: %v", err)
	}

	newBlob := put(bytes.Repeat([]byte("c"), 100), 10*time.Minute)

	// Run sweep synchronously to verify eviction deterministically.
	dc.sweep()

	if dc.has(midBlob) {
		t.Fatalf("expected LRU blob %s to be evicted", midBlob)
	}
	if !dc.has(oldBlob) {
		t.Fatalf("expected recently touched blob %s to survive eviction", oldBlob)
	}
	if !dc.has(newBlob) {
		t.Fatalf("expected newest blob %s to survive eviction", newBlob)
	}
	if _, err := os.Stat(staleTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale tmp file to be removed, stat err = %v", err)
	}
	if got := dc.totalBytes.Load(); got != 200 {
		t.Fatalf("totalBytes = %d, want 200", got)
	}
}

func TestServeFileDownloadCachesAndServesWhenHopperDown(t *testing.T) {
	payload := []byte("cached sample bytes for end-to-end download test")
	sha := sha256Hex(payload)

	var hopperCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/files/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		hopperCalls.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload) //nolint:errcheck // test handler write
	}))
	defer srv.Close()

	dc, err := newFileDownloadCache(t.TempDir(), 10*1024*1024, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newFileDownloadCache: %v", err)
	}
	defer dc.Close()

	// Seed the fido result cache so lookupResult succeeds without postgres.
	oldCache := cache
	oldVerdictCache := verdictCache
	oldDownloadCache := downloadCache
	oldAddr := hopperAPIAddr
	oldClient := hopperClient
	oldStatus := backendStatus
	oldLimiter := downloadRateLimiter
	oldBreaker := apiBreaker
	oldSSOKey := ssoKey

	cache = openNullCache[storedResult]("test result cache")
	verdictCache = openNullCache[string]("test verdict cache")
	downloadCache = dc
	hopperAPIAddr = srv.URL
	hopperClient = srv.Client()
	backendStatus = newBackendAvailabilityMonitor(srv.URL, srv.Client())
	backendStatus.refresh(context.Background())
	downloadRateLimiter = newTokenLimiter(100, 100)
	apiBreaker = &breaker{name: "hopper-api", threshold: 5, cooldown: time.Minute}
	ssoKey = []byte(testSSOKey)

	t.Cleanup(func() {
		cache = oldCache
		verdictCache = oldVerdictCache
		downloadCache = oldDownloadCache
		hopperAPIAddr = oldAddr
		hopperClient = oldClient
		backendStatus = oldStatus
		downloadRateLimiter = oldLimiter
		apiBreaker = oldBreaker
		ssoKey = oldSSOKey
	})

	if err := cache.Set(context.Background(), sha, storedResult{
		Filename: "sample.bin",
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}

	const sub = "0123456789abcdef012345"
	exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	sessionCookie := &http.Cookie{
		Name:  sessionCookieName,
		Value: sub + "." + exp + "." + sessionMAC(sub, exp),
	}

	makeReq := func(extraHeader ...string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/file/"+sha+".dl", http.NoBody)
		r = ensureCSRFCookie(httptest.NewRecorder(), r)
		r.AddCookie(sessionCookie)
		q := r.URL.Query()
		q.Set("t", csrfToken(r, "download"))
		r.URL.RawQuery = q.Encode()
		if len(extraHeader) == 2 {
			r.Header.Set(extraHeader[0], extraHeader[1])
		}
		return r
	}

	// 1. First download misses cache and hits hopper once.
	w1 := httptest.NewRecorder()
	serveFileDownload(w1, makeReq(), sha, "127.0.0.1")
	if w1.Code != http.StatusOK {
		t.Fatalf("first download status = %d, want 200 (body=%q)", w1.Code, w1.Body.String())
	}
	if !bytes.Equal(w1.Body.Bytes(), payload) {
		t.Fatalf("first download body = %q, want %q", w1.Body.Bytes(), payload)
	}
	if hopperCalls.Load() != 1 {
		t.Fatalf("hopperCalls after first download = %d, want 1", hopperCalls.Load())
	}

	// 2. Take hopper-api offline; second download must still succeed from disk cache.
	backendStatus = newBackendAvailabilityMonitor("", &http.Client{Timeout: time.Second})
	w2 := httptest.NewRecorder()
	serveFileDownload(w2, makeReq(), sha, "127.0.0.1")
	if w2.Code != http.StatusOK {
		t.Fatalf("cached download with hopper down status = %d, want 200 (body=%q)", w2.Code, w2.Body.String())
	}
	if !bytes.Equal(w2.Body.Bytes(), payload) {
		t.Fatalf("second download body = %q, want %q", w2.Body.Bytes(), payload)
	}
	if hopperCalls.Load() != 1 {
		t.Fatalf("hopperCalls after cached hit = %d, want 1", hopperCalls.Load())
	}

	// 3. Range request works on cached download.
	w3 := httptest.NewRecorder()
	serveFileDownload(w3, makeReq("Range", "bytes=0-5"), sha, "127.0.0.1")
	if w3.Code != http.StatusPartialContent {
		t.Fatalf("range download status = %d, want 206", w3.Code)
	}
	if got := w3.Body.String(); got != string(payload[:6]) {
		t.Fatalf("range download body = %q, want %q", got, string(payload[:6]))
	}
}
