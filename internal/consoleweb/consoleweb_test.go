// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package consoleweb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

func testHandler(ready func(context.Context) error) http.Handler {
	dist := fstest.MapFS{
		"index.html":    {Data: []byte("<html>spa</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	return Handler(dist, api, ready)
}

func do(h http.Handler, method, target string, mod func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := testHandler(nil)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/assets/app.js"}, {"GET", "/nope.js"}, {"GET", "/api/v1/x"}, {"DELETE", "/"}, {"GET", "/healthz"},
	} {
		rec := do(h, tc.method, tc.path, nil)
		for k, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
		} {
			if got := rec.Header().Get(k); got != want {
				t.Errorf("%s %s: %s = %q, want %q", tc.method, tc.path, k, got, want)
			}
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, d := range []string{"default-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'"} {
			if !strings.Contains(csp, d) {
				t.Errorf("%s %s: CSP %q lacks %q", tc.method, tc.path, csp, d)
			}
		}
		if strings.Contains(csp, "unsafe-") {
			t.Errorf("CSP must not use unsafe-*: %q", csp)
		}
		if rec.Header().Get("Permissions-Policy") == "" {
			t.Errorf("%s %s: no Permissions-Policy", tc.method, tc.path)
		}
	}
}

func TestHSTSOnlyOverHTTPS(t *testing.T) {
	h := testHandler(nil)
	if got := do(h, "GET", "/", nil).Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP must not send HSTS, got %q", got)
	}
	rec := do(h, "GET", "/", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") })
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("proxied HTTPS must send HSTS, got %q", rec.Header().Get("Strict-Transport-Security"))
	}
	rec = do(h, "GET", "/", func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "http") })
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("X-Forwarded-Proto http must not send HSTS")
	}
}

func TestSPARouting(t *testing.T) {
	h := testHandler(nil)
	for _, p := range []string{"/", "/deck", "/realms/platform", "/nonexistent"} {
		rec := do(h, "GET", p, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "spa") {
			t.Errorf("GET %s: %d %q, want SPA shell", p, rec.Code, rec.Body)
		}
	}
	if rec := do(h, "GET", "/assets/app.js", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "console.log") {
		t.Errorf("asset: %d", rec.Code)
	}
	// A missing file is a 404, not the HTML shell.
	for _, p := range []string{"/config.json", "/assets/missing.js"} {
		if rec := do(h, "GET", p, nil); rec.Code != 404 || strings.Contains(rec.Body.String(), "spa") {
			t.Errorf("GET %s: %d, want 404", p, rec.Code)
		}
	}
	for _, m := range []string{"DELETE", "POST", "PUT", "PATCH"} {
		rec := do(h, m, "/", nil)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
			t.Errorf("%s /: %d, want 405 with Allow", m, rec.Code)
		}
	}
	if rec := do(h, "HEAD", "/deck", nil); rec.Code != 200 {
		t.Errorf("HEAD /deck: %d", rec.Code)
	}
}

func TestUnknownAPIPathIsJSON404(t *testing.T) {
	rec := do(testHandler(nil), "GET", "/api/v1/nope", nil)
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
}

func TestHealthAndReady(t *testing.T) {
	if rec := do(testHandler(nil), "GET", "/healthz", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("healthz %d %q", rec.Code, rec.Body)
	}
	if rec := do(testHandler(nil), "GET", "/readyz", nil); rec.Code != 200 {
		t.Fatalf("readyz %d", rec.Code)
	}
	bad := testHandler(func(context.Context) error { return errors.New("identity backend not connected") })
	if rec := do(bad, "GET", "/readyz", nil); rec.Code != 503 {
		t.Fatalf("readyz unready: %d", rec.Code)
	}
	if rec := do(bad, "GET", "/healthz", nil); rec.Code != 200 {
		t.Fatalf("healthz must not depend on the backend: %d", rec.Code)
	}
	if rec := do(testHandler(nil), "POST", "/healthz", nil); rec.Code != 405 {
		t.Fatalf("POST healthz: %d", rec.Code)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func readyHandler(ready func(context.Context) error, clk *fakeClock) http.Handler {
	dist := fstest.MapFS{"index.html": {Data: []byte("x")}}
	return handler(dist, http.NotFoundHandler(), ready, clk.now)
}

func TestReadyzConcurrentRequestsShareOneBackendCall(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	var calls atomic.Int32
	release := make(chan struct{})
	h := readyHandler(func(context.Context) error {
		calls.Add(1)
		<-release
		return nil
	}, clk)
	const n = 50
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- do(h, "GET", "/readyz", nil).Code
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("code %d", c)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("backend calls = %d, want 1", got)
	}
	// Inside the window: still no new call.
	clk.advance(2 * time.Second)
	for i := 0; i < 20; i++ {
		do(h, "GET", "/readyz", nil)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("backend calls inside window = %d, want 1", got)
	}
}

func TestReadyzRefreshesAfterExpiryAndCachesDown(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	var calls atomic.Int32
	var down atomic.Bool
	down.Store(true)
	h := readyHandler(func(context.Context) error {
		calls.Add(1)
		if down.Load() {
			return errors.New("identity backend unreachable")
		}
		return nil
	}, clk)
	for i := 0; i < 10; i++ {
		rec := do(h, "GET", "/readyz", nil)
		if rec.Code != 503 || !strings.Contains(rec.Body.String(), "identity backend unreachable") {
			t.Fatalf("down: %d %q", rec.Code, rec.Body)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("down result not cached: %d calls", calls.Load())
	}
	down.Store(false)
	if rec := do(h, "GET", "/readyz", nil); rec.Code != 503 {
		t.Fatalf("cached down result expected inside the window, got %d", rec.Code)
	}
	clk.advance(ReadyCacheTTL + time.Millisecond)
	if rec := do(h, "GET", "/readyz", nil); rec.Code != 200 {
		t.Fatalf("after expiry: %d", rec.Code)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestReadyzWaiterCanGiveUp(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	release := make(chan struct{})
	defer close(release)
	c := newReadyCache(func(context.Context) error { <-release; return nil }, time.Second, clk.now)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.check(ctx); err == nil {
		t.Fatal("expected context error")
	}
}
