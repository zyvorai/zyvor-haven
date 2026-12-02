// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package consoleweb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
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
