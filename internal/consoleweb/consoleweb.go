// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package consoleweb is the HTTP shell of haven-console: the embedded SPA, the
// unauthenticated health endpoints and the security headers on every response.
package consoleweb

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// ReadyCacheTTL is how long a /readyz result, up or down, is reused. The
// endpoint is unauthenticated, so without this every request would cost one
// call to the identity backend.
const ReadyCacheTTL = 3 * time.Second

// readyProbeTimeout bounds one backend probe.
const readyProbeTimeout = 3 * time.Second

// readyCache shares one probe between concurrent callers (singleflight) and
// remembers its result for ttl.
type readyCache struct {
	probe func(context.Context) error
	ttl   time.Duration
	now   func() time.Time

	mu       sync.Mutex
	err      error
	expires  time.Time
	inflight chan struct{}
}

func newReadyCache(probe func(context.Context) error, ttl time.Duration, now func() time.Time) *readyCache {
	return &readyCache{probe: probe, ttl: ttl, now: now}
}

// check returns the cached result, or runs one probe that every concurrent
// caller waits on. The probe's context is detached from the caller's
// cancellation, so one client hanging up
// cannot fail the result the others share; a caller that gives up waiting
// returns its own context error.
func (c *readyCache) check(ctx context.Context) error {
	c.mu.Lock()
	if c.now().Before(c.expires) {
		err := c.err
		c.mu.Unlock()
		return err
	}
	if c.inflight == nil {
		done := make(chan struct{})
		c.inflight = done
		go func() {
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readyProbeTimeout)
			err := c.probe(pctx)
			cancel()
			c.mu.Lock()
			c.err = err
			c.expires = c.now().Add(c.ttl)
			c.inflight = nil
			c.mu.Unlock()
			close(done)
		}()
	}
	done := c.inflight
	c.mu.Unlock()
	select {
	case <-done:
		c.mu.Lock()
		err := c.err
		c.mu.Unlock()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ContentSecurityPolicy matches what the built SPA loads: its own module
// script and stylesheet, data: images, and fetches to its own /api.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
	"base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

// SecurityHeaders sets the baseline browser protections. HSTS is added only
// when the request arrived over TLS, directly or via a proxy that sets
// X-Forwarded-Proto: https (browsers ignore HSTS received over plain HTTP).
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// Handler serves api under /api/, /healthz and /readyz without auth, and the
// SPA everywhere else. ready reports whether dependencies are usable (nil: always). Results are cached for ReadyCacheTTL.
func Handler(dist fs.FS, api http.Handler, ready func(context.Context) error) http.Handler {
	return handler(dist, api, ready, time.Now)
}

func handler(dist fs.FS, api http.Handler, ready func(context.Context) error, now func() time.Time) http.Handler {
	var cache *readyCache
	if ready != nil {
		cache = newReadyCache(ready, ReadyCacheTTL, now)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if cache != nil {
			if err := cache.check(r.Context()); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.Handle("/", SPA(dist))
	return SecurityHeaders(mux)
}

// SPA serves static files from dist and falls back to index.html for client
// routes (extension-less GET/HEAD paths). Other methods get 405, and a missing
// path that names a file (has an extension) gets 404 instead of the shell.
func SPA(dist fs.FS) http.Handler {
	files := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		p := path.Clean("/" + r.URL.Path)
		if p != "/" {
			if st, err := fs.Stat(dist, p[1:]); err != nil || st.IsDir() {
				if path.Ext(p) != "" {
					http.NotFound(w, r)
					return
				}
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				w.Header().Set("Cache-Control", "no-cache")
				files.ServeHTTP(w, r2)
				return
			}
		}
		if p == "/" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
