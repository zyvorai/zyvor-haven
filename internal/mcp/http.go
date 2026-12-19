// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/haven/internal/havencli"
)

// HTTPAuth decides who may call the Streamable HTTP endpoint. Either a static
// shared token, or a token issued by Haven for this MCP server (an RFC 8707
// resource): signature checked against the issuer's JWKS, plus iss, exp, aud
// and scope. Both may be set; either one lets a request in.
type HTTPAuth struct {
	// Static returns the shared bearer token ("" = disabled). Called per request
	// so a rotated token file takes effect without a restart.
	Static func() string

	Issuer        string // https://haven.example.com/realms/<realm>
	Audience      string // this server's resource identifier, e.g. https://mcp.example.com/mcp
	RequiredScope string // default "haven:mcp"
	HTTP          *http.Client
	Now           func() time.Time

	mu      sync.Mutex
	jwks    []byte
	fetched time.Time
}

// Enabled reports whether any authentication is configured.
func (a *HTTPAuth) Enabled() bool { return a != nil && (a.Static != nil || a.Issuer != "") }

func (a *HTTPAuth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Check validates the Authorization header. It returns a short subject label
// for logs (never the token).
func (a *HTTPAuth) Check(ctx context.Context, header string) (string, error) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || tok == "" {
		return "", errors.New("missing bearer token")
	}
	if a.Static != nil {
		if s := a.Static(); s != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s)) == 1 {
			return "shared-token", nil
		}
	}
	if a.Issuer == "" || strings.Count(tok, ".") != 2 {
		return "", errors.New("invalid token")
	}
	return a.checkJWT(ctx, tok)
}

func (a *HTTPAuth) keys(ctx context.Context, force bool) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jwks != nil && !force && a.now().Sub(a.fetched) < 5*time.Minute {
		return a.jwks, nil
	}
	if force && a.jwks != nil && a.now().Sub(a.fetched) < 10*time.Second {
		return a.jwks, nil // do not let bad tokens turn into a JWKS fetch storm
	}
	get := func(u string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			return nil, errors.New("cannot reach the issuer")
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("issuer answered HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	disc, err := get(strings.TrimRight(a.Issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var d struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if json.Unmarshal(disc, &d) != nil || d.JWKSURI == "" {
		return nil, errors.New("issuer discovery has no jwks_uri")
	}
	iu, _ := url.Parse(a.Issuer)
	ju, err := url.Parse(d.JWKSURI)
	if err != nil || iu == nil || ju.Scheme != iu.Scheme || ju.Host != iu.Host {
		return nil, errors.New("jwks_uri is not on the issuer's origin")
	}
	b, err := get(d.JWKSURI)
	if err != nil {
		return nil, err
	}
	a.jwks, a.fetched = b, a.now()
	return b, nil
}

func (a *HTTPAuth) checkJWT(ctx context.Context, tok string) (string, error) {
	set, err := a.keys(ctx, false)
	if err != nil {
		return "", err
	}
	if _, err := havencli.VerifyJWT(tok, set); err != nil {
		// A rotated signing key: refresh once and retry.
		if set, err = a.keys(ctx, true); err != nil {
			return "", err
		}
		if _, err = havencli.VerifyJWT(tok, set); err != nil {
			return "", errors.New("invalid token signature")
		}
	}
	_, cl, err := havencli.DecodeJWT(tok)
	if err != nil {
		return "", errors.New("invalid token")
	}
	if iss, _ := cl["iss"].(string); iss != strings.TrimRight(a.Issuer, "/") {
		return "", errors.New("wrong issuer")
	}
	exp, ok := claimUnix(cl["exp"])
	if !ok || !a.now().Before(time.Unix(exp, 0)) {
		return "", errors.New("token expired")
	}
	if nbf, ok := claimUnix(cl["nbf"]); ok && a.now().Add(30*time.Second).Before(time.Unix(nbf, 0)) {
		return "", errors.New("token not yet valid")
	}
	if !audHas(cl["aud"], a.Audience) {
		return "", errors.New("token is not for this MCP server (aud)")
	}
	need := a.RequiredScope
	if need == "" {
		need = "haven:mcp"
	}
	sc, _ := cl["scope"].(string)
	found := false
	for _, s := range strings.Fields(sc) {
		if s == need {
			found = true
		}
	}
	if !found {
		return "", errors.New("token lacks scope " + need)
	}
	sub, _ := cl["sub"].(string)
	if act, ok := cl["act"].(map[string]any); ok {
		if as, _ := act["sub"].(string); as != "" {
			sub += " via " + as
		}
	}
	return short(sub), nil
}

func claimUnix(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

func audHas(v any, want string) bool {
	switch a := v.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, _ := x.(string); s == want {
				return true
			}
		}
	}
	return false
}

// HTTPHandler serves the Streamable HTTP transport (POST only, JSON replies,
// no server-initiated stream) at /mcp. Every request needs a valid bearer
// token (see HTTPAuth); a request with an Origin header must come from a
// loopback host or one of allowOrigins (DNS-rebinding protection). When
// resourceURL is set, the RFC 9728 protected-resource metadata is served at
// /.well-known/oauth-protected-resource and named in 401 challenges.
func (s *Server) HTTPHandler(auth *HTTPAuth, allowOrigins []string, resourceURL string, log func(string, ...any)) http.Handler {
	mux := http.NewServeMux()
	meta := ""
	if resourceURL != "" {
		if u, err := url.Parse(resourceURL); err == nil {
			meta = u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource"
		}
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	if meta != "" && auth != nil && auth.Issuer != "" {
		mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
			scope := auth.RequiredScope
			if scope == "" {
				scope = "haven:mcp"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": resourceURL, "authorization_servers": []string{auth.Issuer},
				"bearer_methods_supported": []string{"header"}, "scopes_supported": []string{scope}})
		})
	}
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if auth == nil || !auth.Enabled() {
			http.Error(w, "no authentication configured", http.StatusUnauthorized)
			return
		}
		_, err := auth.Check(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			ch := `Bearer realm="haven-mcp"`
			if meta != "" {
				ch += `, resource_metadata="` + meta + `"`
			}
			w.Header().Set("WWW-Authenticate", ch)
			if log != nil {
				log("mcp http request refused", "reason", err.Error())
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !originOK(o, allowOrigins) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "this server answers POST only (no SSE stream)", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMessage+1))
		if err != nil || len(body) > maxMessage {
			http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		out := s.Handle(r.Context(), body)
		if out == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
	return mux
}

func originOK(origin string, allow []string) bool {
	for _, a := range allow {
		if a == origin {
			return true
		}
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NewHTTPServer wraps a handler with conservative timeouts.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute}
}
