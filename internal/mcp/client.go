// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// TokenSource yields the bearer token for the next upstream call. Secrets are
// held only in memory (or re-read from their file) and never logged.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	// Secrets lists live secret strings for exact-match redaction.
	Secrets() []string
}

// StaticToken is a bearer token from the environment or a file. A file is
// re-read on every call so a rotated token is picked up without a restart.
type StaticToken struct {
	value string
	file  string
}

// NewStaticToken takes the token from value or, when empty, from file.
func NewStaticToken(value, file string) *StaticToken { return &StaticToken{value: value, file: file} }

// Token implements TokenSource.
func (s *StaticToken) Token(context.Context) (string, error) {
	if s.file != "" {
		t, err := readSecretFile(s.file)
		if err != nil {
			return "", err
		}
		return t, nil
	}
	if s.value == "" {
		return "", errors.New("no token configured")
	}
	return s.value, nil
}

// Secrets implements TokenSource.
func (s *StaticToken) Secrets() []string {
	if s.file != "" {
		if t, err := readSecretFile(s.file); err == nil {
			return []string{t}
		}
		return nil
	}
	return []string{s.value}
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- operator-chosen path from an env var
	if err != nil {
		return "", fmt.Errorf("cannot read token file: %w", errors.Unwrap(err))
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("token file is empty")
	}
	return t, nil
}

// AgentToken exchanges an agent credential (hvag_...) for a short-lived
// access token with RFC 8693 token exchange and caches it until shortly
// before it expires. The token names the agent in its `act` claim and acts for
// the agent's owner, so Haven's audit log shows who acted for whom.
type AgentToken struct {
	Issuer     string // https://haven.example.com/realms/<realm>
	ClientID   string // agent-...
	Credential func() (string, error)
	Audience   string // the Admin API URL, e.g. https://haven.example.com/admin/v1
	Scope      string
	HTTP       *http.Client
	Now        func() time.Time

	mu      sync.Mutex
	tok     string
	expires time.Time
}

// Secrets implements TokenSource.
func (a *AgentToken) Secrets() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	if a.tok != "" {
		out = append(out, a.tok)
	}
	if c, err := a.Credential(); err == nil {
		out = append(out, c)
	}
	return out
}

// Token implements TokenSource.
func (a *AgentToken) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	if a.tok != "" && now.Add(20*time.Second).Before(a.expires) {
		return a.tok, nil
	}
	cred, err := a.Credential()
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":          {a.ClientID},
		"subject_token":      {cred},
		"subject_token_type": {"urn:haven:params:oauth:token-type:agent-credential"},
		"scope":              {a.Scope},
		"audience":           {a.Audience},
	}
	// #nosec G704 -- the issuer is operator configuration (HAVEN_URL + realm), checked by CheckBaseURL
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.Issuer, "/")+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := a.HTTP.Do(req) // #nosec G704 -- see above
	if err != nil {
		return "", fmt.Errorf("cannot reach Haven token endpoint %s: %w", a.Issuer, errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		// Haven gives the reason only in its audit log; echo only the code.
		return "", fmt.Errorf("agent token exchange refused: HTTP %d %s (the credential may be expired, revoked or lack scope %q / audience %q; see Haven's audit log)", resp.StatusCode, safeCode(out.Error), a.Scope, a.Audience)
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 || ttl > 15*time.Minute {
		ttl = 5 * time.Minute
	}
	a.tok, a.expires = out.AccessToken, now.Add(ttl)
	return a.tok, nil
}

func safeCode(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r == '_' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// Client is a minimal REST client for one upstream (the Admin API or the
// console API). The token is never logged or put in error text.
type Client struct {
	Base   string // no trailing slash; includes /admin/v1 for the Admin API
	Name   string // "Haven Admin API" or "Haven console", for error text
	Tokens TokenSource
	HTTP   *http.Client
	Via    string // value of X-Haven-Via on writes
}

// NewHTTPClient returns an HTTP client with a 30 s timeout that refuses to
// follow redirects (a redirect could carry the bearer token elsewhere).
func NewHTTPClient(tr http.RoundTripper) *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// CheckBaseURL accepts https URLs, and http only for loopback hosts unless
// insecure is set. It returns the URL without a trailing slash.
func CheckBaseURL(raw string, insecure bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not a valid base URL (need scheme://host[:port][/path], no credentials or query)", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		ip := net.ParseIP(h)
		if !insecure && h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("%s would send credentials in clear text; use https (or --insecure-http for a lab)", raw)
		}
	default:
		return "", fmt.Errorf("%q must start with https://", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// APIError is a non-2xx answer.
type APIError struct {
	Name    string
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Name, e.Status, e.Message)
}

// Reply is a raw answer.
type Reply struct {
	Status int
	Header http.Header
	Body   []byte
}

// Do sends one request. Non-2xx answers become *APIError.
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, body any, hdr map[string]string) (*Reply, error) {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	tok, err := c.Tokens.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("no usable credential for %s: %w", c.Name, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && c.Via != "" {
		req.Header.Set("X-Haven-Via", c.Via)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never the URL with query, never headers
		}
		return nil, fmt.Errorf("cannot reach %s at %s: %w", c.Name, c.Base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	rep := &Reply{Status: resp.StatusCode, Header: resp.Header, Body: data}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return rep, nil
	}
	ae := &APIError{Name: c.Name, Status: resp.StatusCode}
	var env struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(data, &env) == nil && env.Error != nil {
		if s, ok := env.Error.(string); ok {
			ae.Message = s
		} else {
			eb, _ := json.Marshal(env.Error)
			ae.Message = string(eb)
		}
	} else {
		ae.Message = strings.TrimSpace(string(data))
	}
	if ae.Message == "" {
		ae.Message = http.StatusText(resp.StatusCode)
	}
	if len(ae.Message) > 400 {
		ae.Message = ae.Message[:400]
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		ae.Message += " (the credential was refused: expired, revoked, or wrong realm or audience)"
	case http.StatusForbidden:
		ae.Message += " (the credential is valid but not allowed: the agent's scope or its owner's haven-admin role)"
	}
	return nil, ae
}

// JSON runs Do and decodes a JSON answer into out (out may be nil).
func (c *Client) JSON(ctx context.Context, method, path string, q url.Values, body any, hdr map[string]string, out any) error {
	rep, err := c.Do(ctx, method, path, q, body, hdr)
	if err != nil {
		return err
	}
	if out == nil || len(rep.Body) == 0 {
		return nil
	}
	return json.Unmarshal(rep.Body, out)
}
