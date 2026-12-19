// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Version is reported to MCP clients; the main package sets it.
var Version = "dev"

const usage = `haven mcp serve: administer a Haven identity server from an AI agent (Model Context Protocol)

Usage:
  haven mcp serve [flags]
  haven mcp tools [flags]     list the tools this configuration would offer, then exit

Connection (credentials come ONLY from the environment or files, never from flags):
  HAVEN_URL                    base URL of haven-idp, e.g. https://haven.example.com   (or --url)
  HAVEN_REALM                  admin realm; default realm for tools                     (or --realm)
  HAVEN_ADMIN_AUDIENCE         the Admin API's PUBLIC URL + /admin/v1, when HAVEN_URL is an internal
                               address (the agent token's audience must be the public one)  (or --admin-audience)

  Preferred, a Haven agent identity (RFC 8693 token exchange, 5-minute tokens, 'act' claim):
  HAVEN_AGENT_CLIENT_ID        agent-...                                                (or --agent-client-id)
  HAVEN_AGENT_CREDENTIAL       hvag_... (or HAVEN_AGENT_CREDENTIAL_FILE, re-read on every exchange)

  Or a static admin access token (short-lived, from a service account):
  HAVEN_TOKEN                  bearer token  (or HAVEN_TOKEN_FILE, re-read on every call)

  Optional, for Time Machine, Access Review and Credential Center (the console API):
  HAVEN_CONSOLE_URL            console base URL                                         (or --console-url)
  HAVEN_CONSOLE_TOKEN          console session token (or HAVEN_CONSOLE_TOKEN_FILE)

Safety (read-only unless you say otherwise):
  --allow-write                enable tools that change state (each needs a reason)
  --allow-destructive          also enable delete_*, disable_realm, restore_recovery_point (needs --allow-write)
  --read-only                  force read-only, overriding the two flags above (or HAVEN_MCP_READ_ONLY=true)
  --allow-tools a,b,c          offer only these tools
  --manage-all                 let update/rotate/delete act on clients this integration did not create
  --reveal-secrets             return a new client secret once instead of only writing it to --secret-dir
  --secret-dir DIR             where new client secrets are written, 0600, create-only
  --max-clients N --max-users N --max-agents N --max-redirects N --max-grant-minutes N --rate-limit N (per minute)

Transport:
  --transport stdio|http       default stdio
  --listen ADDR                http listen address, default 127.0.0.1:8787
  HAVEN_MCP_HTTP_TOKEN[_FILE]  shared bearer token for http (or use Haven-issued tokens below)
  --http-issuer URL --http-audience URL [--http-scope haven:mcp]
                               accept tokens issued by Haven for this server (RFC 8707 resource = audience)
  --allow-origin ORIGIN        extra allowed Origin (repeatable); loopback is always allowed
  --ca-file PEM                trust this extra CA   --insecure-http   allow http:// to a non-loopback Haven (lab only)

Logs go to stderr; stdout carries only protocol messages. See docs/mcp.md.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// Main runs `haven mcp ...` and returns the process exit code.
func Main(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, _ = fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	sub := args[0]
	if sub != "serve" && sub != "tools" {
		_, _ = fmt.Fprintf(stderr, "haven mcp: unknown command %q\n\n%s", sub, usage)
		return 2
	}
	srv, run, err := build(args[1:], getenv, stderr, sub == "tools")
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(stderr, usage)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "haven mcp: %v\n", err)
		return 2
	}
	if sub == "tools" {
		for _, n := range srv.ToolNames() {
			_, _ = fmt.Fprintln(stdout, n)
		}
		return 0
	}
	if err := run(ctx, srv, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "haven mcp: %v\n", err)
		return 1
	}
	return 0
}

func envOr(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(getenv func(string) string, key string) bool {
	b, _ := strconv.ParseBool(strings.TrimSpace(getenv(key)))
	return b
}

type runner func(ctx context.Context, s *Server, stdin io.Reader, stdout io.Writer) error

func build(args []string, getenv func(string) string, stderr io.Writer, dry bool) (*Server, runner, error) {
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pol := DefaultPolicy()
	var (
		adminAudience, transport, listen, url, realm, consoleURL, agentID, secretDir, allowTools, caFile string
		httpIssuer, httpAudience, httpScope                                                              string
		readOnly, insecure                                                                               bool
		origins                                                                                          multi
	)
	fs.StringVar(&transport, "transport", "stdio", "")
	fs.StringVar(&listen, "listen", "127.0.0.1:8787", "")
	fs.StringVar(&url, "url", envOr(getenv, "HAVEN_URL", ""), "")
	fs.StringVar(&adminAudience, "admin-audience", envOr(getenv, "HAVEN_ADMIN_AUDIENCE", ""), "")
	fs.StringVar(&realm, "realm", envOr(getenv, "HAVEN_REALM", ""), "")
	fs.StringVar(&consoleURL, "console-url", envOr(getenv, "HAVEN_CONSOLE_URL", ""), "")
	fs.StringVar(&agentID, "agent-client-id", envOr(getenv, "HAVEN_AGENT_CLIENT_ID", ""), "")
	fs.StringVar(&secretDir, "secret-dir", "", "")
	fs.StringVar(&allowTools, "allow-tools", "", "")
	fs.StringVar(&caFile, "ca-file", "", "")
	fs.StringVar(&httpIssuer, "http-issuer", "", "")
	fs.StringVar(&httpAudience, "http-audience", "", "")
	fs.StringVar(&httpScope, "http-scope", "haven:mcp", "")
	fs.BoolVar(&pol.AllowWrite, "allow-write", false, "")
	fs.BoolVar(&pol.AllowDestructive, "allow-destructive", false, "")
	fs.BoolVar(&readOnly, "read-only", envBool(getenv, "HAVEN_MCP_READ_ONLY"), "")
	fs.BoolVar(&pol.ManageAll, "manage-all", false, "")
	fs.BoolVar(&pol.RevealSecrets, "reveal-secrets", false, "")
	fs.BoolVar(&insecure, "insecure-http", false, "")
	fs.IntVar(&pol.MaxClients, "max-clients", pol.MaxClients, "")
	fs.IntVar(&pol.MaxUsers, "max-users", pol.MaxUsers, "")
	fs.IntVar(&pol.MaxAgents, "max-agents", pol.MaxAgents, "")
	fs.IntVar(&pol.MaxRedirects, "max-redirects", pol.MaxRedirects, "")
	fs.IntVar(&pol.MaxGrantMinutes, "max-grant-minutes", pol.MaxGrantMinutes, "")
	fs.IntVar(&pol.RatePerMinute, "rate-limit", pol.RatePerMinute, "")
	fs.Var(&origins, "allow-origin", "")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if fs.NArg() > 0 {
		return nil, nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if transport != "stdio" && transport != "http" {
		return nil, nil, errors.New(`--transport must be "stdio" or "http"`)
	}
	pol.ReadOnly = readOnly
	if pol.AllowDestructive && !pol.AllowWrite {
		return nil, nil, errors.New("--allow-destructive needs --allow-write")
	}
	if allowTools != "" {
		for _, n := range strings.Split(allowTools, ",") {
			if n = strings.TrimSpace(n); n != "" {
				pol.Allow = append(pol.Allow, n)
			}
		}
	}
	pol.Realm, pol.AdminRealm = realm, realm
	if secretDir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			secretDir = filepath.Join(d, "haven", "mcp-secrets")
		}
	}
	pol.SecretDir = secretDir

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if url == "" {
		if dry {
			url = "https://haven.invalid"
		} else {
			return nil, nil, errors.New("HAVEN_URL (or --url) is required")
		}
	}
	base, err := CheckBaseURL(url, insecure)
	if err != nil {
		return nil, nil, err
	}
	hc, err := httpClientFor(caFile)
	if err != nil {
		return nil, nil, err
	}

	// Credential: an agent identity is preferred over a static token.
	var tokens TokenSource
	switch {
	case agentID != "":
		if realm == "" {
			return nil, nil, errors.New("HAVEN_REALM (or --realm) is required with an agent identity: it names the realm the agent is registered in")
		}
		cred := func() (string, error) {
			return firstSecret(getenv, "HAVEN_AGENT_CREDENTIAL", "HAVEN_AGENT_CREDENTIAL_FILE")
		}
		if !dry {
			if _, err := cred(); err != nil {
				return nil, nil, fmt.Errorf("agent credential: %w", err)
			}
		}
		scope := ScopeRead
		if pol.AllowWrite && !pol.ReadOnly {
			scope = ScopeWrite
		}
		aud := adminAudience
		if aud == "" {
			aud = base + "/admin/v1"
		}
		tokens = &AgentToken{Issuer: base + "/realms/" + realm, ClientID: agentID, Credential: cred, Audience: aud, Scope: scope, HTTP: hc}
	case getenv("HAVEN_TOKEN") != "" || getenv("HAVEN_TOKEN_FILE") != "":
		tokens = NewStaticToken(strings.TrimSpace(getenv("HAVEN_TOKEN")), getenv("HAVEN_TOKEN_FILE"))
	default:
		if !dry {
			return nil, nil, errors.New("no credential: set HAVEN_AGENT_CLIENT_ID with HAVEN_AGENT_CREDENTIAL[_FILE] (preferred), or HAVEN_TOKEN[_FILE]")
		}
		tokens = NewStaticToken("", "")
	}
	api := &Client{Base: base + "/admin/v1", Name: "Haven Admin API", Tokens: tokens, HTTP: hc, Via: "mcp"}

	var console *Client
	if consoleURL != "" {
		cb, err := CheckBaseURL(consoleURL, insecure)
		if err != nil {
			return nil, nil, fmt.Errorf("console URL: %w", err)
		}
		tv, tf := strings.TrimSpace(getenv("HAVEN_CONSOLE_TOKEN")), getenv("HAVEN_CONSOLE_TOKEN_FILE")
		if tv == "" && tf == "" && !dry {
			return nil, nil, errors.New("HAVEN_CONSOLE_URL is set but HAVEN_CONSOLE_TOKEN[_FILE] is not")
		}
		console = &Client{Base: cb, Name: "Haven console", Tokens: NewStaticToken(tv, tf), HTTP: hc, Via: "mcp"}
	}

	srv := New(api, console, pol, logger).Server(Version)

	run := func(ctx context.Context, s *Server, stdin io.Reader, stdout io.Writer) error {
		if transport == "stdio" {
			logger.Info("haven mcp serving on stdio", "tools", len(s.ToolNames()), "readOnly", pol.ReadOnly || !pol.AllowWrite)
			return s.Serve(ctx, stdin, stdout)
		}
		auth := &HTTPAuth{HTTP: hc}
		if t := firstSecretQuiet(getenv, "HAVEN_MCP_HTTP_TOKEN", "HAVEN_MCP_HTTP_TOKEN_FILE"); t != "" {
			auth.Static = func() string {
				v, _ := firstSecret(getenv, "HAVEN_MCP_HTTP_TOKEN", "HAVEN_MCP_HTTP_TOKEN_FILE")
				return v
			}
		}
		if httpIssuer != "" {
			if httpAudience == "" {
				return errors.New("--http-issuer needs --http-audience (this server's resource identifier)")
			}
			auth.Issuer, auth.Audience, auth.RequiredScope = strings.TrimRight(httpIssuer, "/"), httpAudience, httpScope
		}
		if !auth.Enabled() {
			return errors.New("the http transport needs authentication: set HAVEN_MCP_HTTP_TOKEN[_FILE] and/or --http-issuer with --http-audience")
		}
		hs := NewHTTPServer(listen, s.HTTPHandler(auth, origins, httpAudience, logger.Warn))
		logger.Info("haven mcp serving on http", "listen", listen, "path", "/mcp", "tools", len(s.ToolNames()), "readOnly", pol.ReadOnly || !pol.AllowWrite, "tls", "terminate at a proxy")
		errc := make(chan error, 1)
		go func() { errc <- hs.ListenAndServe() }()
		select {
		case <-ctx.Done():
			sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return hs.Shutdown(sc)
		case err := <-errc:
			return err
		}
	}
	return srv, run, nil
}

// Scopes the agent token carries to the Admin API (see internal/idp/admin/auth.go).
const (
	ScopeRead  = "haven:admin:read"
	ScopeWrite = "haven:admin:write"
)

func firstSecret(getenv func(string) string, valKey, fileKey string) (string, error) {
	if f := getenv(fileKey); f != "" {
		return readSecretFile(f)
	}
	if v := strings.TrimSpace(getenv(valKey)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("set %s or %s", valKey, fileKey)
}

func firstSecretQuiet(getenv func(string) string, valKey, fileKey string) string {
	v, _ := firstSecret(getenv, valKey, fileKey)
	return v
}

func httpClientFor(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- operator-chosen CA bundle
		if err != nil {
			return nil, errors.New("cannot read --ca-file")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("--ca-file has no PEM certificates")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return NewHTTPClient(tr), nil
}
