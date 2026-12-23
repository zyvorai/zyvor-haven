// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/zyvorai/haven/internal/idp"
)

type recordingProvider struct {
	idp.Provider
	bases []string
}

func (p *recordingProvider) EnsureHavenConsoleClient(_ context.Context, _ string, bases ...string) error {
	p.bases = append(p.bases, bases...)
	return nil
}

type recordingBackend struct {
	idp.Backend
	p *recordingProvider
}

func (b recordingBackend) Client() idp.Provider { return b.p }

func (b recordingBackend) Config() (string, string) { return "", "" }

// loginWithSpoofedHost signs in as an anonymous caller who controls every
// request header, and returns what was registered and the redirect_uri sent.
func loginWithSpoofedHost(t *testing.T) ([]string, string) {
	t.Helper()
	issuer := fakeIdP(t, nil, nil, 0)
	s, _ := newAuthServer(t, issuer.URL)
	p := &recordingProvider{}
	s.Backend = recordingBackend{p: p}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil)
	req.Host = "host.attacker.example"
	req.Header.Set("X-Forwarded-Host", "forwarded.attacker.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	s.OIDCLogin(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return p.bases, loc.Query().Get("redirect_uri")
}

func TestOIDCLoginNeverRegistersTheRequestHost(t *testing.T) {
	t.Setenv("HAVEN_CONSOLE_PUBLIC_URL", "")
	if bases, _ := loginWithSpoofedHost(t); len(bases) != 0 {
		t.Fatalf("an anonymous request registered %q", bases)
	}
}

func TestOIDCLoginUsesTheConfiguredPublicURL(t *testing.T) {
	t.Setenv("HAVEN_CONSOLE_PUBLIC_URL", "https://console.example.com/")
	bases, redirect := loginWithSpoofedHost(t)
	if !slices.Equal(bases, []string{"https://console.example.com"}) {
		t.Fatalf("registered %q", bases)
	}
	if redirect != "https://console.example.com/api/v1/auth/oidc/callback" {
		t.Fatalf("redirect_uri %q", redirect)
	}
}
