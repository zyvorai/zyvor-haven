// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// The SSO admin gate is closed by default: no group, no role and no explicit
// dev opt-in means nobody signs in through SSO.

func closedGate(t *testing.T) {
	t.Helper()
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "")
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "")
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "")
}

func TestGateClosedByDefaultRefusesCallback(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, map[string]any{}, 0)
	_, h := newAuthServer(t, idp.URL)
	closedGate(t)
	w := callback(h, "code=c&state=st")
	if loc := w.Header().Get("Location"); loc != "/login?sso_error=admin_not_configured" || strings.Contains(w.Body.String(), "haven_token") {
		t.Fatalf("closed gate let a user in or used the wrong code: %q", loc)
	}
}

func TestGateClosedByDefaultRefusesStart(t *testing.T) {
	idp := fakeIdP(t, nil, nil, 0)
	_, h := newAuthServer(t, idp.URL)
	closedGate(t)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
	if loc := w.Header().Get("Location"); w.Code != 302 || loc != "/login?sso_error=admin_not_configured" {
		t.Fatalf("closed gate sent the browser to the identity server: %d %q", w.Code, loc)
	}
	for _, c := range w.Result().Cookies() {
		if c.Value != "" {
			t.Errorf("cookie %q set for a refused sign-in", c.Name)
		}
	}
}

func TestGateDevOptInOpensIt(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, map[string]any{}, 0)
	_, h := newAuthServer(t, idp.URL)
	closedGate(t)
	for _, v := range []string{"true", "TRUE", "1", "yes", " on "} {
		t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", v)
		if loc := callback(h, "code=c&state=st").Header().Get("Location"); !strings.HasPrefix(loc, "/login#haven_token=") {
			t.Errorf("opt-in %q refused: %q", v, loc)
		}
	}
	for _, v := range []string{"false", "0", "no", "", "maybe", "ture"} {
		t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", v)
		if loc := callback(h, "code=c&state=st").Header().Get("Location"); loc != "/login?sso_error=admin_not_configured" {
			t.Errorf("value %q opened the gate: %q", v, loc)
		}
	}
}

// A configured group or role is always enforced, with or without the opt-in:
// the opt-in only replaces the missing configuration.
func TestGateConfiguredGroupBeatsDevOptIn(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "bob", "groups": []string{"staff"}}, map[string]any{}, 0)
	_, h := newAuthServer(t, idp.URL)
	closedGate(t)
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "haven-admins")
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); loc != "/login?sso_error=no_access" {
		t.Fatalf("opt-in widened a configured gate: %q", loc)
	}
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "staff")
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); !strings.HasPrefix(loc, "/login#haven_token=") {
		t.Fatalf("group member refused: %q", loc)
	}
}

func TestAdminGateWarning(t *testing.T) {
	const loop = "http://127.0.0.1:8081"
	closedGate(t)
	t.Setenv("HAVEN_OIDC_ISSUER", "")
	if w := AdminGateWarning(loop); !strings.Contains(w, "refused") || !strings.Contains(w, "HAVEN_OIDC_ADMIN_GROUPS") || !strings.HasPrefix(w, "WARN") {
		t.Errorf("closed: %q", w)
	}
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	if w := AdminGateWarning(loop); !strings.Contains(w, "EVERY user") || !strings.Contains(w, "local development") {
		t.Errorf("open: %q", w)
	}
	w := AdminGateWarning("https://idp.example.com")
	if !strings.HasPrefix(w, "ERROR") || !strings.Contains(w, "IGNORED") || !strings.Contains(w, "loopback") || strings.Contains(w, "EVERY user") {
		t.Errorf("non-loopback: %q", w)
	}
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "realm-admin")
	if w := AdminGateWarning(loop); w != "" {
		t.Errorf("configured gate should be silent: %q", w)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1:8081": true, "http://127.1.2.3": true, "http://[::1]:8081/realms/x": true,
		"http://localhost:8081": true, "http://LOCALHOST.:80": true,
		"http://10.0.0.5": false, "http://0.0.0.0:8081": false, "https://idp.example.com": false,
		"http://platform-idp.identity.svc:8081": false, "http://localhost.evil.com": false,
		"http://127.0.0.1.evil.com": false, "http://[::ffff:10.0.0.1]": false, "": false, "not a url": false,
	} {
		if got := isLoopbackURL(u); got != want {
			t.Errorf("isLoopbackURL(%q) = %v, want %v", u, got, want)
		}
	}
}

// With the opt-in set, a non-loopback identity server must still refuse every
// SSO sign-in; a loopback one keeps working.
func TestAnyUserIgnoredForNonLoopbackIssuer(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, map[string]any{}, 0)
	s, h := newAuthServer(t, idp.URL) // sets the opt-in
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "")
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "")
	if !s.allowAnyUser() || s.oidcGateClosed() {
		t.Fatal("loopback issuer must honor the opt-in")
	}
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); !strings.HasPrefix(loc, "/login#haven_token=") {
		t.Fatalf("loopback sign-in refused: %q", loc)
	}
	// Same stack, but the issuer is now a remote host.
	t.Setenv("HAVEN_OIDC_ISSUER", "https://idp.example.com/realms/platform")
	if s.allowAnyUser() || !s.oidcGateClosed() {
		t.Fatal("non-loopback issuer must not honor the opt-in")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
	if loc := w.Header().Get("Location"); w.Code != 302 || loc != "/login?sso_error=admin_not_configured" {
		t.Fatalf("non-loopback start not refused: %d %q", w.Code, loc)
	}
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); strings.Contains(loc, "haven_token") {
		t.Fatalf("non-loopback callback signed in: %q", loc)
	}
	// A loopback issuer behind a non-loopback HAVEN_IDP_URL is refused too.
	if anyUserHonored("http://platform-idp.identity.svc:8081") {
		t.Fatal("non-loopback HAVEN_IDP_URL honored")
	}
}
