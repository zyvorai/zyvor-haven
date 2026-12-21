// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/auth"
)

func jwtOf(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	return "x." + base64.RawURLEncoding.EncodeToString(b) + ".y"
}

// fakeIdP serves discovery and a token endpoint that answers with the given
// tokens (or the given status).
func fakeIdP(t *testing.T, idClaims, atClaims map[string]any, status int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth",
			"token_endpoint": srv.URL + "/token", "userinfo_endpoint": srv.URL + "/userinfo", "end_session_endpoint": srv.URL + "/logout"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if status != 0 && status != 200 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"secret detail"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": jwtOf(idClaims), "access_token": jwtOf(atClaims)})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newAuthServer(t *testing.T, issuer string) (*Server, http.Handler) {
	t.Helper()
	t.Setenv("HAVEN_OIDC_ISSUER", issuer)
	t.Setenv("HAVEN_OIDC_CLIENT_ID", "haven-console")
	t.Setenv("HAVEN_CONSOLE_USER", "admin")
	t.Setenv("HAVEN_CONSOLE_PASSWORD", "correct horse battery")
	// The admin gate is closed by default (gate_test.go); these tests are about
	// the rest of the flow, so they take the explicit dev opt-in.
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	st := auth.NewStoreFromEnv()
	s := &Server{Auth: st, Guard: auth.DefaultGuard()}
	return s, NewRouter(nil, nil, st)
}

func callback(h http.Handler, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/api/v1/auth/oidc/callback?"+query, nil)
	req.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: "st"})
	req.AddCookie(&http.Cookie{Name: oidcVerifierCookie, Value: "v"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestCallbackSuccessUsesFragmentNotQuery(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, map[string]any{}, 0)
	_, h := newAuthServer(t, idp.URL)
	w := callback(h, "code=c&state=st")
	loc := w.Header().Get("Location")
	if w.Code != 302 || !strings.HasPrefix(loc, "/login#haven_token=") || strings.Contains(loc, "?") {
		t.Fatalf("redirect %d %q: the token must travel in the fragment", w.Code, loc)
	}
}

func TestCallbackErrorsReturnToSignInWithACode(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, nil, 0)
	_, h := newAuthServer(t, idp.URL)
	cases := map[string]string{
		"error=access_denied": "denied",
		"code=c&state=wrong":  "state",
		"error=server_error":  "unavailable",
		"state=st":            "state",
	}
	for q, want := range cases {
		w := callback(h, q)
		if loc := w.Header().Get("Location"); w.Code != 302 || loc != "/login?sso_error="+want {
			t.Errorf("%s: %d %q, want sso_error=%s", q, w.Code, loc, want)
		}
	}
	bad := fakeIdP(t, nil, nil, 400)
	_, h = newAuthServer(t, bad.URL)
	w := callback(h, "code=c&state=st")
	if loc := w.Header().Get("Location"); loc != "/login?sso_error=exchange" || strings.Contains(w.Body.String(), "secret detail") {
		t.Fatalf("exchange failure: %q %q", loc, w.Body.String())
	}
}

func TestCallbackRequiresAdminGroupOrRoleWhenConfigured(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "bob", "groups": []string{"/ops", "staff"}},
		map[string]any{"realm_access": map[string]any{"roles": []string{"viewer"}}}, 0)
	_, h := newAuthServer(t, idp.URL)

	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "haven-admins")
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); loc != "/login?sso_error=no_access" {
		t.Fatalf("outsider let in: %q", loc)
	}
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "ops, haven-admins") // leading slash in the claim is tolerated
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); !strings.HasPrefix(loc, "/login#haven_token=") {
		t.Fatalf("group member refused: %q", loc)
	}
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "")
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "realm-admin")
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); loc != "/login?sso_error=no_access" {
		t.Fatalf("wrong role let in: %q", loc)
	}
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "viewer")
	if loc := callback(h, "code=c&state=st").Header().Get("Location"); !strings.HasPrefix(loc, "/login#haven_token=") {
		t.Fatalf("role holder refused: %q", loc)
	}
}

func post(h http.Handler, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.7:5555"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestPasswordSignInGuard(t *testing.T) {
	_, h := newAuthServer(t, "")
	bad := `{"username":"admin","password":"nope"}`
	for i := 0; i < 5; i++ {
		if w := post(h, "/api/v1/auth/login", bad, nil); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	w := post(h, "/api/v1/auth/login", bad, nil)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth attempt: %d %v", w.Code, w.Header())
	}
	// Even the right password waits: otherwise the guard would not slow a guesser.
	good := `{"username":"admin","password":"correct horse battery"}`
	if w := post(h, "/api/v1/auth/login", good, nil); w.Code != 429 {
		t.Fatalf("right password during the pause: %d", w.Code)
	}
	// Another address is not affected.
	if w := post(h, "/api/v1/auth/login", good, map[string]string{}); w.Code == 0 {
		t.Fatal("unreachable")
	}
	req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(good))
	req.RemoteAddr = "198.51.100.9:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("other address: %d %s", rec.Code, rec.Body)
	}
}

// Guessing one account from many addresses stays under every per-address
// limit; the per-user guard is what stops it.
func TestPasswordSignInUserGuardAcrossAddresses(t *testing.T) {
	t.Setenv("HAVEN_LOGIN_USER_MAX", "3")
	_, h := newAuthServer(t, "")
	login := func(ip, user, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"`+user+`","password":"`+pass+`"}`))
		req.RemoteAddr = ip + ":1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if w := login(ip, "admin", "nope"); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	// A fourth address, never seen before, is refused for the same account,
	// even with the right password: otherwise the guard would not slow a guesser.
	w := login("198.51.100.4", "ADMIN", "correct horse battery")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("fourth address: %d %v", w.Code, w.Header())
	}
	// Another account from a fresh address is unaffected.
	if w := login("198.51.100.5", "someone-else", "nope"); w.Code != 401 {
		t.Fatalf("other account: %d", w.Code)
	}
}

func TestUserGuardCanBeDisabledAndIgnoresNonsense(t *testing.T) {
	t.Setenv("HAVEN_LOGIN_USER_MAX", "0")
	if auth.UserGuardFromEnv() != nil {
		t.Fatal("0 should disable the per-user guard")
	}
	t.Setenv("HAVEN_LOGIN_USER_MAX", "-4")
	if auth.UserGuardFromEnv() == nil {
		t.Fatal("a nonsense value should fall back to the default")
	}
	var g *auth.Guard // disabled guard: no panics, never blocks
	g.Fail("u:x")
	g.Succeed("u:x")
	if _, b := g.Blocked("u:x"); b {
		t.Fatal("nil guard blocked")
	}
}

func TestProxyHeaderIsIgnoredUnlessTrusted(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.7:1"
	req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
	if got := clientIP(req); got != "192.0.2.7" {
		t.Fatalf("untrusted header used: %s", got)
	}
	t.Setenv("HAVEN_TRUST_PROXY", "true")
	// One trusted proxy appended 10.0.0.1, the address it saw: that is the client.
	if got := clientIP(req); got != "10.0.0.1" {
		t.Fatalf("trusted header ignored: %s", got)
	}
}

// A caller can prepend anything to X-Forwarded-For; only what the proxies we
// run appended counts. Rotating the prepended value must not change the
// address a sign-in is throttled and audited under.
func TestForwardedForPrependedByClientIsIgnored(t *testing.T) {
	t.Setenv("HAVEN_TRUST_PROXY", "true")
	for _, spoof := range []string{"198.51.100.1", "198.51.100.2", "10.0.0.5", "not-an-ip", "::1"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.7:1"
		req.Header.Set("X-Forwarded-For", spoof+", 203.0.113.9")
		if got := clientIP(req); got != "203.0.113.9" {
			t.Fatalf("prepended %q changed the client address to %s", spoof, got)
		}
	}
}

func TestForwardedForHopsAndFallbacks(t *testing.T) {
	t.Setenv("HAVEN_TRUST_PROXY", "true")
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.7:1"
	// CDN (198.51.100.20) then ingress (10.0.0.1) in front of Haven; the client is 203.0.113.9.
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9, 198.51.100.20")
	t.Setenv("HAVEN_TRUST_PROXY_HOPS", "2")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("two hops: %s", got)
	}
	// Several header lines are one list.
	req.Header.Del("X-Forwarded-For")
	req.Header.Add("X-Forwarded-For", "6.6.6.6")
	req.Header.Add("X-Forwarded-For", "203.0.113.9")
	t.Setenv("HAVEN_TRUST_PROXY_HOPS", "1")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("split header lines: %s", got)
	}
	// Fewer entries than trusted hops, or no header: the connection's address.
	t.Setenv("HAVEN_TRUST_PROXY_HOPS", "3")
	if got := clientIP(req); got != "192.0.2.7" {
		t.Fatalf("short header: %s", got)
	}
	req.Header.Del("X-Forwarded-For")
	t.Setenv("HAVEN_TRUST_PROXY_HOPS", "1")
	if got := clientIP(req); got != "192.0.2.7" {
		t.Fatalf("no header: %s", got)
	}
	// Nonsense hop counts mean one.
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	for _, v := range []string{"0", "-2", "x", ""} {
		t.Setenv("HAVEN_TRUST_PROXY_HOPS", v)
		if got := clientIP(req); got != "203.0.113.9" {
			t.Fatalf("hops %q: %s", v, got)
		}
	}
}

func TestProvidersReportSSOOnlyAndNotice(t *testing.T) {
	idp := fakeIdP(t, nil, nil, 0)
	_, h := newAuthServer(t, idp.URL)
	t.Setenv("HAVEN_OIDC_SSO_ONLY", "true")
	t.Setenv("HAVEN_OIDC_PROVIDER_NAME", "Zyvor")
	t.Setenv("HAVEN_LOGIN_NOTICE", "  Maintenance at 22:00 UTC. ")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/auth/providers", nil))
	var got map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got["ssoOnly"] != true || got["providerName"] != "Zyvor" || got["notice"] != "Maintenance at 22:00 UTC." {
		t.Fatalf("%v", got)
	}
}

func TestLogoutEndsProviderSessionWhenAsked(t *testing.T) {
	idp := fakeIdP(t, map[string]any{"preferred_username": "alice"}, map[string]any{}, 0)
	s, h := newAuthServer(t, idp.URL)
	_ = s
	loc := callback(h, "code=c&state=st").Header().Get("Location")
	_ = loc
	out := func() *httptest.ResponseRecorder {
		// the session is revoked by each logout, so sign in again every time
		loc := callback(h, "code=c&state=st").Header().Get("Location")
		tok := strings.TrimSuffix(strings.TrimPrefix(loc, "/login#haven_token="), "&sso=1")
		tok, _ = url.QueryUnescape(tok)
		return post(h, "/api/v1/auth/logout", "", map[string]string{"Authorization": "Bearer " + tok})
	}
	if w := out(); w.Code != 204 {
		t.Fatalf("default logout: %d", w.Code)
	}
	t.Setenv("HAVEN_OIDC_IDP_LOGOUT", "true")
	w := out()
	var got map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	u, err := url.Parse(got["endSessionUrl"])
	if w.Code != 200 || err != nil || !strings.HasSuffix(u.Path, "/logout") || u.Query().Get("id_token_hint") == "" ||
		u.Query().Get("post_logout_redirect_uri") != "http://example.com/login" || u.Query().Get("client_id") != "haven-console" {
		t.Fatalf("%d %v", w.Code, got)
	}
}
