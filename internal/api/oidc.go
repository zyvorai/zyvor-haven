// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/zyvorai/haven/internal/auth"
	"github.com/zyvorai/haven/internal/idp"
)

const (
	oidcVerifierCookie = "haven_oidc_verifier"
	oidcStateCookie    = "haven_oidc_state"
)

type oidcDiscovery struct {
	Issuer        string `json:"issuer"`
	AuthEndpoint  string `json:"authorization_endpoint"`
	TokenEndpoint string `json:"token_endpoint"`
	Userinfo      string `json:"userinfo_endpoint"`
	EndSession    string `json:"end_session_endpoint"`
}

// The issuer layout is <url>/realms/<realm>; the OIDC code path needs nothing
// beyond the standard endpoints (no /admin, no master realm).
func oidcIssuerFrom(baseURL string) string {
	if v := strings.TrimSpace(os.Getenv("HAVEN_OIDC_ISSUER")); v != "" {
		return strings.TrimRight(v, "/")
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	return base + "/realms/" + idp.BootstrapRealm()
}

func (s *Server) liveIdentityServerURL() string {
	if s.Backend == nil {
		return ""
	}
	url, _ := s.Backend.Config()
	return strings.TrimRight(url, "/")
}

func (s *Server) oidcIssuer() string {
	return oidcIssuerFrom(s.liveIdentityServerURL())
}

func oidcClientID() string {
	if v := strings.TrimSpace(os.Getenv("HAVEN_OIDC_CLIENT_ID")); v != "" {
		return v
	}
	return "haven-console"
}

func (s *Server) oidcEnabled() bool {
	return s.oidcIssuer() != ""
}

// ConsolePublicURL is the address the operator says the console is served at
// (HAVEN_CONSOLE_PUBLIC_URL), without a trailing slash. Empty when unset.
func ConsolePublicURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("HAVEN_CONSOLE_PUBLIC_URL")), "/")
}

// publicBase is the console's address as the browser sees it. Without
// HAVEN_CONSOLE_PUBLIC_URL it is read from the request, whose headers any
// caller can choose: never register a redirect URI from it without a session.
func (s *Server) publicBase(r *http.Request) string {
	if u := ConsolePublicURL(); u != "" {
		return u
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = fh
	}
	return scheme + "://" + host
}

func (s *Server) requestSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// oidcSetupError explains a failed console client setup. A 404 almost always
// means the realm does not exist on the identity server (HAVEN_BOOTSTRAP_REALM
// names a different realm than the one it runs, e.g. "demo" under haven-idp dev).
func oidcSetupError(err error, realm string) string {
	msg := "OIDC client setup failed: " + err.Error()
	if se := idp.AsStatus(err); se != nil && se.Code == http.StatusNotFound {
		return msg + fmt.Sprintf(" — the realm %q may not exist on the identity server; set HAVEN_BOOTSTRAP_REALM to the realm it runs (for haven-idp dev, its --realm)", realm)
	}
	return msg + " — reconnect the identity server in Settings"
}

func (s *Server) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	issuer := s.oidcIssuer()
	if issuer == "" {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error": "OIDC is not configured — connect the identity server in Settings or set HAVEN_OIDC_ISSUER",
		})
		return
	}

	// Default closed: do not send anyone through the identity server to be
	// refused afterwards. The callback checks again (oidcAdminAllowed).
	if s.oidcGateClosed() {
		s.ssoFail(w, r, "admin_not_configured", "", "no admin group or role configured (HAVEN_OIDC_ADMIN_GROUPS / HAVEN_OIDC_ADMIN_ROLES) and HAVEN_CONSOLE_ALLOW_ANY_USER is not set or not honored (identity server is not loopback)")
		return
	}

	// Only Provider methods are used here, so this path works for any backend.
	if c := s.backendClient(); c != nil {
		realm := idp.BootstrapRealm()
		// This route is public: only the operator's configured address is
		// registered, never one taken from the request.
		if base := ConsolePublicURL(); base != "" {
			if err := c.EnsureHavenConsoleClient(r.Context(), realm, base); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": oidcSetupError(err, realm)})
				return
			}
		}
		if auth.LabDemoEnabled() {
			_ = c.EnsureUserPassword(r.Context(), realm, "demo", "demo")
		}
	}

	disc, err := s.fetchOIDCDiscovery(r, issuer)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "OIDC discovery failed: " + err.Error()})
		return
	}
	authURL := disc.AuthEndpoint
	if authURL == "" {
		authURL = issuer + "/protocol/openid-connect/auth"
	}
	target, err := url.Parse(authURL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid authorization endpoint"})
		return
	}

	verifier := randomURLToken(32)
	state := randomURLToken(24)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	secure := s.requestSecure(r)
	// #nosec G124 -- HttpOnly always; Lax is required for the IdP redirect back; Secure follows the request scheme for HTTP dev installs
	http.SetCookie(w, &http.Cookie{Name: oidcVerifierCookie, Value: verifier, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: 600})
	// #nosec G124 -- same attributes as the verifier cookie above
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: state, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure, MaxAge: 600})

	q := target.Query()
	q.Set("client_id", oidcClientID())
	q.Set("response_type", "code")
	scope := "openid profile email"
	if len(oidcAdminGroups()) > 0 {
		scope += " groups" // the ID token then carries the user's groups (the client must be opted in, docs/console.md)
	}
	q.Set("scope", scope)
	q.Set("redirect_uri", s.publicBase(r)+"/api/v1/auth/oidc/callback")
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// ssoFail ends an SSO attempt: it drops the PKCE cookies, records the event and
// sends the browser back to the sign-in page with a short code that the page
// turns into a sentence (denied, state, unavailable, exchange, token,
// no_access, admin_not_configured). The detail goes to the log only, never into the URL.
func (s *Server) ssoFail(w http.ResponseWriter, r *http.Request, code, user, detail string) {
	secure := s.requestSecure(r)
	for _, name := range []string{oidcVerifierCookie, oidcStateCookie} {
		// #nosec G124 -- expiring the PKCE cookies; Secure follows the request scheme
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure})
	}
	s.audit(r, "sso.failure", user, "oidc", code+": "+detail)
	http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if errMsg := r.URL.Query().Get("error"); errMsg != "" {
		code := "denied"
		if errMsg == "temporarily_unavailable" || errMsg == "server_error" {
			code = "unavailable"
		}
		s.ssoFail(w, r, code, "", errMsg)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	wantState, _ := r.Cookie(oidcStateCookie)
	verifierCookie, _ := r.Cookie(oidcVerifierCookie)
	switch {
	case code == "":
		s.ssoFail(w, r, "state", "", "missing authorization code")
		return
	case wantState == nil || wantState.Value == "" || state == "" || wantState.Value != state:
		s.ssoFail(w, r, "state", "", "state does not match the cookie")
		return
	case verifierCookie == nil || verifierCookie.Value == "":
		s.ssoFail(w, r, "state", "", "missing PKCE verifier cookie")
		return
	}

	issuer := s.oidcIssuer()
	disc, err := s.fetchOIDCDiscovery(r, issuer)
	if err != nil {
		s.ssoFail(w, r, "unavailable", "", "discovery: "+err.Error())
		return
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.publicBase(r)+"/api/v1/auth/oidc/callback")
	form.Set("client_id", oidcClientID())
	form.Set("code_verifier", verifierCookie.Value)

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		s.ssoFail(w, r, "exchange", "", err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.ssoFail(w, r, "unavailable", "", "token exchange: "+err.Error())
		return
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		// The body is the identity server's error JSON: logged, never shown.
		s.ssoFail(w, r, "exchange", "", fmt.Sprintf("token endpoint HTTP %d: %.200s", res.StatusCode, sanitizeLog(string(body))))
		return
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		s.ssoFail(w, r, "token", "", "token response is not JSON")
		return
	}

	user := oidcPreferredUser(tok.IDToken, tok.AccessToken, disc.Userinfo, r)
	if user == "" {
		user = "oidc-user"
	}
	if !s.oidcAdminAllowed(tok.IDToken, tok.AccessToken) {
		if s.oidcGateClosed() {
			s.ssoFail(w, r, "admin_not_configured", user, "no admin group or role configured and HAVEN_CONSOLE_ALLOW_ANY_USER is not set or not honored (identity server is not loopback)")
			return
		}
		s.ssoFail(w, r, "no_access", user, "no admin group or role in the token")
		return
	}
	if s.Auth == nil {
		s.ssoFail(w, r, "exchange", user, "auth store unavailable")
		return
	}
	sess := s.Auth.Issue(user, "admin", "oidc")
	s.Auth.SetIDToken(sess.Token, tok.IDToken)
	s.audit(r, "sso.success", user, "oidc", "")

	secure := s.requestSecure(r)
	// #nosec G124 -- expiring the PKCE cookies; Secure follows the request scheme
	http.SetCookie(w, &http.Cookie{Name: oidcVerifierCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure})
	// #nosec G124 -- same attributes as the verifier cookie above
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure})

	// The Bearer token travels in the URL fragment: a fragment is never sent to
	// a server, so it stays out of access logs and Referer headers (a query
	// string would not).
	http.Redirect(w, r, "/login#haven_token="+url.QueryEscape(sess.Token)+"&sso=1", http.StatusFound)
}

// oidcAdminGroups and oidcAdminRoles are the identity-server groups and realm
// roles whose members may use the console. The gate is closed by default:
// with both empty nobody may sign in through SSO unless the operator opted in
// to "any user of the realm" with HAVEN_CONSOLE_ALLOW_ANY_USER=true (local
// development only, see docs/console.md).
//
// The effective lists are the environment's plus the ones saved in
// HAVEN_CONSOLE_ACCESS_FILE (accessfile.go).
func oidcAdminGroups() []string {
	st, _ := fileSettings()
	return union(envGroups(), st.AdminGroups)
}

func oidcAdminRoles() []string {
	st, _ := fileSettings()
	return union(envRoles(), st.AdminRoles)
}

// oidcAnyUserRequested reports whether HAVEN_CONSOLE_ALLOW_ANY_USER is set.
// It is only a request: it is honored only for a loopback identity server
// (allowAnyUser).
func oidcAnyUserRequested() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HAVEN_CONSOLE_ALLOW_ANY_USER"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// isLoopbackURL reports whether the host of rawURL is localhost or a loopback
// IP literal (127.0.0.0/8, ::1). Names are not resolved: a DNS name that merely
// points at 127.0.0.1 is not trusted. An empty or unparsable URL is not loopback.
func isLoopbackURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// anyUserHonored reports whether the dev opt-in may take effect: the identity
// server URL and the OIDC issuer must both be loopback. It stops a stray
// HAVEN_CONSOLE_ALLOW_ANY_USER=true from making every user of a real
// identity server a console administrator.
func anyUserHonored(idpURL string) bool {
	if !oidcAnyUserRequested() || accessFileBroken() {
		return false
	}
	if strings.TrimSpace(idpURL) != "" && !isLoopbackURL(idpURL) {
		return false
	}
	return isLoopbackURL(oidcIssuerFrom(idpURL))
}

// allowAnyUser is the dev opt-in as seen by this server's live identity URL.
func (s *Server) allowAnyUser() bool { return anyUserHonored(s.liveIdentityServerURL()) }

// oidcGateClosed is true when no admin group or role is configured and the
// dev opt-in is absent or not honored: SSO sign-in is refused with
// "admin_not_configured".
func (s *Server) oidcGateClosed() bool {
	return len(oidcAdminGroups()) == 0 && len(oidcAdminRoles()) == 0 && !s.allowAnyUser()
}

// AdminGateWarning is the line haven-console logs at startup when the SSO admin
// gate is closed (nobody can sign in) or wide open (HAVEN_CONSOLE_ALLOW_ANY_USER
// without a group or role on a loopback identity server). idpURL is the
// identity server URL (HAVEN_IDP_URL). It is empty when a group or role is
// configured.
func AdminGateWarning(idpURL string) string {
	if len(oidcAdminGroups()) > 0 || len(oidcAdminRoles()) > 0 {
		return ""
	}
	if oidcAnyUserRequested() {
		if anyUserHonored(idpURL) {
			return "WARN: HAVEN_CONSOLE_ALLOW_ANY_USER is set and no admin group or role is configured: EVERY user of the identity server's realm can sign in to this console as an administrator. Use this for local development only. Set HAVEN_OIDC_ADMIN_GROUPS or HAVEN_OIDC_ADMIN_ROLES instead (docs/console.md, \"Who may sign in\")."
		}
		return "ERROR: HAVEN_CONSOLE_ALLOW_ANY_USER is set but IGNORED: the identity server (" + oidcIssuerFrom(idpURL) + ") is not a loopback host (127.0.0.0/8, ::1, localhost), and this opt-in is honored for local development only. Single sign-on sign-in stays refused. Set HAVEN_OIDC_ADMIN_GROUPS or HAVEN_OIDC_ADMIN_ROLES (docs/console.md, \"Who may sign in\")."
	}
	return "WARN: no console admin is configured (HAVEN_OIDC_ADMIN_GROUPS and HAVEN_OIDC_ADMIN_ROLES are empty), so single sign-on sign-in is refused. Set one of them (docs/console.md, \"Who may sign in\"); for local development only, HAVEN_CONSOLE_ALLOW_ANY_USER=true lets any realm user in (loopback identity server only)."
}

func splitList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// oidcAdminAllowed checks the group claim of the ID token and the realm roles of
// the access token (both come straight from the token endpoint over the
// server-to-server call, so they are decoded, not re-verified).
func (s *Server) oidcAdminAllowed(idToken, accessToken string) bool {
	groups, roles := oidcAdminGroups(), oidcAdminRoles()
	if len(groups) == 0 && len(roles) == 0 {
		return s.allowAnyUser()
	}
	have := map[string]bool{}
	for _, g := range stringList(jwtClaims(idToken)["groups"]) {
		have["g:"+strings.TrimPrefix(g, "/")] = true
	}
	if ra, ok := jwtClaims(accessToken)["realm_access"].(map[string]any); ok {
		for _, r := range stringList(ra["roles"]) {
			have["r:"+r] = true
		}
	}
	for _, g := range groups {
		if have["g:"+strings.TrimPrefix(g, "/")] {
			return true
		}
	}
	for _, r := range roles {
		if have["r:"+r] {
			return true
		}
	}
	return false
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func jwtClaims(jwt string) map[string]any {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	return claims
}

// endSessionURL is where the browser goes to end its identity-server session
// (OIDC RP-Initiated Logout), or "" when the server does not offer it.
func (s *Server) endSessionURL(r *http.Request, idToken string) string {
	disc, err := s.fetchOIDCDiscovery(r, s.oidcIssuer())
	if err != nil || disc.EndSession == "" {
		return ""
	}
	u, err := url.Parse(disc.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("id_token_hint", idToken)
	q.Set("client_id", oidcClientID())
	q.Set("post_logout_redirect_uri", s.publicBase(r)+"/login")
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) fetchOIDCDiscovery(r *http.Request, issuer string) (oidcDiscovery, error) {
	var out oidcDiscovery
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return out, fmt.Errorf("issuer not configured")
	}
	u := issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		return out, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return out, fmt.Errorf("discovery HTTP %d: %s", res.StatusCode, string(b))
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return out, err
	}
	if issuerURL, err := url.Parse(issuer); err == nil && issuerURL.Host != "" {
		rewrite := func(ep string) string {
			u, err := url.Parse(ep)
			if err != nil || u.Host == "" {
				return ep
			}
			if u.Hostname() == issuerURL.Hostname() && u.Host != issuerURL.Host {
				u.Host = issuerURL.Host
				u.Scheme = issuerURL.Scheme
				return u.String()
			}
			return ep
		}
		out.AuthEndpoint = rewrite(out.AuthEndpoint)
		out.TokenEndpoint = rewrite(out.TokenEndpoint)
		out.Userinfo = rewrite(out.Userinfo)
		out.EndSession = rewrite(out.EndSession)
	}
	return out, nil
}

func oidcPreferredUser(idToken, accessToken, userinfoURL string, r *http.Request) string {
	if claims := decodeJWTClaims(idToken); claims != nil {
		if u := firstNonEmpty(claims["preferred_username"], claims["email"], claims["sub"]); u != "" {
			return u
		}
	}
	if accessToken != "" && userinfoURL != "" {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, userinfoURL, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+accessToken)
			if res, err := http.DefaultClient.Do(req); err == nil {
				defer func() { _ = res.Body.Close() }()
				var info map[string]any
				if json.NewDecoder(res.Body).Decode(&info) == nil {
					return firstNonEmpty(
						asString(info["preferred_username"]),
						asString(info["email"]),
						asString(info["sub"]),
					)
				}
			}
		}
	}
	return ""
}

func asString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func decodeJWTClaims(jwt string) map[string]string {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	out := map[string]string{}
	for k, v := range claims {
		switch t := v.(type) {
		case string:
			out[k] = t
		}
	}
	return out
}
