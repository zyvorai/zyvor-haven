// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/zyvorai/haven/internal/auth"
)

func (s *Server) AuthProviders(w http.ResponseWriter, r *http.Request) {
	_, _, hasLocal := auth.LocalCreds()
	oidc := map[string]any{"enabled": false}
	if s.oidcEnabled() {
		oidc = map[string]any{
			"enabled":   true,
			"login_url": "/api/v1/auth/oidc/login",
			"issuer":    s.oidcIssuer(),
			"client_id": oidcClientID(),
		}
	}
	ssoOnly := oidc["enabled"] == true && envTrue("HAVEN_OIDC_SSO_ONLY")
	writeJSON(w, http.StatusOK, map[string]any{
		"ssoOnly":      ssoOnly,
		"providerName": firstNonEmpty(os.Getenv("HAVEN_OIDC_PROVIDER_NAME"), "Haven"),
		"notice":       strings.TrimSpace(os.Getenv("HAVEN_LOGIN_NOTICE")),
		"local": map[string]any{
			"enabled": true,
			"default_username": firstNonEmpty(
				os.Getenv("HAVEN_CONSOLE_USER"),
				"admin",
			),
		},
		"lab": map[string]any{
			"operator_login": auth.LabDemoEnabled(),
			"hint":           "demo / demo",
		},
		"oidc":          oidc,
		"saml":          map[string]any{"enabled": false},
		"hasLocalCreds": hasLocal,
	})
}

func (s *Server) AuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	user := strings.TrimSpace(body.Username)
	pass := body.Password
	if user == "" || pass == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and password required"})
		return
	}

	ip := clientIP(r)
	keys := []string{"ip:" + ip, "ip:" + ip + "|u:" + strings.ToLower(user)}
	ukey := userGuardKey(user)
	wait, blocked := s.Guard.Blocked(keys...)
	if uw, ub := s.UserGuard.Blocked(ukey); ub && uw > wait {
		wait, blocked = uw, true
	}
	if blocked {
		secs := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.audit(r, "login.blocked", user, "password", "")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many failed sign-in attempts", "retryAfter": secs})
		return
	}
	var method, role string
	switch {
	case auth.MatchLabDemo(user, pass):
		method = "lab"
		role = "operator"
	case s.Auth != nil && s.Auth.MatchLocal(user, pass):
		method = "local"
		role = "admin"
	default:
		var url string
		if s.Backend != nil {
			url, _ = s.Backend.Config()
		}
		if url == "" || s.Backend.Reconfigure(r.Context(), url, user, pass) != nil {
			s.Guard.Fail(keys...)
			s.UserGuard.Fail(ukey)
			s.audit(r, "login.failure", user, "password", "")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
			return
		}
		method = "idp"
		role = "admin"
	}

	if s.Auth == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth store unavailable"})
		return
	}
	s.Guard.Succeed(keys[1])
	s.UserGuard.Succeed(ukey)
	s.audit(r, "login.success", user, method, "")
	sess := s.Auth.Issue(user, role, method)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":     sess.Token,
		"user":      sess.User,
		"role":      sess.Role,
		"auth":      sess.Auth,
		"expiresAt": sess.ExpiresAt,
	})
}

func (s *Server) AuthSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":      sess.User,
		"role":      sess.Role,
		"auth":      sess.Auth,
		"expiresAt": sess.ExpiresAt,
		"mode":      "haven",
	})
}

// AuthLogout ends the console session. For an SSO session with
// HAVEN_OIDC_IDP_LOGOUT on, it answers 200 {"endSessionUrl": ...}: the page
// then sends the browser to the identity server to end its session too (the
// id_token_hint never reaches the page's own JavaScript state, only this URL).
func (s *Server) AuthLogout(w http.ResponseWriter, r *http.Request) {
	tok := bearerToken(r)
	var sess auth.Session
	var had bool
	if tok != "" && s.Auth != nil {
		sess, had = s.Auth.Get(tok)
		s.Auth.Revoke(tok)
	}
	if had {
		s.audit(r, "logout", sess.User, sess.Auth, "")
		if sess.Auth == "oidc" && sess.IDToken != "" && envTrue("HAVEN_OIDC_IDP_LOGOUT") {
			if u := s.endSessionURL(r, sess.IDToken); u != "" {
				writeJSON(w, http.StatusOK, map[string]string{"endSessionUrl": u})
				return
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// ChangeConsolePassword updates the local Haven console sign-in password
// (in-memory until restart; does not change lab demo/demo).
func (s *Server) ChangeConsolePassword(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var body struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(body.NewPassword) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password must be at least 8 characters"})
		return
	}
	if s.Auth == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth store unavailable"})
		return
	}
	user := sess.User
	if auth.MatchLabDemo(user, body.CurrentPassword) {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "lab demo account cannot change password — use the identity server admin or set HAVEN_CONSOLE_PASSWORD",
		})
		return
	}
	okCreds := s.Auth.MatchLocal(user, body.CurrentPassword) || auth.MatchLocal(user, body.CurrentPassword)
	if !okCreds {
		if url, _ := s.Backend.Config(); url != "" {
			if err := s.Backend.Reconfigure(r.Context(), url, user, body.CurrentPassword); err == nil {
				okCreds = true
			}
		}
	}
	if !okCreds {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password is incorrect"})
		return
	}
	s.Auth.SetLocalCreds(user, body.NewPassword)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": user,
		"note": "Console password updated for this process. Persist via HAVEN_CONSOLE_PASSWORD / secret for restarts.",
	})
}

func (s *Server) sessionFromRequest(r *http.Request) (auth.Session, bool) {
	if s.Auth == nil {
		return auth.Session{}, false
	}
	tok := bearerToken(r)
	if tok == "" {
		return auth.Session{}, false
	}
	return s.Auth.Get(tok)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func requireAuth(s *Server, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.sessionFromRequest(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// userGuardKey is the per-user-name throttle key. The name is caller-chosen, so
// it is lower-cased and cut short to keep the table bounded.
func userGuardKey(user string) string {
	u := strings.ToLower(user)
	if len(u) > 128 {
		u = u[:128]
	}
	return "u:" + u
}

// ConsoleAccess reports, read-only, how single sign-on access to this console is
// gated: how many admin groups and roles are configured (names are not
// returned) and whether the local-development opt-in is on. The first-run
// checklist on the Command Deck reads it.
func (s *Server) ConsoleAccess(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"adminGroups":  len(oidcAdminGroups()),
		"adminRoles":   len(oidcAdminRoles()),
		"allowAnyUser": s.allowAnyUser(),
		"ssoEnabled":   s.oidcEnabled(),
		"gate":         s.gateState(), // closed | allow-any-user | role-based
	})
}
