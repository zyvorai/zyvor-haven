// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/zyvorai/haven/internal/idmodel"
	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/posture"
)

// ---- posture and findings (Admin API, or the console when configured) ----

func (h *Haven) localReport(ctx context.Context, wanted string, includeAdmin bool) (posture.Report, error) {
	var all []idp.Realm
	if err := h.get(ctx, "/realms", nil, &all); err != nil {
		return posture.Report{}, err
	}
	var sel []idp.Realm
	clients := map[string][]idmodel.Client{}
	for _, r := range all {
		if wanted != "" && r.Realm != wanted {
			continue
		}
		if wanted == "" && r.Realm == h.P.AdminRealm && !includeAdmin {
			continue
		}
		var cs []idp.Client
		if err := h.get(ctx, "/realms/"+esc(r.Realm)+"/clients", nil, &cs); err != nil {
			return posture.Report{}, err
		}
		sel = append(sel, r)
		clients[r.Realm] = idmodel.FromClients(cs)
	}
	if wanted != "" && len(sel) == 0 {
		return posture.Report{}, fmt.Errorf("realm %q not found", short(wanted))
	}
	return posture.Evaluate(idmodel.FromRealms(sel), clients, posture.Options{}), nil
}

func (h *Haven) posture(ctx context.Context, realm string, includeAdmin bool) (any, error) {
	if realm != "" && !realmRe.MatchString(realm) {
		return nil, fmt.Errorf("invalid realm name %q", short(realm))
	}
	if h.Console != nil {
		q := url.Values{}
		if realm != "" {
			q.Set("realm", realm)
		}
		if includeAdmin {
			q.Set("includeMaster", "1")
		}
		var out map[string]any
		if err := h.Console.JSON(ctx, http.MethodGet, "/api/v1/security/posture", q, nil, nil, &out); err != nil {
			return nil, err
		}
		out["source"] = "console /api/v1/security/posture"
		markUnassessed(out)
		return out, nil
	}
	rep, err := h.localReport(ctx, realm, includeAdmin)
	if err != nil {
		return nil, err
	}
	var repMap map[string]any
	if b, err := json.Marshal(rep); err == nil {
		_ = json.Unmarshal(b, &repMap)
	}
	if repMap == nil {
		return map[string]any{"source": "computed from the Admin API (console not configured)", "report": rep}, nil
	}
	markUnassessed(repMap)
	return map[string]any{"source": "computed from the Admin API (console not configured)", "report": repMap}, nil
}

// markUnassessed stops a report that assessed no realm from reading as a perfect
// score: with only the admin realm (a dev stack, which the tool leaves out unless
// include_admin_realm is set) there is nothing to grade, and "100 / A" would mislead.
// It looks at the report itself and at a nested "report" object.
func markUnassessed(m map[string]any) {
	if inner, ok := m["report"].(map[string]any); ok {
		markUnassessed(inner)
	}
	if n, ok := m["realmCount"].(float64); !ok || n != 0 {
		return
	}
	m["grade"] = "n/a"
	m["score"] = nil
	m["note"] = "no application realms were assessed (only the admin realm exists, and it is left out unless include_admin_realm is true); this is not a clean bill of health"
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func (h *Haven) findings(ctx context.Context, realm, minSev, rule string) (any, error) {
	if realm != "" && !realmRe.MatchString(realm) {
		return nil, fmt.Errorf("invalid realm name %q", short(realm))
	}
	rep, err := h.localReport(ctx, realm, false)
	if err != nil {
		return nil, err
	}
	min := severityRank[minSev]
	out := []posture.Finding{}
	for _, f := range rep.Findings {
		if severityRank[string(f.Severity)] < min || (rule != "" && !strings.EqualFold(f.RuleID, rule)) {
			continue
		}
		out = append(out, f)
	}
	return map[string]any{"score": rep.Score, "grade": rep.Grade, "counts": rep.Counts, "findings": out, "count": len(out),
		"note": "computed with the haven-audit engine over the live realm; accepted-risk waivers and policy files are not applied"}, nil
}

// ---- console-only tools ----

func (h *Haven) consoleGet(ctx context.Context, path string, q url.Values) (any, error) {
	c, err := h.console()
	if err != nil {
		return nil, err
	}
	var out any
	return out, c.JSON(ctx, http.MethodGet, path, q, nil, nil, &out)
}

func (h *Haven) consoleTools() []Tool {
	return []Tool{
		{Name: "list_recovery_points", Description: "Time Machine recovery points (immutable realm snapshots): id, realm, time, reason, counts. Needs the console API.",
			Schema: obj(props{"realm": str("Only this realm.")}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				q := url.Values{}
				if a.Realm != "" {
					if !realmRe.MatchString(a.Realm) {
						return nil, errors.New("invalid realm name")
					}
					q.Set("realm", a.Realm)
				}
				return h.consoleGet(ctx, "/api/v1/time-machine/snapshots", q)
			}},
		{Name: "recovery_point_diff", Description: "Drift of the live realm against a recovery point: clients, users, roles, groups, identity providers and access bindings added, removed or changed since. Needs the console API.",
			Schema: obj(props{"id": str("Recovery point id from list_recovery_points.")}, "id"),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct{ ID string }
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.ID) {
					return nil, errors.New("invalid recovery point id")
				}
				return h.consoleGet(ctx, "/api/v1/time-machine/snapshots/"+esc(a.ID)+"/diff", nil)
			}},
		{Name: "access_review_report", Description: "Access Review: privileged and stale accounts, break-glass coverage. Read-only; it records no decision. Needs the console API.",
			Schema: obj(props{"realm": str("Realm to review."), "break_glass": str("Comma-separated break-glass usernames to check coverage for.")}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm      string
					BreakGlass string `json:"break_glass"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				q := url.Values{}
				if a.Realm != "" {
					if !realmRe.MatchString(a.Realm) {
						return nil, errors.New("invalid realm name")
					}
					q.Set("realm", a.Realm)
				}
				if a.BreakGlass != "" {
					q.Set("breakGlass", a.BreakGlass)
				}
				return h.consoleGet(ctx, "/api/v1/access-review", q)
			}},
		{Name: "credential_inventory", Description: "Credential Center: every confidential client secret with rotation age and whether rotation is due. Metadata only, never a secret. Needs the console API.",
			Schema: obj(props{}),
			Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
				return h.consoleGet(ctx, "/api/v1/credentials", nil)
			}},
	}
}

// ---- products ----

// Preset is the OIDC client shape a Zyvor product expects. The redirect paths
// come from each product's own SSO documentation; check them against the
// version you run.
type Preset struct {
	Product      string
	Type         string // spa | native | web | service | device
	ClientID     string
	RedirectPath []string // appended to the product's base URL
	LogoutPath   string
	Note         string
}

var presets = []Preset{
	{"kryton", "web", "kryton-console", []string{"/api/v1/auth/sso/callback"}, "", "KRYTON_OIDC_REDIRECT_URL must equal this exactly. Confidential client; give Kryton the secret as KRYTON_OIDC_CLIENT_SECRET_FILE."},
	{"kairon", "web", "kairon-ui", []string{"/api/v1/auth/oidc/callback"}, "", "ui.oidc.redirectURL must equal this exactly. Confidential client."},
	{"veyron", "spa", "veyron-console", []string{"/console"}, "", "VEYRON_OIDC_REDIRECT_URIS must list this; Veyron's console uses authorization code with PKCE and the backend exchanges the code. Public client."},
	{"fluxvm", "web", "fluxvm-central", []string{"/auth/callback"}, "", "The redirect URI is {public-url}/auth/callback (central --public-url). Confidential client."},
}

func presetFor(product string) (Preset, bool) {
	for _, p := range presets {
		if strings.EqualFold(p.Product, strings.TrimSpace(product)) {
			return p, true
		}
	}
	return Preset{}, false
}

func presetSummaries() []map[string]any {
	out := []map[string]any{}
	for _, p := range presets {
		out = append(out, map[string]any{"product": p.Product, "clientType": p.Type, "defaultClientId": p.ClientID,
			"redirectPaths": p.RedirectPath, "note": p.Note})
	}
	return out
}

// ---- redirect and origin validation ----

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

// checkRedirect accepts exact https URIs, http only on loopback, and (for
// native clients) private-use schemes such as com.example.app:/cb. Wildcards,
// fragments and script-ish schemes never.
func checkRedirect(raw, ctype string) error {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "*\x00\r\n\t ") {
		return fmt.Errorf("redirect URI %q is empty, too long, or contains a wildcard or whitespace; use exact URIs", short(raw))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("redirect URI %q is not a valid absolute URI without fragment or credentials", short(raw))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Hostname() == "" {
			return fmt.Errorf("redirect URI %q has no host", short(raw))
		}
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect URI %q uses plain http; only localhost and loopback may (use https)", short(raw))
		}
	case "javascript", "data", "vbscript", "file", "blob", "about":
		return fmt.Errorf("redirect URI %q uses a forbidden scheme", short(raw))
	default:
		if ctype != "native" {
			return fmt.Errorf("redirect URI %q: custom schemes are only for native clients", short(raw))
		}
	}
	return nil
}

func checkOrigin(raw string) error {
	u, err := url.Parse(raw)
	if raw == "" || strings.Contains(raw, "*") || err != nil || !secureOrigin(u) || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return fmt.Errorf("web origin %q must be an exact https origin (scheme://host[:port]) with no wildcard", short(raw))
	}
	return nil
}

// secureOrigin: https, or http on a loopback host.
func secureOrigin(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// protectedClient reports clients no MCP tool may change or delete, even with
// --manage-all: Haven's own admin and console clients, the inert clients that
// back agent and workload identities, and the Keycloak-style built-ins.
func protectedClient(id string) bool {
	switch id {
	case "haven-admin", "haven-console", "dev-playground":
		return true
	}
	return posture.IsBuiltInClient(id) || strings.HasPrefix(id, "agent-") || strings.HasPrefix(id, "wl-")
}
