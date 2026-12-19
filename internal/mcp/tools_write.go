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
	"os"
	"strings"

	"github.com/zyvorai/haven/internal/idp"
)

// createClientArgs are the arguments of create_client.
type createClientArgs struct {
	Realm        string   `json:"realm"`
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	RedirectURIs []string `json:"redirect_uris"`
	WebOrigins   []string `json:"web_origins"`
	SecretFile   string   `json:"secret_file"`
	Reason       string   `json:"reason"`
}

// createClient builds a secure-by-default client, creates it, and stores a
// new secret in a file (never in the result unless the operator allowed it).
func (h *Haven) createClient(ctx context.Context, a createClientArgs) (any, error) {
	r, err := h.realm(a.Realm)
	if err != nil {
		return nil, err
	}
	reason, err := checkReason(a.Reason)
	if err != nil {
		return nil, err
	}
	if !clientIDRe.MatchString(a.ClientID) {
		return nil, fmt.Errorf("invalid client_id %q (letters, digits, . _ : @ -; at most 128)", short(a.ClientID))
	}
	if protectedClient(a.ClientID) {
		return nil, fmt.Errorf("client_id %q is reserved (built-in, admin, agent or workload client)", a.ClientID)
	}
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = a.ClientID
	}
	if len(name) > 200 || strings.ContainsAny(name, "\x00\r\n\t") {
		return nil, errors.New("name is too long or has control characters")
	}
	c := idp.Client{ClientID: a.ClientID, Name: name + ManagedMarker, Enabled: true, Protocol: "openid-connect",
		Attributes: map[string]string{"pkce.code.challenge.method": "S256"}}
	switch a.Type {
	case "spa", "native":
		c.PublicClient, c.StandardFlowEnabled = true, true
	case "web":
		c.StandardFlowEnabled = true
	case "service":
		c.ServiceAccountsEnabled = true
		c.Attributes = nil
	case "device":
		c.PublicClient, c.DeviceFlowEnabled = true, true
	default:
		return nil, errors.New(`type must be one of "spa", "native", "web" (confidential, authorization code), "service" (client credentials) or "device"`)
	}
	redirects := dedupe(a.RedirectURIs)
	if len(redirects) > h.P.MaxRedirects && h.P.MaxRedirects > 0 {
		return nil, fmt.Errorf("at most %d redirect URIs per client (--max-redirects)", h.P.MaxRedirects)
	}
	if c.StandardFlowEnabled && len(redirects) == 0 {
		return nil, fmt.Errorf("type %q needs at least one exact redirect URI", a.Type)
	}
	if !c.StandardFlowEnabled && len(redirects) > 0 {
		return nil, fmt.Errorf("type %q takes no redirect URIs", a.Type)
	}
	for _, u := range redirects {
		if err := checkRedirect(u, a.Type); err != nil {
			return nil, err
		}
	}
	origins := dedupe(a.WebOrigins)
	for _, o := range origins {
		if err := checkOrigin(o); err != nil {
			return nil, err
		}
	}
	c.RedirectURIs, c.WebOrigins = redirects, origins

	if err := h.bump(&h.clients, h.P.MaxClients, "clients"); err != nil {
		return nil, err
	}
	// A confidential client's secret is shown once by Haven; reserve its file first.
	var secretPath string
	var sf *os.File
	file := a.SecretFile
	if !c.PublicClient && !h.P.RevealSecrets {
		if file == "" {
			file = a.ClientID + ".secret"
		}
	}
	if !c.PublicClient && file != "" {
		p, f, err := h.reserveSecretFile(file)
		if err != nil {
			h.unbump(&h.clients)
			return nil, err
		}
		secretPath, sf = p, f
	}
	var created struct{ ID, Secret string }
	err = h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/clients", nil, c, reasonHdr(reason), &created)
	if err != nil {
		h.unbump(&h.clients)
		if sf != nil {
			_ = sf.Close()
			_ = os.Remove(secretPath)
		}
		return nil, err
	}
	out := map[string]any{"created": true, "realm": r, "id": created.ID, "clientId": a.ClientID, "name": c.Name, "type": a.Type,
		"publicClient": c.PublicClient, "pkceS256": c.Attributes != nil, "redirectUris": redirects, "label": ManagedLabel}
	if created.Secret != "" {
		switch {
		case sf != nil:
			if err := storeSecret(sf, created.Secret); err != nil {
				out["warning"] = "the client was created but its secret could not be written to the file; rotate it with rotate_client_secret"
			} else {
				out["secretFile"] = secretPath
				out["secretNote"] = "the client secret was written to this file on the MCP server host (mode 0600) and is not shown here"
			}
		case h.P.RevealSecrets:
			out["newSecret"] = created.Secret
			out["secretNote"] = "shown once; Haven stores only a hash"
		}
	} else if sf != nil {
		_ = sf.Close()
		_ = os.Remove(secretPath)
	}
	return out, nil
}

func (h *Haven) writeTools() []Tool {
	typeProp := enum("Client type: spa or native (public, authorization code + PKCE), web (confidential, authorization code + PKCE), service (client credentials), device (public, device flow).", "spa", "native", "web", "service", "device")
	return []Tool{
		{Name: "create_client", Description: "Create an OIDC client with secure defaults: PKCE S256, exact https redirect URIs (loopback http allowed), no wildcards, no password or implicit grant. The client is marked " + ManagedLabel + ". A confidential client's secret is written to a 0600 file on the MCP server host and never returned.",
			Schema: withReason(props{"realm": realmProp, "client_id": str("Client id, e.g. my-app."), "name": str("Display name."), "type": typeProp,
				"redirect_uris": strList("Exact redirect URIs (required for spa, native and web)."), "web_origins": strList("Exact web origins for browser clients, e.g. https://app.example.com."),
				"secret_file": str("File name (not a path) for the new secret under the server's secret directory. Default <client_id>.secret.")}, "client_id", "type"),
			Write: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a createClientArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				return h.createClient(ctx, a)
			}},
		{Name: "update_client", Description: "Change a client's name, redirect URIs, web origins or enabled state. Redirect URIs replace the list and obey the same rules as create_client; PKCE and flows are not changeable here. Only clients this integration created, unless the operator allowed --manage-all.",
			Schema: withReason(props{"realm": realmProp, "client_id": str("Client id."), "name": str("New display name."), "redirect_uris": strList("Replacement list of exact redirect URIs."),
				"web_origins": strList("Replacement list of exact web origins."), "enabled": boolean("Enable or disable the client.")}, "client_id"),
			Write: true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm        string
					ClientID     string    `json:"client_id"`
					Name         *string   `json:"name"`
					RedirectURIs *[]string `json:"redirect_uris"`
					WebOrigins   *[]string `json:"web_origins"`
					Enabled      *bool     `json:"enabled"`
					Reason       string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if protectedClient(a.ClientID) {
					return nil, fmt.Errorf("%q is a built-in, admin, agent or workload client and is never changed through MCP", a.ClientID)
				}
				c, err := h.clientByID(ctx, r, a.ClientID)
				if err != nil {
					return nil, err
				}
				if err := h.managedOnly(c, "update"); err != nil {
					return nil, err
				}
				wasManaged := isManaged(c)
				ctype := "web"
				if c.PublicClient {
					ctype = "spa"
				}
				if a.Name != nil {
					n := strings.TrimSuffix(strings.TrimSpace(*a.Name), ManagedMarker)
					if n == "" || len(n) > 200 || strings.ContainsAny(n, "\x00\r\n\t") {
						return nil, errors.New("name is empty, too long or has control characters")
					}
					c.Name = n
					if wasManaged {
						c.Name += ManagedMarker
					}
				}
				if a.RedirectURIs != nil {
					rs := dedupe(*a.RedirectURIs)
					if h.P.MaxRedirects > 0 && len(rs) > h.P.MaxRedirects {
						return nil, fmt.Errorf("at most %d redirect URIs per client", h.P.MaxRedirects)
					}
					if c.StandardFlowEnabled && len(rs) == 0 {
						return nil, errors.New("an authorization-code client needs at least one redirect URI")
					}
					for _, u := range rs {
						if err := checkRedirect(u, ctype); err != nil {
							return nil, err
						}
					}
					c.RedirectURIs = rs
				}
				if a.WebOrigins != nil {
					os := dedupe(*a.WebOrigins)
					for _, o := range os {
						if err := checkOrigin(o); err != nil {
							return nil, err
						}
					}
					c.WebOrigins = os
				}
				if a.Enabled != nil {
					c.Enabled = *a.Enabled
				}
				c.Secret = ""
				if err := h.API.JSON(ctx, http.MethodPut, "/realms/"+esc(r)+"/clients/"+esc(c.ID), nil, c, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"updated": true, "clientId": c.ClientID, "client": compactClient(c)}, nil
			}},
		{Name: "register_product_client", Description: "Register the OIDC client a Zyvor product needs (kryton, veyron, kairon, fluxvm) with the redirect URIs that product expects, from product_presets. Same safe defaults and secret handling as create_client.",
			Schema: withReason(props{"product": enum("Product.", "kryton", "veyron", "kairon", "fluxvm"), "base_url": str("The product's public https base URL, e.g. https://kryton.example.com."),
				"realm": realmProp, "client_id": str("Override the preset client id."), "secret_file": str("File name for the new secret (confidential clients).")}, "product", "base_url"),
			Write: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var in struct {
					Product    string `json:"product"`
					BaseURL    string `json:"base_url"`
					Realm      string `json:"realm"`
					ClientID   string `json:"client_id"`
					SecretFile string `json:"secret_file"`
					Reason     string `json:"reason"`
				}
				if err := decode(raw, &in); err != nil {
					return nil, err
				}
				p, ok := presetFor(in.Product)
				if !ok {
					return nil, fmt.Errorf("unknown product %q; known: kryton, veyron, kairon, fluxvm", short(in.Product))
				}
				u, err := url.Parse(strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"))
				if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
					return nil, errors.New("base_url must be the product's origin, https://host[:port] with no path (http only for localhost)")
				}
				id := in.ClientID
				if id == "" {
					id = p.ClientID
				}
				var redirects []string
				for _, path := range p.RedirectPath {
					redirects = append(redirects, u.String()+path)
				}
				res, err := h.createClient(ctx, createClientArgs{Realm: in.Realm, ClientID: id, Name: strings.ToUpper(p.Product[:1]) + p.Product[1:] + " (" + u.Host + ")", Type: p.Type,
					RedirectURIs: redirects, WebOrigins: []string{u.String()}, SecretFile: in.SecretFile, Reason: in.Reason})
				if err != nil {
					return nil, err
				}
				m := res.(map[string]any)
				m["product"], m["productNote"] = p.Product, p.Note
				return m, nil
			}},
		{Name: "register_agent", Description: "Register an agent identity (a non-human client owned by a user, with scoped, short-lived, revocable credentials and RFC 8693 'act' tokens). Creates NO credential: a human issues one in Haven (docs/agent-identities.md), so this tool can never mint a token. It refuses write-level admin scope and any role.",
			Schema: withReason(props{"realm": realmProp, "name": str("Lowercase agent name, e.g. kryton-mcp."), "owner": str("Username or id of the user the agent acts for."),
				"scopes": strList("Scopes the agent may carry, e.g. [\"mcp:read\"] or [\"haven:admin:read\"]."), "audiences": strList("Resource identifiers (RFC 8707) tokens may be issued for, e.g. the product's MCP URL."),
				"token_ttl_seconds": integer("Access token lifetime, 30 to 900 (default 300).", 30, 900)}, "name", "owner", "scopes"),
			Write: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm     string
					Name      string
					Owner     string
					Scopes    []string
					Audiences []string
					TokenTTL  int `json:"token_ttl_seconds"`
					Reason    string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if !agentNmRe.MatchString(a.Name) {
					return nil, errors.New("name must be lowercase letters, digits, . _ - (at most 63)")
				}
				if len(a.Scopes) == 0 || len(a.Scopes) > 16 {
					return nil, errors.New("give 1 to 16 scopes")
				}
				for _, s := range a.Scopes {
					if s == "haven:admin:write" || s == "haven:admin:*" || s == "openid" || s == "offline_access" || strings.ContainsAny(s, "* \t") {
						return nil, fmt.Errorf("scope %q cannot be granted through this tool (an agent must not be able to create admin-write agents)", short(s))
					}
				}
				if len(a.Audiences) > 8 {
					return nil, errors.New("at most 8 audiences")
				}
				if err := h.bump(&h.agents, h.P.MaxAgents, "agents"); err != nil {
					return nil, err
				}
				owner, err := h.resolveUser(ctx, r, a.Owner)
				if err != nil {
					h.unbump(&h.agents)
					return nil, err
				}
				body := map[string]any{"name": a.Name, "ownerUserId": owner.ID, "scopes": a.Scopes, "audiences": a.Audiences}
				if a.TokenTTL > 0 {
					body["tokenTtlSeconds"] = a.TokenTTL
				}
				var ag map[string]any
				if err := h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/agents", nil, body, reasonHdr(reason), &ag); err != nil {
					h.unbump(&h.agents)
					return nil, err
				}
				return map[string]any{"created": true, "agent": ag, "credentialsIssued": 0,
					"nextStep": "An administrator issues a credential: POST /admin/v1/realms/" + r + "/agents/{id}/credentials (shown once, TTL up to 7 days), then gives it to the agent through a file or secret store; the agent exchanges it for short-lived tokens (RFC 8693, docs/agent-identities.md)."}, nil
			}},
		{Name: "create_user", Description: "Create an enabled user without a password (pending UPDATE_PASSWORD). Optionally email an invite (a single-use password-set link sent to the address on file, never returned). Usernames and emails are checked by Haven.",
			Schema: withReason(props{"realm": realmProp, "username": str("Username."), "email": str("Email address."), "first_name": str("First name."), "last_name": str("Last name."),
				"send_invite": boolean("Email a single-use link to set the password (needs email configured in Haven).")}, "username"),
			Write: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, Username, Email string
					FirstName              string `json:"first_name"`
					LastName               string `json:"last_name"`
					SendInvite             bool   `json:"send_invite"`
					Reason                 string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if !usernameRe.MatchString(a.Username) {
					return nil, fmt.Errorf("invalid username %q", short(a.Username))
				}
				if a.SendInvite && a.Email == "" {
					return nil, errors.New("send_invite needs an email address")
				}
				if err := h.bump(&h.users, h.P.MaxUsers, "users"); err != nil {
					return nil, err
				}
				u := idp.User{Username: a.Username, Email: a.Email, FirstName: a.FirstName, LastName: a.LastName, Enabled: true, RequiredActions: []string{"UPDATE_PASSWORD"}}
				var created struct{ ID string }
				if err := h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/users", nil, u, reasonHdr(reason), &created); err != nil {
					h.unbump(&h.users)
					return nil, err
				}
				out := map[string]any{"created": true, "id": created.ID, "username": a.Username, "requiredActions": u.RequiredActions}
				if a.SendInvite {
					if err := h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/users/"+esc(created.ID)+"/send-reset-email", nil, nil, reasonHdr(reason), nil); err != nil {
						out["inviteSent"], out["inviteError"] = false, err.Error()
					} else {
						out["inviteSent"] = true
					}
				}
				return out, nil
			}},
		{Name: "add_user_to_group", Description: "Add a user to a group (by user id or username, and group id, name or path).",
			Schema: withReason(props{"realm": realmProp, "user": str("User id or username."), "group": str("Group id, name or path, e.g. /staff.")}, "user", "group"),
			Write:  true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct{ Realm, User, Group, Reason string }
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				u, err := h.resolveUser(ctx, r, a.User)
				if err != nil {
					return nil, err
				}
				var gs []idp.Group
				if err := h.get(ctx, "/realms/"+esc(r)+"/groups", nil, &gs); err != nil {
					return nil, err
				}
				var gid, gpath string
				for _, g := range gs {
					if g.ID == a.Group || g.Name == a.Group || g.Path == a.Group {
						gid, gpath = g.ID, g.Path
						break
					}
				}
				if gid == "" {
					return nil, fmt.Errorf("group %q not found in realm %q", short(a.Group), r)
				}
				if err := h.API.JSON(ctx, http.MethodPut, "/realms/"+esc(r)+"/users/"+esc(u.ID)+"/groups/"+esc(gid), nil, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"added": true, "user": u.Username, "group": gpath}, nil
			}},
		{Name: "grant_role_temporarily", Description: "Give a user a realm role for a limited time (time-boxed access). The grant expires by itself; haven-admin cannot be granted. Duration is capped by the server.",
			Schema: withReason(props{"realm": realmProp, "user": str("User id or username."), "role": str("Realm role name."), "duration_minutes": integer("How long the grant lasts, in minutes.", 1, 0)}, "user", "role", "duration_minutes"),
			Write:  true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, User, Role string
					Minutes           int `json:"duration_minutes"`
					Reason            string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if a.Role == "" || a.Role == "haven-admin" || len(a.Role) > 128 {
					return nil, errors.New("role is required and haven-admin can never be granted through this tool")
				}
				if a.Minutes < 1 || (h.P.MaxGrantMinutes > 0 && a.Minutes > h.P.MaxGrantMinutes) {
					return nil, fmt.Errorf("duration_minutes must be 1 to %d (--max-grant-minutes)", h.P.MaxGrantMinutes)
				}
				u, err := h.resolveUser(ctx, r, a.User)
				if err != nil {
					return nil, err
				}
				var g idp.RoleGrant
				body := idp.RoleGrantRequest{Role: a.Role, DurationSeconds: a.Minutes * 60, Reason: reason}
				if err := h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/users/"+esc(u.ID)+"/grants", nil, body, reasonHdr(reason), &g); err != nil {
					return nil, err
				}
				return map[string]any{"granted": true, "grant": g}, nil
			}},
		{Name: "rotate_client_secret", Description: "Generate a new secret for a confidential client; the old one stops working at once (no overlap). The new secret is written to a 0600 file on the MCP server host and not returned. Only clients this integration created, unless --manage-all. Needs confirm=<client_id>.",
			Schema: withReason(props{"realm": realmProp, "client_id": str("Client id."), "confirm": str("Repeat the client_id to confirm the old secret will stop working."), "secret_file": str("File name for the new secret. Default <client_id>.secret.<n>")}, "client_id", "confirm"),
			Write:  true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm      string
					ClientID   string `json:"client_id"`
					Confirm    string
					SecretFile string `json:"secret_file"`
					Reason     string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if err := confirmed(a.Confirm, a.ClientID); err != nil {
					return nil, err
				}
				c, err := h.clientByID(ctx, r, a.ClientID)
				if err != nil {
					return nil, err
				}
				if c.PublicClient {
					return nil, errors.New("a public client has no secret")
				}
				if err := h.managedOnly(c, "secret rotation"); err != nil {
					return nil, err
				}
				if protectedClient(c.ClientID) {
					return nil, errors.New("built-in, admin, agent and workload clients are rotated by an operator, not through MCP")
				}
				file := a.SecretFile
				if file == "" {
					file = fmt.Sprintf("%s.secret.%s", c.ClientID, h.session)
				}
				var path string
				var sf *os.File
				if !h.P.RevealSecrets {
					p, f, err := h.reserveSecretFile(file)
					if err != nil {
						return nil, err
					}
					path, sf = p, f
				}
				var sec idp.ClientSecret
				if err := h.API.JSON(ctx, http.MethodPost, "/realms/"+esc(r)+"/clients/"+esc(c.ID)+"/secret", nil, nil, reasonHdr(reason), &sec); err != nil {
					if sf != nil {
						_ = sf.Close()
						_ = os.Remove(path)
					}
					return nil, err
				}
				out := map[string]any{"rotated": true, "clientId": c.ClientID, "note": "the previous secret no longer works; update whatever uses it"}
				if sf != nil {
					if err := storeSecret(sf, sec.Value); err != nil {
						out["warning"] = "rotated, but the new secret could not be written to the file; rotate again"
					} else {
						out["secretFile"] = path
					}
				} else {
					out["newSecret"] = sec.Value
				}
				return out, nil
			}},
		{Name: "revoke_session", Description: "End one SSO session (refresh tokens are revoked and clients notified by back-channel logout).",
			Schema: withReason(props{"realm": realmProp, "session_id": str("Session id from list_sessions.")}, "session_id"),
			Write:  true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm     string
					SessionID string `json:"session_id"`
					Reason    string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.SessionID) {
					return nil, errors.New("invalid session_id")
				}
				if err := h.API.JSON(ctx, http.MethodDelete, "/realms/"+esc(r)+"/sessions/"+esc(a.SessionID), nil, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"revoked": true, "sessionId": a.SessionID}, nil
			}},
		{Name: "revoke_role_grant", Description: "End a time-boxed role grant now, optionally also ending the user's SSO sessions so the role disappears from new tokens at once.",
			Schema: withReason(props{"realm": realmProp, "user": str("User id or username."), "grant_id": str("Grant id from list_role_grants."), "end_sessions": boolean("Also end the user's SSO sessions.")}, "user", "grant_id"),
			Write:  true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, User string
					GrantID     string `json:"grant_id"`
					EndSessions bool   `json:"end_sessions"`
					Reason      string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.GrantID) {
					return nil, errors.New("invalid grant_id")
				}
				u, err := h.resolveUser(ctx, r, a.User)
				if err != nil {
					return nil, err
				}
				q := url.Values{}
				if a.EndSessions {
					q.Set("endSessions", "true")
				}
				if err := h.API.JSON(ctx, http.MethodDelete, "/realms/"+esc(r)+"/users/"+esc(u.ID)+"/grants/"+esc(a.GrantID), q, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"revoked": true, "grantId": a.GrantID}, nil
			}},
		{Name: "revoke_consent_grant", Description: "Revoke an OAuth consent grant (a user's approval of a client or MCP server), so the client needs fresh consent.",
			Schema: withReason(props{"realm": realmProp, "grant_id": str("Grant id from list_consent_grants.")}, "grant_id"),
			Write:  true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm   string
					GrantID string `json:"grant_id"`
					Reason  string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.GrantID) {
					return nil, errors.New("invalid grant_id")
				}
				if err := h.API.JSON(ctx, http.MethodDelete, "/realms/"+esc(r)+"/consent-grants/"+esc(a.GrantID), nil, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"revoked": true, "grantId": a.GrantID}, nil
			}},
	}
}

func (h *Haven) destructiveTools() []Tool {
	return []Tool{
		{Name: "delete_client", Description: "Delete a client. Only clients this integration created, unless --manage-all; built-in clients never. Needs confirm=<client_id>.",
			Schema: withReason(props{"realm": realmProp, "client_id": str("Client id."), "confirm": str("Repeat the client_id to confirm.")}, "client_id", "confirm"),
			Write:  true, Destructive: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm    string
					ClientID string `json:"client_id"`
					Confirm  string
					Reason   string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if err := confirmed(a.Confirm, a.ClientID); err != nil {
					return nil, err
				}
				if protectedClient(a.ClientID) {
					return nil, fmt.Errorf("%q is a built-in client and is never deleted through MCP", a.ClientID)
				}
				c, err := h.clientByID(ctx, r, a.ClientID)
				if err != nil {
					return nil, err
				}
				if err := h.managedOnly(c, "delete"); err != nil {
					return nil, err
				}
				if err := h.API.JSON(ctx, http.MethodDelete, "/realms/"+esc(r)+"/clients/"+esc(c.ID), nil, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"deleted": true, "clientId": a.ClientID, "tip": "a Time Machine recovery point (list_recovery_points) can restore it into a new realm"}, nil
			}},
		{Name: "delete_user", Description: "Delete a user and end their sessions. Users holding haven-admin are refused. Needs confirm=<username>.",
			Schema: withReason(props{"realm": realmProp, "user": str("User id or exact username."), "confirm": str("Repeat the username to confirm.")}, "user", "confirm"),
			Write:  true, Destructive: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct{ Realm, User, Confirm, Reason string }
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				u, err := h.resolveUser(ctx, r, a.User)
				if err != nil {
					return nil, err
				}
				if err := confirmed(a.Confirm, u.Username); err != nil {
					return nil, err
				}
				for _, role := range h.userRoleNames(ctx, r, u.ID) {
					if role == "haven-admin" {
						return nil, errors.New("this user holds haven-admin; administrators are never deleted through MCP")
					}
				}
				if err := h.API.JSON(ctx, http.MethodDelete, "/realms/"+esc(r)+"/users/"+esc(u.ID), nil, nil, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"deleted": true, "username": u.Username}, nil
			}},
		{Name: "restore_recovery_point", Description: "Restore a Time Machine recovery point into a NEW realm (never in place; the console refuses that, and so does this tool). Clients come back with new secrets, users without passwords. Needs the console API and confirm=<new_realm>.",
			Schema: withReason(props{"id": str("Recovery point id."), "new_realm": str("Name of the new realm to create (lowercase)."), "confirm": str("Repeat new_realm to confirm.")}, "id", "new_realm", "confirm"),
			Write:  true, Destructive: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					ID       string
					NewRealm string `json:"new_realm"`
					Confirm  string
					Reason   string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				if _, err := checkReason(a.Reason); err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.ID) {
					return nil, errors.New("invalid recovery point id")
				}
				if !newRealmRe.MatchString(a.NewRealm) || a.NewRealm == h.P.AdminRealm {
					return nil, errors.New("new_realm must be a new lowercase realm name (letters, digits, . _ -) and not the admin realm")
				}
				if err := confirmed(a.Confirm, a.NewRealm); err != nil {
					return nil, err
				}
				c, err := h.console()
				if err != nil {
					return nil, err
				}
				var out any
				if err := c.JSON(ctx, http.MethodPost, "/api/v1/time-machine/snapshots/"+esc(a.ID)+"/restore", nil, map[string]string{"targetRealm": a.NewRealm}, nil, &out); err != nil {
					return nil, err
				}
				return map[string]any{"restored": true, "result": out, "note": "the reason is recorded in this MCP server's log; the console has no audit log for restores"}, nil
			}},
		{Name: "disable_realm", Description: "Disable a realm (users can no longer sign in; nothing is deleted and it can be enabled again). The admin realm is refused. Needs confirm=<realm>.",
			Schema: withReason(props{"realm": str("Realm to disable."), "confirm": str("Repeat the realm name to confirm.")}, "realm", "confirm"),
			Write:  true, Destructive: true, Idempotent: true,
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct{ Realm, Confirm, Reason string }
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				if a.Realm == "" {
					return nil, errors.New("realm is required")
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				reason, err := checkReason(a.Reason)
				if err != nil {
					return nil, err
				}
				if err := confirmed(a.Confirm, r); err != nil {
					return nil, err
				}
				if strings.EqualFold(r, h.P.AdminRealm) {
					return nil, errors.New("the admin realm is never disabled through MCP: it would lock Haven's own administration out")
				}
				var rl map[string]any
				if err := h.get(ctx, "/realms/"+esc(r), nil, &rl); err != nil {
					return nil, err
				}
				rl["enabled"] = false
				if err := h.API.JSON(ctx, http.MethodPut, "/realms/"+esc(r), nil, rl, reasonHdr(reason), nil); err != nil {
					return nil, err
				}
				return map[string]any{"disabled": true, "realm": r}, nil
			}},
	}
}
