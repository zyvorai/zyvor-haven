// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/haven/internal/idp"
)

// Haven wires the Haven Admin API (and optionally the console API) to an MCP
// Server under a Policy.
type Haven struct {
	API     *Client // haven-idp Admin API, base ends in /admin/v1
	Console *Client // optional: Time Machine, Access Review, Credential Center
	P       Policy
	Log     *slog.Logger

	mu      sync.Mutex
	clients int
	users   int
	agents  int
	session string
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// New returns the tool set for one MCP session.
func New(api, console *Client, p Policy, log *slog.Logger) *Haven {
	if log == nil {
		log = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	return &Haven{API: api, Console: console, P: p, Log: log, session: hex.EncodeToString(sb[:])}
}

// Server builds the MCP server: tools, resources, prompts and the policy gates.
func (h *Haven) Server(version string) *Server {
	s := NewServer("haven", version)
	s.ReadOnly, s.AllowWrite, s.AllowDestructive = h.P.ReadOnly, h.P.AllowWrite, h.P.AllowDestructive
	if len(h.P.Allow) > 0 {
		s.Allow = map[string]bool{}
		for _, n := range h.P.Allow {
			s.Allow[strings.TrimSpace(n)] = true
		}
	}
	if b := newBucket(h.P.RatePerMinute); b != nil {
		s.RateLimit = b.allow
	}
	s.Redact = Redactor{Exact: h.secrets, KeepSecret: h.P.RevealSecrets}.Text
	s.Audit = func(tool string, args json.RawMessage, err error, d time.Duration) {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		// Arguments are summarised by size only; the reason travels to Haven's audit log.
		h.Log.Info("mcp write tool", "session", h.session, "tool", tool, "outcome", outcome, "argBytes", len(args), "ms", d.Milliseconds())
	}
	s.Instructions = "Haven is an identity provider; this server administers it. Start with session_info. Tools are read-only unless the operator " +
		"enabled writes. Every write needs a reason (10 to 300 characters) that Haven records in its audit log. Clients you create are " +
		"marked " + ManagedLabel + " and secure by default (PKCE S256, exact https redirect URIs). New client secrets are written to a file on the " +
		"server host and never returned. Destructive tools need confirm=<exact name>. No tool issues tokens or reads credentials."
	s.Add(h.tools()...)
	s.Resources = []ResourceInfo{
		{"haven://realms", "Realms", "Compact list of realms.", "application/json"},
		{"haven://products", "Product presets", "Redirect URI presets for Kryton, Veyron, Kairon and FluxVM.", "application/json"},
	}
	s.Templates = []TemplateInfo{{"haven://realm/{name}", "Realm", "One realm's settings (secrets redacted).", "application/json"}}
	s.Read = h.readResource
	s.Prompts = h.prompts()
	return s
}

func (h *Haven) secrets() []string {
	out := h.API.Tokens.Secrets()
	if h.Console != nil {
		out = append(out, h.Console.Tokens.Secrets()...)
	}
	return out
}

// ---- schema helpers ----

type props = map[string]any

func obj(p props, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": p, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) props { return props{"type": "string", "description": desc} }
func boolean(desc string) props {
	return props{"type": "boolean", "description": desc}
}
func integer(desc string, min, max int) props {
	p := props{"type": "integer", "description": desc, "minimum": min}
	if max > 0 {
		p["maximum"] = max
	}
	return p
}
func strList(desc string) props {
	return props{"type": "array", "items": props{"type": "string"}, "description": desc}
}
func enum(desc string, vals ...string) props {
	return props{"type": "string", "description": desc, "enum": vals}
}

var (
	realmProp  = str("Realm name. Defaults to the server's default realm.")
	limitProp  = integer("Maximum items to return (default 50, at most 200).", 1, 200)
	reasonProp = str("Why you are doing this, 10 to 300 characters. Recorded in Haven's audit log. Required.")
)

// StringList accepts a JSON array of strings or, because models often send
// one, a single string (one element).
type StringList []string

// UnmarshalJSON implements json.Unmarshaler.
func (l *StringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = StringList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("expected an array of strings")
	}
	*l = many
	return nil
}

func decode(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func withReason(p props, required ...string) map[string]any {
	p["reason"] = reasonProp
	return obj(p, append(required, "reason")...)
}

// ---- validation ----

var (
	realmRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	newRealmRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	clientIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	fileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	idRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)
	agentNmRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

func (h *Haven) realm(p string) (string, error) {
	if p == "" {
		p = h.P.Realm
	}
	if p == "" {
		return "", errors.New("realm is required (this server has no default realm; set HAVEN_REALM)")
	}
	if !realmRe.MatchString(p) {
		return "", fmt.Errorf("invalid realm name %q", short(p))
	}
	return p, nil
}

func short(s string) string {
	if len(s) > 40 {
		s = s[:40] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func checkReason(r string) (string, error) {
	r = strings.TrimSpace(r)
	if len(r) < 10 || len(r) > 300 {
		return "", errors.New("reason is required: 10 to 300 characters saying why (it is recorded in Haven's audit log)")
	}
	for _, c := range r {
		if c < 0x20 || c == 0x7f {
			return "", errors.New("reason must not contain control characters")
		}
	}
	return r, nil
}

func reasonHdr(r string) map[string]string { return map[string]string{"X-Haven-Reason": r} }

func esc(s string) string { return url.PathEscape(s) }

func limit(n int) int {
	if n <= 0 {
		return 50
	}
	if n > 200 {
		return 200
	}
	return n
}

func confirmed(got, want string) error {
	if got != want {
		return fmt.Errorf("destructive: set confirm to the exact name %q to proceed (you sent %q)", want, short(got))
	}
	return nil
}

// ---- API helpers ----

func (h *Haven) get(ctx context.Context, path string, q url.Values, out any) error {
	return h.API.JSON(ctx, http.MethodGet, path, q, nil, nil, out)
}

func (h *Haven) console() (*Client, error) {
	if h.Console == nil {
		return nil, errors.New("this tool needs the Haven console API: set HAVEN_CONSOLE_URL and HAVEN_CONSOLE_TOKEN (or HAVEN_CONSOLE_TOKEN_FILE) for `haven mcp serve`")
	}
	return h.Console, nil
}

func isManaged(c idp.Client) bool { return strings.HasSuffix(c.Name, ManagedMarker) }

func (h *Haven) clientByID(ctx context.Context, realm, clientID string) (idp.Client, error) {
	if !clientIDRe.MatchString(clientID) {
		return idp.Client{}, fmt.Errorf("invalid client_id %q", short(clientID))
	}
	var list []idp.Client
	if err := h.get(ctx, "/realms/"+esc(realm)+"/clients", url.Values{"clientId": {clientID}}, &list); err != nil {
		return idp.Client{}, err
	}
	for _, c := range list {
		if c.ClientID == clientID {
			var full idp.Client
			if err := h.get(ctx, "/realms/"+esc(realm)+"/clients/"+esc(c.ID), nil, &full); err != nil {
				return idp.Client{}, err
			}
			if full.ID == "" {
				full.ID = c.ID
			}
			return full, nil
		}
	}
	return idp.Client{}, fmt.Errorf("client %q not found in realm %q", clientID, realm)
}

func (h *Haven) managedOnly(c idp.Client, action string) error {
	if h.P.ManageAll || isManaged(c) {
		return nil
	}
	return fmt.Errorf("client %q was not created by this MCP integration (its name lacks %q), so %s is refused; an operator can lift this with --manage-all", c.ClientID, ManagedLabel, action)
}

// resolveUser finds a user by id or exact username.
func (h *Haven) resolveUser(ctx context.Context, realm, ref string) (idp.User, error) {
	if !idRe.MatchString(ref) && !usernameRe.MatchString(ref) {
		return idp.User{}, fmt.Errorf("invalid user %q", short(ref))
	}
	var u idp.User
	err := h.get(ctx, "/realms/"+esc(realm)+"/users/"+esc(ref), nil, &u)
	if err == nil && u.ID != "" {
		return u, nil
	}
	var ae *APIError
	if err != nil && (!errors.As(err, &ae) || ae.Status != http.StatusNotFound) {
		return idp.User{}, err
	}
	var list []idp.User
	if err := h.get(ctx, "/realms/"+esc(realm)+"/users", url.Values{"search": {ref}, "max": {"50"}}, &list); err != nil {
		return idp.User{}, err
	}
	for _, x := range list {
		if strings.EqualFold(x.Username, ref) {
			return x, nil
		}
	}
	return idp.User{}, fmt.Errorf("user %q not found in realm %q", short(ref), realm)
}

func (h *Haven) userRoleNames(ctx context.Context, realm, id string) []string {
	var rm struct {
		RealmMappings []idp.Role `json:"realmMappings"`
	}
	if err := h.get(ctx, "/realms/"+esc(realm)+"/users/"+esc(id)+"/roles", nil, &rm); err != nil {
		return nil
	}
	out := []string{}
	for _, r := range rm.RealmMappings {
		out = append(out, r.Name)
	}
	return out
}

func compactClient(c idp.Client) map[string]any {
	return map[string]any{"id": c.ID, "clientId": c.ClientID, "name": c.Name, "enabled": c.Enabled, "publicClient": c.PublicClient,
		"standardFlow": c.StandardFlowEnabled, "serviceAccount": c.ServiceAccountsEnabled, "deviceFlow": c.DeviceFlowEnabled,
		"pkceS256": c.Attributes["pkce.code.challenge.method"] == "S256", "redirectUriCount": len(c.RedirectURIs), "managedByMcp": isManaged(c)}
}

func compactUser(u idp.User) map[string]any {
	return map[string]any{"id": u.ID, "username": u.Username, "email": u.Email, "enabled": u.Enabled, "emailVerified": u.EmailVerified,
		"firstName": u.FirstName, "lastName": u.LastName, "requiredActions": u.RequiredActions}
}

// ---- secret files ----

// reserveSecretFile creates an empty, private, create-only file for a new
// secret under SecretDir before the secret exists, so a failure to store it is
// known before the client is created. name is a bare file name.
func (h *Haven) reserveSecretFile(name string) (path string, f *os.File, err error) {
	if h.P.SecretDir == "" {
		return "", nil, errors.New("no secret directory configured (--secret-dir)")
	}
	if !fileNameRe.MatchString(name) {
		return "", nil, fmt.Errorf("secret_file must be a plain file name (letters, digits, . _ -), not a path; got %q", short(name))
	}
	if err := os.MkdirAll(h.P.SecretDir, 0o700); err != nil {
		return "", nil, errors.New("cannot create the secret directory")
	}
	path = filepath.Join(h.P.SecretDir, name)
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- name is a validated bare file name under the operator's secret dir
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", nil, fmt.Errorf("secret file %q already exists; choose another name (this tool never overwrites)", name)
		}
		return "", nil, errors.New("cannot create the secret file")
	}
	return path, f, nil
}

func storeSecret(f *os.File, secret string) error {
	_, err := io.WriteString(f, secret+"\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// ---- tools ----

func (h *Haven) tools() []Tool {
	var ts []Tool
	ts = append(ts, h.readTools()...)
	ts = append(ts, h.consoleTools()...)
	ts = append(ts, h.writeTools()...)
	ts = append(ts, h.destructiveTools()...)
	return ts
}

type realmArgs struct {
	Realm string `json:"realm"`
}

func (h *Haven) readTools() []Tool {
	return []Tool{
		{Name: "session_info", Description: "Start here. Shows this server's mode (read-only, write, destructive), caps, default realm, whether the console API is configured, and Haven's reachability and version.",
			Schema: obj(props{}),
			Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
				out := map[string]any{
					"server": "haven-mcp", "session": h.session, "defaultRealm": h.P.Realm, "adminRealm": h.P.AdminRealm,
					"mode": map[string]any{"readOnly": h.P.ReadOnly || !h.P.AllowWrite, "allowWrite": h.P.AllowWrite && !h.P.ReadOnly,
						"allowDestructive": h.P.AllowDestructive && h.P.AllowWrite && !h.P.ReadOnly, "manageAll": h.P.ManageAll, "revealSecrets": h.P.RevealSecrets},
					"caps": map[string]any{"maxClients": h.P.MaxClients, "maxUsers": h.P.MaxUsers, "maxAgents": h.P.MaxAgents, "maxRedirectUris": h.P.MaxRedirects,
						"maxGrantMinutes": h.P.MaxGrantMinutes, "ratePerMinute": h.P.RatePerMinute},
					"created":           map[string]any{"clients": h.count(&h.clients), "users": h.count(&h.users), "agents": h.count(&h.agents)},
					"consoleConfigured": h.Console != nil, "managedLabel": ManagedLabel,
				}
				var st map[string]any
				if err := h.get(ctx, "/status", nil, &st); err != nil {
					out["haven"] = map[string]any{"reachable": false, "error": err.Error()}
				} else {
					out["haven"] = st
				}
				return out, nil
			}},
		{Name: "list_realms", Description: "List realms (name, display name, enabled).", Schema: obj(props{}),
			Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
				var rs []idp.Realm
				if err := h.get(ctx, "/realms", nil, &rs); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, r := range rs {
					out = append(out, map[string]any{"realm": r.Realm, "displayName": r.DisplayName, "enabled": r.Enabled})
				}
				return map[string]any{"realms": out}, nil
			}},
		{Name: "get_realm", Description: "One realm's settings, including hardening (TLS requirement, password policy, token and session lifetimes, events).",
			Schema: obj(props{"realm": realmProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var out map[string]any
				return out, h.get(ctx, "/realms/"+esc(r), nil, &out)
			}},
		{Name: "list_clients", Description: "List OIDC clients (OIDCClient) in a realm: id, clientId, name, public or confidential, flows, PKCE, redirect URI count, and whether this integration created it. Never includes secrets.",
			Schema: obj(props{"realm": realmProp, "search": str("Substring of clientId or name."), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, Search string
					Limit         int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var cs []idp.Client
				if err := h.get(ctx, "/realms/"+esc(r)+"/clients", nil, &cs); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, c := range cs {
					if a.Search != "" && !strings.Contains(strings.ToLower(c.ClientID+" "+c.Name), strings.ToLower(a.Search)) {
						continue
					}
					out = append(out, compactClient(c))
				}
				return page("clients", out, limit(a.Limit)), nil
			}},
		{Name: "get_client", Description: "One client in full (redirect URIs, origins, flows, PKCE). The secret is never included.",
			Schema: obj(props{"realm": realmProp, "client_id": str("The clientId, e.g. kryton-console.")}, "client_id"),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm    string
					ClientID string `json:"client_id"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				c, err := h.clientByID(ctx, r, a.ClientID)
				if err != nil {
					return nil, err
				}
				c.Secret = ""
				return map[string]any{"client": c, "managedByMcp": isManaged(c)}, nil
			}},
		{Name: "list_users", Description: "List users in a realm (id, username, email, enabled). Never includes credentials.",
			Schema: obj(props{"realm": realmProp, "search": str("Substring of username, email or name."), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, Search string
					Limit         int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				q := url.Values{"max": {fmt.Sprint(limit(a.Limit))}}
				if a.Search != "" {
					q.Set("search", a.Search)
				}
				var us []idp.User
				if err := h.get(ctx, "/realms/"+esc(r)+"/users", q, &us); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, u := range us {
					out = append(out, compactUser(u))
				}
				return map[string]any{"users": out, "count": len(out)}, nil
			}},
		{Name: "get_user", Description: "One user by id or exact username, with realm roles and groups.",
			Schema: obj(props{"realm": realmProp, "user": str("User id or exact username.")}, "user"),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct{ Realm, User string }
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				u, err := h.resolveUser(ctx, r, a.User)
				if err != nil {
					return nil, err
				}
				var gs []idp.Group
				_ = h.get(ctx, "/realms/"+esc(r)+"/users/"+esc(u.ID)+"/groups", nil, &gs)
				paths := []string{}
				for _, g := range gs {
					paths = append(paths, g.Path)
				}
				return map[string]any{"user": compactUser(u), "roles": h.userRoleNames(ctx, r, u.ID), "groups": paths}, nil
			}},
		{Name: "list_roles", Description: "List realm roles.", Schema: obj(props{"realm": realmProp, "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				return h.listSimple(ctx, raw, "roles", "/roles")
			}},
		{Name: "list_groups", Description: "List groups (id, name, path).", Schema: obj(props{"realm": realmProp, "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				return h.listSimple(ctx, raw, "groups", "/groups")
			}},
		{Name: "list_sessions", Description: "Live SSO sessions (user, IP, user agent, clients, last access). Never includes cookies.",
			Schema: obj(props{"realm": realmProp, "user": str("Only this user (id or username)."), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, User string
					Limit       int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				q := url.Values{"max": {fmt.Sprint(limit(a.Limit))}}
				if a.User != "" {
					u, err := h.resolveUser(ctx, r, a.User)
					if err != nil {
						return nil, err
					}
					q.Set("userId", u.ID)
				}
				var ss []idp.Session
				if err := h.get(ctx, "/realms/"+esc(r)+"/sessions", q, &ss); err != nil {
					return nil, err
				}
				return map[string]any{"sessions": ss, "count": len(ss)}, nil
			}},
		{Name: "list_consent_grants", Description: "OAuth consent grants (which user allowed which client or MCP server which scopes). Needs the consent feature; answers 501 otherwise.",
			Schema: obj(props{"realm": realmProp, "user": str("Only this user (id or username)."), "client_id": str("Only this client."), "include_ended": boolean("Include revoked and expired grants."), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, User  string
					ClientID     string `json:"client_id"`
					IncludeEnded bool   `json:"include_ended"`
					Limit        int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				q := url.Values{"limit": {fmt.Sprint(limit(a.Limit))}}
				if a.User != "" {
					u, err := h.resolveUser(ctx, r, a.User)
					if err != nil {
						return nil, err
					}
					q.Set("userId", u.ID)
				}
				if a.ClientID != "" {
					q.Set("clientId", a.ClientID)
				}
				if a.IncludeEnded {
					q.Set("includeEnded", "true")
				}
				var gs []map[string]any
				if err := h.get(ctx, "/realms/"+esc(r)+"/consent-grants", q, &gs); err != nil {
					return nil, err
				}
				return map[string]any{"grants": gs, "count": len(gs)}, nil
			}},
		{Name: "list_identity_providers", Description: "Federation: upstream identity providers (alias, provider, enabled). Client secrets are redacted.",
			Schema: obj(props{"realm": realmProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var ps []idp.IdentityProvider
				if err := h.get(ctx, "/realms/"+esc(r)+"/identity-providers", nil, &ps); err != nil {
					return nil, err
				}
				return map[string]any{"identityProviders": ps, "count": len(ps)}, nil
			}},
		{Name: "signing_keys_status", Description: "Signing keys of a realm (kid, type, ACTIVE or PASSIVE) with a summary. Public metadata only; private keys are never exposed by Haven.",
			Schema: obj(props{"realm": realmProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var ks []idp.Key
				if err := h.get(ctx, "/realms/"+esc(r)+"/keys", nil, &ks); err != nil {
					return nil, err
				}
				active := 0
				for _, k := range ks {
					if k.Status == "ACTIVE" {
						active++
					}
				}
				return map[string]any{"keys": ks, "active": active, "passive": len(ks) - active, "ok": active >= 1}, nil
			}},
		{Name: "audit_events", Description: "Recent admin audit events of a realm, newest first (who changed what; detail shows 'via=mcp reason=...' for writes made through this server). Secrets are never in events.",
			Schema: obj(props{"realm": realmProp, "contains": str("Only events whose resource or path contains this text."), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, Contains string
					Limit           int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var evs []idp.AdminEvent
				if err := h.get(ctx, "/realms/"+esc(r)+"/events", url.Values{"max": {fmt.Sprint(limit(a.Limit))}}, &evs); err != nil {
					return nil, err
				}
				out := []map[string]any{}
				for _, e := range evs {
					if a.Contains != "" && !strings.Contains(strings.ToLower(e.ResourceType+" "+e.ResourcePath), strings.ToLower(a.Contains)) {
						continue
					}
					out = append(out, map[string]any{"time": time.UnixMilli(e.Time).UTC().Format(time.RFC3339), "operation": e.OperationType,
						"resource": e.ResourceType, "detail": e.ResourcePath})
				}
				return map[string]any{"events": out, "count": len(out)}, nil
			}},
		{Name: "guard_status", Description: "The realm's admission-gate view (docs/guard-gate.md): mode, threshold, score, grade and current findings of the realm as stored.",
			Schema: obj(props{"realm": realmProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var out map[string]any
				return out, h.get(ctx, "/realms/"+esc(r)+"/guard", nil, &out)
			}},
		{Name: "security_posture", Description: "Haven Guard posture: score, grade and findings per realm. Uses the console's /api/v1/security/posture when configured, otherwise computes the same report from the Admin API.",
			Schema: obj(props{"realm": str("One realm; omit for all except the admin realm."), "include_admin_realm": boolean("Include the admin realm.")}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm             string
					IncludeAdminRealm bool `json:"include_admin_realm"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				return h.posture(ctx, a.Realm, a.IncludeAdminRealm)
			}},
		{Name: "audit_findings", Description: "Findings the haven-audit engine reports on the live realm(s), flat, with rule id, severity, resource and fix. Filter by minimum severity or rule.",
			Schema: obj(props{"realm": str("One realm; omit for all except the admin realm."), "min_severity": enum("Lowest severity to include.", "info", "low", "medium", "high", "critical"), "rule": str("Only this rule id, e.g. HAVEN014.")}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm       string
					MinSeverity string `json:"min_severity"`
					Rule        string
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				return h.findings(ctx, a.Realm, a.MinSeverity, a.Rule)
			}},
		{Name: "list_role_grants", Description: "Time-boxed role grants (JIT access): role, user, who granted, reason, expiry, state.",
			Schema: obj(props{"realm": realmProp, "user": str("Only this user (id or username)."), "state": enum("active (default) or all.", "active", "all"), "limit": limitProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm, User, State string
					Limit              int
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				path := "/realms/" + esc(r) + "/grants"
				if a.User != "" {
					u, err := h.resolveUser(ctx, r, a.User)
					if err != nil {
						return nil, err
					}
					path = "/realms/" + esc(r) + "/users/" + esc(u.ID) + "/grants"
				}
				q := url.Values{"max": {fmt.Sprint(limit(a.Limit))}}
				if a.State == "all" {
					q.Set("state", "all")
				}
				var gs []idp.RoleGrant
				if err := h.get(ctx, path, q, &gs); err != nil {
					return nil, err
				}
				return map[string]any{"grants": gs, "count": len(gs)}, nil
			}},
		{Name: "list_agents", Description: "Agent identities (AI agents and MCP servers registered in Haven): owner, scopes, audiences, token lifetime, enabled. No credentials.",
			Schema: obj(props{"realm": realmProp}),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a realmArgs
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				var out []map[string]any
				if err := h.get(ctx, "/realms/"+esc(r)+"/agents", nil, &out); err != nil {
					return nil, err
				}
				return map[string]any{"agents": out, "count": len(out)}, nil
			}},
		{Name: "list_agent_credentials", Description: "Credential metadata of one agent (id, scopes, note, expiry, state, last used). The secret is never available after creation.",
			Schema: obj(props{"realm": realmProp, "agent_id": str("Agent id from list_agents.")}, "agent_id"),
			Call: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var a struct {
					Realm   string
					AgentID string `json:"agent_id"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				r, err := h.realm(a.Realm)
				if err != nil {
					return nil, err
				}
				if !idRe.MatchString(a.AgentID) {
					return nil, errors.New("invalid agent_id")
				}
				var out []map[string]any
				if err := h.get(ctx, "/realms/"+esc(r)+"/agents/"+esc(a.AgentID)+"/credentials", nil, &out); err != nil {
					return nil, err
				}
				return map[string]any{"credentials": out, "count": len(out)}, nil
			}},
		{Name: "product_presets", Description: "Redirect URI and client-type presets for Zyvor products (Kryton, Veyron, Kairon, FluxVM). Use register_product_client to create the client.",
			Schema: obj(props{}),
			Call: func(context.Context, json.RawMessage) (any, error) {
				return map[string]any{"products": presetSummaries()}, nil
			}},
	}
}

// page caps a list and says when it was cut.
func page(key string, items []map[string]any, n int) map[string]any {
	total := len(items)
	if total > n {
		items = items[:n]
	}
	return map[string]any{key: items, "count": len(items), "total": total, "truncated": total > n}
}

func (h *Haven) count(p *int) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return *p
}

func (h *Haven) listSimple(ctx context.Context, raw json.RawMessage, key, path string) (any, error) {
	var a struct {
		Realm string
		Limit int
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	r, err := h.realm(a.Realm)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	if err := h.get(ctx, "/realms/"+esc(r)+path, nil, &items); err != nil {
		return nil, err
	}
	return page(key, items, limit(a.Limit)), nil
}

// bump reserves one unit of a per-session creation cap.
func (h *Haven) bump(counter *int, max int, what string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if max > 0 && *counter >= max {
		return fmt.Errorf("session cap reached: this MCP session may create at most %d %s (the operator can raise it with --max-%s)", max, what, what)
	}
	*counter++
	return nil
}

func (h *Haven) unbump(counter *int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if *counter > 0 {
		*counter--
	}
}

// ---- resources ----

func (h *Haven) readResource(ctx context.Context, uri string) (string, string, error) {
	var v any
	var err error
	switch {
	case uri == "haven://realms":
		var rs []idp.Realm
		err = h.get(ctx, "/realms", nil, &rs)
		out := []map[string]any{}
		for _, r := range rs {
			out = append(out, map[string]any{"realm": r.Realm, "enabled": r.Enabled})
		}
		v = out
	case uri == "haven://products":
		v = presetSummaries()
	case strings.HasPrefix(uri, "haven://realm/"):
		name := strings.TrimPrefix(uri, "haven://realm/")
		if !realmRe.MatchString(name) {
			return "", "", errors.New("invalid realm name")
		}
		var m map[string]any
		err = h.get(ctx, "/realms/"+esc(name), nil, &m)
		v = m
	default:
		return "", "", fmt.Errorf("unknown resource %q", short(uri))
	}
	if err != nil {
		return "", "", err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b), "application/json", nil
}
