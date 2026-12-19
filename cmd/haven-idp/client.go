// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

// `haven-idp client create|products`: register an application as an OIDC client
// of a haven-idp realm and print the settings that application needs
// (docs/integrations/). It uses the Admin API like config-as-code does; the
// generated secret goes to a file (mode 0600), never to the terminal.

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/clientlogo"
)

const clientUsage = `haven-idp client: register a Zyvor product (or any app) as an OIDC client

Usage:
  haven-idp client products
  haven-idp client create --product NAME --base-url https://app.example.com [options]

Options:
  --product NAME      kryton, kairon, veyron, fluxvm or generic (see "client products")
  --base-url URL      the product's public URL (https; http only for localhost)
  --client-id ID      client id (default: the product's usual one)
  --realm R           realm to register in (default: the admin realm)
  --secret-file PATH  where to write a new client secret (mode 0600, never overwritten;
                      default ./CLIENT_ID.secret)
  --user-login        fluxvm only: also let users sign in (authorization code), with the fluxvm_role
                      claim mapping, so a user can get an ID token for Studio
  --redirect-uri URI  with --user-login: the redirect URI (default http://localhost:8089/callback)
  --role-claim=false  veyron only: do not create the veyron_group claim mapping (default: create it)
  --logo-file PATH    logo for the sign-in, consent, device and sign-out pages: a PNG, JPEG, WebP or SVG
                      file of at most 64 KB, uploaded to Haven (never loaded from a URL). Default: the
                      product's own built-in logo (not for generic)
  --no-logo           do not set the product's built-in logo
  --update            for an existing client: add the redirect URIs and flags it is missing, and set the
                      logo when the client has none (--logo-file replaces it)
  --rotate-secret     for an existing client: generate a new secret (the old one stops working)
  --format env|json   output of the product settings (default env)
  --dev               use the local "haven-idp dev" server
  --port N            port of the dev server (default 8081)
  --url URL, --admin-realm R, --client-id-admin ID, --env-file FILE
                      Admin API connection (HAVEN_IDP_URL, HAVEN_IDP_ADMIN_REALM, ...);
                      the secret comes from HAVEN_IDP_ADMIN_CLIENT_SECRET[_FILE]

Exit codes: 0 ok, 1 failed, 2 usage.
`

// productProfile describes how one product signs people in.
type productProfile struct {
	Name, Title  string
	Display      string // the name the sign-in page shows ("Sign in to Kryton")
	ClientID     string
	Confidential bool
	// Redirects are the exact URIs registered for base (the callback first, then
	// the post-logout landing page where the product uses one).
	Redirects func(base string) []string
	// Env renders the product's own settings.
	Env func(issuer, clientID, secretFile, base string) []envLine
	// ClaimMappings and ClaimDefaults are registered with the client.
	ClaimMappings []idp.ClaimMapping
	ClaimDefaults map[string]string
	// Logo is the built-in logo file (logos/NAME.svg), set when the client is
	// created and, with --update, when it has none. Empty = no built-in logo.
	Logo string
	// Notes are printed to stderr after a successful run.
	Notes []string
}

// Built-in product logos: small original marks, flat or gradient SVG, each
// accepted by the same validation an uploaded logo goes through.
//
//go:embed logos/*.svg
var productLogos embed.FS

// logoDataURI loads and validates a logo file, and returns it as the data URI
// the Admin API takes. The check is the one the server applies, run here first
// to give the operator a precise message before anything is created.
func logoDataURI(raw []byte) (string, error) {
	img, err := clientlogo.Parse(raw)
	if err != nil {
		return "", err
	}
	return img.DataURI(), nil
}

func productLogo(file string) (string, error) {
	raw, err := productLogos.ReadFile("logos/" + file + ".svg")
	if err != nil {
		return "", err
	}
	return logoDataURI(raw)
}

func readLogoFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-chosen path
	if err != nil {
		return "", fmt.Errorf("--logo-file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, clientlogo.MaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("--logo-file: %w", err)
	}
	uri, err := logoDataURI(raw)
	if err != nil {
		return "", fmt.Errorf("--logo-file %s: %w", path, err)
	}
	return uri, nil
}

type envLine struct{ Key, Value, Comment string }

var products = map[string]productProfile{
	"kryton": {
		Name: "kryton", Display: "Kryton", Title: "Kryton web console (browser SSO)", ClientID: "kryton", Confidential: true, Logo: "kryton",
		Redirects: func(b string) []string { return []string{b + "/api/v1/auth/sso/callback", b + "/"} },
		Env: func(iss, id, sf, b string) []envLine {
			return []envLine{
				{"KRYTON_OIDC_ISSUER", iss, ""},
				{"KRYTON_OIDC_CLIENT_ID", id, ""},
				{"KRYTON_OIDC_CLIENT_SECRET_FILE", sf, "mount this file; never put the secret in a values file"},
				{"KRYTON_OIDC_REDIRECT_URL", b + "/api/v1/auth/sso/callback", ""},
				{"KRYTON_OIDC_SCOPES", "openid profile email groups", "\"groups\" puts the user's groups in the ID token"},
				{"KRYTON_OIDC_GROUPS_CLAIM", "groups", ""},
				{"KRYTON_OIDC_ROLE_MAP", `[{"group":"kryton-admins","role":"admin","projects":["*"]}]`, "edit to your groups"},
				{"KRYTON_OIDC_PROVIDER_NAME", "Haven", ""},
				{"KRYTON_OIDC_IDP_LOGOUT", "true", "sign-out also ends the Haven session"},
			}
		},
		Notes: []string{"Kryton reads groups from the ID token: run haven-idp with HAVEN_IDP_GROUPS_CLAIM_CLIENTS=REALM/CLIENT_ID."},
	},
	"kairon": {
		Name: "kairon", Display: "Kairon", Title: "Kairon dashboard (kairon-ui)", ClientID: "kairon-ui", Confidential: true, Logo: "kairon",
		Redirects: func(b string) []string { return []string{b + "/api/v1/auth/oidc/callback", b + "/"} },
		Env: func(iss, id, sf, b string) []envLine {
			return []envLine{
				{"KAIRON_UI_OIDC_ISSUER_URL", iss, ""},
				{"KAIRON_UI_OIDC_CLIENT_ID", id, ""},
				{"KAIRON_UI_OIDC_CLIENT_SECRET", "$(cat " + sf + ")", "read the secret from the file at deploy time"},
				{"KAIRON_UI_OIDC_REDIRECT_URL", b + "/api/v1/auth/oidc/callback", ""},
				{"KAIRON_UI_OIDC_SCOPES", "openid,profile,email,groups", ""},
				{"KAIRON_UI_OIDC_GROUPS_CLAIM", "groups", ""},
				{"KAIRON_UI_OIDC_ADMIN_GROUPS", "kairon-admins", "edit to your groups"},
			}
		},
		Notes: []string{
			"Kairon reads groups from the ID token: run haven-idp with HAVEN_IDP_GROUPS_CLAIM_CLIENTS=REALM/CLIENT_ID.",
			"Kairon names the session after the email claim: every user who signs in needs an email address in Haven (an unverified one is refused).",
		},
	},
	"veyron": {
		Name: "veyron", Display: "Veyron", Title: "Veyron console and API", ClientID: "veyron", Confidential: true, Logo: "veyron",
		Redirects: func(b string) []string { return []string{b + "/api/v1/auth/sso/callback"} },
		Env: func(iss, id, sf, b string) []envLine {
			return []envLine{
				{"VEYRON_OIDC_ISSUER", iss, ""},
				{"VEYRON_OIDC_CLIENT_ID", id, ""},
				{"VEYRON_OIDC_CLIENT_SECRET", "$(cat " + sf + ")", "read the secret from the file at deploy time"},
				{"VEYRON_OIDC_AUDIENCE", id, "Haven access tokens carry the client id as aud"},
				{"VEYRON_OIDC_AUTHORIZATION_URL", iss + "/protocol/openid-connect/auth", ""},
				{"VEYRON_OIDC_TOKEN_URL", iss + "/protocol/openid-connect/token", ""},
				{"VEYRON_OIDC_JWKS_URL", iss + "/protocol/openid-connect/certs", ""},
				{"VEYRON_OIDC_USERINFO_URL", iss + "/protocol/openid-connect/userinfo", ""},
				{"VEYRON_OIDC_REDIRECT_URIS", b + "/api/v1/auth/sso/callback", "the callback Veyron registers with the provider; /console is only where the browser lands afterwards"},
				{"VEYRON_OIDC_ROLE_CLAIM", "veyron_group", "emitted by the claim mapping on this client (profile scope)"},
				{"VEYRON_OIDC_GROUP_ADMIN", "veyron-admins", "value of veyron_group for administrators"},
				{"VEYRON_OIDC_GROUP_WRITE", "editors", "value of veyron_group for users who may write"},
			}
		},
		ClaimMappings: []idp.ClaimMapping{
			{Claim: "veyron_group", From: "group", Match: "veyron-admins", Value: "veyron-admins", Priority: 100},
			{Claim: "veyron_group", From: "group", Match: "editors", Value: "editors", Priority: 50},
		},
		Notes: []string{
			"Veyron needs ES256 support to accept Haven tokens (zyvorai/veyron PR #319); older Veyron releases accept RS256 only and reject them.",
			"Veyron requests only openid profile email, so Haven sends no groups claim. The client has a claim mapping that emits veyron_group (group veyron-admins -> veyron-admins, group editors -> editors; anyone else gets no value and stays read-only): set VEYRON_OIDC_ROLE_CLAIM=veyron_group as printed. --role-claim=false skips it.",
		},
	},
	"fluxvm": {
		Name: "fluxvm", Display: "FluxVM", Title: "FluxVM API (bearer JWTs)", ClientID: "fluxvm", Confidential: true, Logo: "fluxvm",
		Redirects: func(string) []string { return nil },
		Env: func(iss, id, sf, b string) []envLine {
			return []envLine{
				{"auth.oidc_issuer", iss, "config.toml, section [auth]"},
				{"auth.oidc_audience", id, "Haven access tokens carry the client id as aud"},
			}
		},
		Notes: []string{
			"The client is a service account: callers fetch a token with the client-credentials grant and send it as a Bearer token. Access tokens carry no fluxvm_role, so such callers are read-only in FluxVM.",
			"FluxVM only sees fluxvm_role in an ID token. For people, re-run with --user-login (see docs/integrations/fluxvm.md). Keep static [[auth.tokens]] for admins.",
		},
	},
	"generic": {
		Name: "generic", Display: "Application", Title: "Any web application (authorization code + PKCE)", ClientID: "", Confidential: true,
		Redirects: func(b string) []string { return []string{b + "/callback"} },
		Env: func(iss, id, sf, b string) []envLine {
			return []envLine{
				{"OIDC_ISSUER", iss, ""}, {"OIDC_CLIENT_ID", id, ""}, {"OIDC_CLIENT_SECRET_FILE", sf, ""}, {"OIDC_REDIRECT_URI", b + "/callback", ""},
			}
		},
	},
}

func cmdClient(args []string, io_ cfgIO) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	var code int
	var err error
	switch sub {
	case "products":
		names := make([]string, 0, len(products))
		for n := range products {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			_, _ = fmt.Fprintf(io_.Stdout, "%-8s %s\n", n, products[n].Title)
		}
		return exitOK
	case "create":
		code, err = runClientCreate(args, io_)
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(io_.Stdout, clientUsage)
		return exitOK
	default:
		_, _ = fmt.Fprint(io_.Stderr, clientUsage)
		return exitUsage
	}
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprint(io_.Stdout, clientUsage)
		return exitOK
	}
	if err != nil {
		_, _ = fmt.Fprintln(io_.Stderr, "haven-idp:", err)
	}
	return code
}

// clientAdminFactory opens the Admin API; tests replace connect.
var clientConnect = connect

func runClientCreate(args []string, io_ cfgIO) (int, error) {
	fs := flag.NewFlagSet("client create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		product, baseURL, clientID, realm, secretFile, format string
		update, rotate, userLogin                             bool
		redirectURI, logoFile                                 string
		noLogo                                                bool
		f                                                     cfgFlags
	)
	fs.StringVar(&product, "product", "", "")
	fs.StringVar(&baseURL, "base-url", "", "")
	fs.StringVar(&clientID, "client-id", "", "")
	fs.StringVar(&realm, "realm", "", "")
	fs.StringVar(&secretFile, "secret-file", "", "")
	fs.StringVar(&format, "format", "env", "")
	roleClaim := true
	fs.BoolVar(&userLogin, "user-login", false, "")
	fs.StringVar(&redirectURI, "redirect-uri", defaultFluxvmRedirect, "")
	fs.BoolVar(&roleClaim, "role-claim", true, "")
	fs.StringVar(&logoFile, "logo-file", "", "")
	fs.BoolVar(&noLogo, "no-logo", false, "")
	fs.BoolVar(&update, "update", false, "")
	fs.BoolVar(&rotate, "rotate-secret", false, "")
	fs.BoolVar(&f.dev, "dev", false, "")
	fs.IntVar(&f.port, "port", 8081, "")
	fs.StringVar(&f.url, "url", "", "")
	fs.StringVar(&f.adminRealm, "admin-realm", "", "")
	fs.StringVar(&f.clientID, "client-id-admin", "", "")
	fs.StringVar(&f.envFile, "env-file", os.Getenv("HAVEN_IDP_ENV_FILE"), "")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	prof, ok := products[product]
	if !ok {
		return exitUsage, fmt.Errorf("--product must be one of %s", strings.Join(productNames(), ", "))
	}
	if userLogin && product != "fluxvm" {
		return exitUsage, errors.New("--user-login applies to --product fluxvm only")
	}
	if !roleClaim && product != "veyron" {
		return exitUsage, errors.New("--role-claim=false applies to --product veyron only")
	}
	if userLogin {
		if err := checkRedirectURI(redirectURI); err != nil {
			return exitUsage, err
		}
		prof = fluxvmUserLogin(prof, redirectURI)
	}
	if product == "veyron" && !roleClaim {
		prof.ClaimMappings, prof.ClaimDefaults = nil, nil
	}
	if logoFile != "" && noLogo {
		return exitUsage, errors.New("--logo-file and --no-logo cannot be combined")
	}
	var logo *string
	switch {
	case logoFile != "":
		uri, err := readLogoFile(logoFile)
		if err != nil {
			return exitUsage, err
		}
		logo = &uri
	case prof.Logo != "" && !noLogo:
		uri, err := productLogo(prof.Logo)
		if err != nil {
			return exitError, fmt.Errorf("built-in logo: %w", err)
		}
		logo = &uri
	}
	if format != "env" && format != "json" {
		return exitUsage, errors.New("--format must be env or json")
	}
	base, err := cleanBaseURL(baseURL)
	if err != nil {
		return exitUsage, err
	}
	if clientID == "" {
		clientID = prof.ClientID
	}
	if clientID == "" {
		return exitUsage, errors.New("--client-id is required for the generic product")
	}
	if clientID == "haven-admin" || clientID == "haven-console" {
		return exitUsage, fmt.Errorf("client id %q is reserved", clientID)
	}

	api, err := clientConnect(f)
	if err != nil {
		return exitError, err
	}
	if realm == "" {
		realm = f.adminRealm
		if f.dev {
			realm = "demo"
		}
		if realm == "" {
			realm = os.Getenv("HAVEN_IDP_ADMIN_REALM")
		}
	}
	if realm == "" {
		return exitUsage, errors.New("--realm is required (or set --admin-realm / HAVEN_IDP_ADMIN_REALM)")
	}
	idpBase := f.url
	if f.dev {
		idpBase = fmt.Sprintf("http://127.0.0.1:%d", f.port)
	}
	if idpBase == "" {
		idpBase = os.Getenv("HAVEN_IDP_URL")
	}
	issuer := strings.TrimRight(idpBase, "/") + "/realms/" + realm
	if secretFile == "" {
		secretFile = clientID + ".secret"
	}
	if abs, err := filepath.Abs(secretFile); err == nil {
		secretFile = abs // the printed settings must work from any directory
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	want := idp.Client{
		ClientID: clientID, Name: displayName(prof, clientID), Enabled: true, PublicClient: !prof.Confidential, Protocol: "openid-connect",
		RedirectURIs: prof.Redirects(base), StandardFlowEnabled: len(prof.Redirects(base)) > 0,
		ServiceAccountsEnabled: prof.Name == "fluxvm",
		ClaimMappings:          prof.ClaimMappings, ClaimDefaults: prof.ClaimDefaults,
		Attributes: map[string]string{"pkce.code.challenge.method": "S256"}, Logo: logo,
	}
	if prof.Name != "fluxvm" {
		want.WebOrigins = []string{base}
	}
	existing, err := findClient(ctx, api, realm, clientID)
	if err != nil {
		return exitError, fmt.Errorf("look up client: %w", err)
	}
	newSecret := ""
	switch {
	case existing == nil || existing.ID == "":
		if sc, ok := api.(idp.SecretCreator); ok {
			if _, newSecret, err = sc.CreateClientWithSecret(ctx, realm, want); err != nil {
				return exitError, fmt.Errorf("create client: %w", err)
			}
		} else {
			return exitError, errors.New("this Admin API connection cannot return a generated secret")
		}
		_, _ = fmt.Fprintf(io_.Stderr, "Created client %q in realm %q.\n", clientID, realm)
	default:
		cur, err := api.GetClient(ctx, realm, existing.ID)
		if err != nil {
			return exitError, err
		}
		if !update && !rotate {
			_, _ = fmt.Fprintf(io_.Stderr, "Client %q already exists in realm %q; nothing changed (--update adds missing redirect URIs, --rotate-secret issues a new secret).\n", clientID, realm)
			break
		}
		if update {
			added := 0
			for _, u := range want.RedirectURIs {
				if !slices.Contains(cur.RedirectURIs, u) {
					cur.RedirectURIs = append(cur.RedirectURIs, u)
					added++
				}
			}
			for _, o := range want.WebOrigins {
				if !slices.Contains(cur.WebOrigins, o) {
					cur.WebOrigins = append(cur.WebOrigins, o)
				}
			}
			cur.Enabled = true
			if len(want.RedirectURIs) > 0 {
				cur.StandardFlowEnabled = true
			}
			for _, m := range want.ClaimMappings {
				if !slices.Contains(cur.ClaimMappings, m) {
					cur.ClaimMappings = append(cur.ClaimMappings, m)
				}
			}
			for k, v := range want.ClaimDefaults {
				if _, set := cur.ClaimDefaults[k]; !set {
					if cur.ClaimDefaults == nil {
						cur.ClaimDefaults = map[string]string{}
					}
					cur.ClaimDefaults[k] = v
				}
			}
			logoSet := false
			if logo != nil && (logoFile != "" || cur.LogoURI == "") {
				cur.Logo, logoSet = logo, true // the built-in logo only fills a gap; an explicit file replaces
			} else {
				cur.Logo = nil // keep what the client has
			}
			cur.Secret = ""
			if err := api.UpdateClient(ctx, realm, existing.ID, *cur); err != nil {
				return exitError, fmt.Errorf("update client: %w", err)
			}
			_, _ = fmt.Fprintf(io_.Stderr, "Updated client %q: %d redirect URI(s) added.\n", clientID, added)
			if logoSet {
				_, _ = fmt.Fprintf(io_.Stderr, "Set the logo of %q.\n", clientID)
			}
		}
		if rotate {
			s, err := api.RegenerateClientSecret(ctx, realm, existing.ID)
			if err != nil {
				return exitError, fmt.Errorf("rotate secret: %w", err)
			}
			newSecret = s.Value
			_, _ = fmt.Fprintf(io_.Stderr, "Rotated the secret of %q: the old one no longer works.\n", clientID)
		}
	}
	if newSecret != "" {
		if err := writeSecretFile(secretFile, newSecret); err != nil {
			return exitError, err
		}
		abs, _ := filepath.Abs(secretFile)
		_, _ = fmt.Fprintf(io_.Stderr, "Wrote the client secret to %s (mode 0600). It is shown nowhere else.\n", abs)
	}

	lines := prof.Env(issuer, clientID, secretFile, base)
	if format == "json" {
		m := map[string]string{}
		for _, l := range lines {
			m[l.Key] = l.Value
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		_, _ = fmt.Fprintln(io_.Stdout, string(b))
	} else {
		for _, l := range lines {
			if l.Comment != "" {
				_, _ = fmt.Fprintf(io_.Stdout, "# %s\n", l.Comment)
			}
			if strings.ContainsAny(l.Value, " '\"{}[]") && !strings.HasPrefix(l.Value, "$(") {
				_, _ = fmt.Fprintf(io_.Stdout, "%s='%s'\n", l.Key, l.Value)
			} else {
				_, _ = fmt.Fprintf(io_.Stdout, "%s=%s\n", l.Key, l.Value)
			}
		}
	}
	for _, n := range prof.Notes {
		_, _ = fmt.Fprintln(io_.Stderr, "NOTE: "+strings.ReplaceAll(strings.ReplaceAll(n, "REALM", realm), "CLIENT_ID", clientID))
	}
	warnIfNoGroups(io_.Stderr, issuer)
	return exitOK, nil
}

func productNames() []string {
	n := make([]string, 0, len(products))
	for k := range products {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// cleanBaseURL accepts an https URL (http only for localhost) without path.
func cleanBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("--base-url is required")
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("--base-url must be an origin such as https://kryton.example.com (no path, query or credentials)")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1")) {
		return "", errors.New("--base-url must be https (http only for localhost)")
	}
	return u.Scheme + "://" + u.Host, nil
}

func writeSecretFile(path, secret string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-chosen path
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists: not overwritten (pick another --secret-file or delete it)", path)
		}
		return err
	}
	_, err = fh.WriteString(secret) // no trailing newline: kubectl create secret --from-file and env readers take it as is
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// warnIfNoGroups tells the operator when the groups claim is off: products
// that map groups to roles would then refuse everybody.
func warnIfNoGroups(w io.Writer, issuer string) {
	cl := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Get(issuer + "/.well-known/openid-configuration") // #nosec G107 G704 -- the operator's own issuer, given on the command line
	if err != nil {
		return
	}
	defer func() { _ = res.Body.Close() }()
	var doc struct {
		Scopes []string `json:"scopes_supported"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
		return
	}
	if !slices.Contains(doc.Scopes, "groups") {
		_, _ = fmt.Fprintln(w, "WARNING: this issuer does not offer the \"groups\" scope: set HAVEN_IDP_GROUPS_CLAIM_CLIENTS=REALM/CLIENT_ID and restart it, or group-based roles will not work.")
	}
}

// findClient returns the client with this client id, or nil.
func findClient(ctx context.Context, api idp.Provider, realm, clientID string) (*idp.Client, error) {
	if f, ok := api.(interface {
		FindClientByClientID(ctx context.Context, realm, clientID string) (*idp.Client, error)
	}); ok {
		return f.FindClientByClientID(ctx, realm, clientID)
	}
	all, err := api.ListClients(ctx, realm)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ClientID == clientID {
			return &all[i], nil
		}
	}
	return nil, nil
}

func displayName(p productProfile, clientID string) string {
	if p.Name == "generic" {
		return clientID
	}
	return p.Display
}

const defaultFluxvmRedirect = "http://localhost:8089/callback"

// fluxvmUserLogin turns the service-account preset into one that can also give
// a user an ID token (authorization code) carrying the fluxvm_role claim.
func fluxvmUserLogin(p productProfile, redirect string) productProfile {
	p.Redirects = func(string) []string { return []string{redirect} }
	p.ClaimMappings = []idp.ClaimMapping{
		{Claim: "fluxvm_role", From: "group", Match: "fluxvm-admins", Value: "admin", Priority: 100},
	}
	p.ClaimDefaults = map[string]string{"fluxvm_role": "viewer"}
	p.Notes = []string{
		"User login is on: group fluxvm-admins -> fluxvm_role=admin, everyone else viewer (docs/claim-mapping.md).",
		"FluxVM only sees fluxvm_role in the ID token, never in an access token. Get an ID token with the authorization code flow (scope \"openid profile\", PKCE S256, redirect URI " + redirect + ") and take id_token from the token response.",
		"Studio has no OIDC login: open /console/#/token and paste the ID token; Studio sends it as Authorization: Bearer. Details: docs/integrations/fluxvm.md.",
	}
	return p
}

func checkRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("--redirect-uri must be an absolute URL without credentials or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1")) {
		return errors.New("--redirect-uri must be https (http only for localhost)")
	}
	return nil
}
