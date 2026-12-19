// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package native

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/zyvorai/haven/internal/idp"
)

// mergeURIs keeps existing redirect URIs, appends wanted ones, drops host
// wildcards (haven-idp rejects any "*") and duplicates.
func mergeURIs(existing, wanted []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range append(append([]string{}, existing...), wanted...) {
		s = strings.TrimSpace(s)
		if s == "" || strings.Contains(s, "*") {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// originsOf returns the distinct scheme://host origins of redirect URIs.
// haven-idp accepts only exact origins (not Keycloak's "+" shorthand).
func originsOf(uris []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range uris {
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		o := u.Scheme + "://" + u.Host
		if _, ok := seen[o]; ok {
			continue
		}
		seen[o] = struct{}{}
		out = append(out, o)
	}
	return out
}

// consoleLogo is the console client's logo as a pointer for Client.Logo, nil if unavailable.
func consoleLogo() *string {
	if u := idp.ConsoleLogo(); u != "" {
		return &u
	}
	return nil
}

// EnsureHavenConsoleClient creates or updates the public PKCE console client,
// merging redirect URIs into any existing set. Wildcard URIs left by older
// versions are dropped, since haven-idp rejects them.
func (c *Client) EnsureHavenConsoleClient(ctx context.Context, realm string, consoleBases ...string) error {
	if realm == "" {
		realm = idp.BootstrapRealm()
	}
	clientID := idp.ConsoleClientID()
	want := idp.ConsoleRedirectURIs(consoleBases...)

	found, err := c.FindClientByClientID(ctx, realm, clientID)
	if err != nil {
		return err
	}
	existing := found
	if existing == nil || existing.ID == "" {
		return c.CreateClient(ctx, realm, idp.Client{
			Logo:                consoleLogo(),
			ClientID:            clientID,
			Name:                "Haven Console",
			Enabled:             true,
			PublicClient:        true,
			Protocol:            "openid-connect",
			StandardFlowEnabled: true,
			RedirectURIs:        mergeURIs(nil, want),
			WebOrigins:          originsOf(want),
			Attributes:          map[string]string{"pkce.code.challenge.method": "S256"},
		})
	}
	cl, err := c.GetClient(ctx, realm, existing.ID)
	if err != nil {
		return err
	}
	cl.RedirectURIs = mergeURIs(cl.RedirectURIs, want)
	cl.WebOrigins = originsOf(want)
	cl.PublicClient = true
	cl.StandardFlowEnabled = true
	cl.DirectAccessGrantsEnabled = false
	cl.Enabled = true
	cl.Secret = ""
	if cl.LogoURI == "" {
		// Only fill in a missing logo: an operator's own logo is never replaced.
		cl.Logo = consoleLogo()
	}
	attrs := make(map[string]string, len(cl.Attributes)+1)
	for k, v := range cl.Attributes {
		attrs[k] = v
	}
	attrs["pkce.code.challenge.method"] = "S256"
	cl.Attributes = attrs
	return c.UpdateClient(ctx, realm, existing.ID, *cl)
}

// BootstrapRealm creates the realm if missing (a concurrent 409 is ignored)
// and ensures the console client. A new realm also gets the "kubernetes"
// client.
func (c *Client) BootstrapRealm(ctx context.Context, name string) error {
	exists, err := c.RealmExists(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		err := c.CreateRealm(ctx, idp.Realm{Realm: name, DisplayName: "Private Cloud", Enabled: true})
		if err != nil && !errors.Is(err, idp.ErrConflict) {
			return err
		}
	}
	if err := c.EnsureHavenConsoleClient(ctx, name); err != nil {
		return err
	}
	if exists {
		return nil
	}
	err = c.CreateClient(ctx, name, idp.Client{
		ClientID:            "kubernetes",
		Name:                "Kubernetes API",
		Enabled:             true,
		Protocol:            "openid-connect",
		StandardFlowEnabled: true,
	})
	if err != nil && !errors.Is(err, idp.ErrConflict) {
		return err
	}
	return nil
}
