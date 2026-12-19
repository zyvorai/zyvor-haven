// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin

import (
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/clientlogo"
	"github.com/zyvorai/haven/internal/idp/core"
	"github.com/zyvorai/haven/internal/idp/oidc"
)

func (a *api) clientRoutes(m *http.ServeMux) {
	p := pathPrefix + "/realms/{r}/clients"
	m.HandleFunc("GET "+p, a.listClients)
	m.HandleFunc("POST "+p, a.op("client", "create", a.createClient))
	m.HandleFunc("GET "+p+"/{id}", a.getClient)
	m.HandleFunc("PUT "+p+"/{id}", a.op("client", "update", a.updateClient))
	m.HandleFunc("DELETE "+p+"/{id}", a.op("client", "delete", a.deleteClient))
	m.HandleFunc("POST "+p+"/{id}/secret", a.op("secret", "action", a.regenerateSecret))
	m.HandleFunc("GET "+p+"/{id}/secret", func(w http.ResponseWriter, _ *http.Request) {
		notImplemented(w, "client secrets are stored hashed and cannot be read; regenerate instead")
	})
	m.HandleFunc("GET "+p+"/{id}/secret/rotated", rotatedNotFound)
	m.HandleFunc("DELETE "+p+"/{id}/secret/rotated", rotatedNotFound)
}

func rotatedNotFound(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotFound, "rotated secrets are not supported")
}

func (a *api) listClients(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	cs, err := a.cfg.Store.ListClients(r.Context(), rl.Name)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	want := r.URL.Query().Get("clientId")
	out := make([]idp.Client, 0, len(cs))
	for _, c := range cs {
		if want != "" && c.ClientID != want {
			continue
		}
		out = append(out, clientToWire(c))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *api) getClient(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	c, err := a.cfg.Store.GetClient(r.Context(), rl.Name, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, clientToWire(c))
}

func (a *api) createClient(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	var in idp.Client
	if _, err := decode(r, &in); err != nil {
		a.fail(w, r, err)
		return
	}
	c, err := clientFromWire(in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	c.Realm = rl.Name
	logo, err := a.wireLogo(in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !a.guardClient(w, r, rl, c) {
		return
	}
	var secret string
	if !c.Public {
		if secret, err = newSecret(); err != nil {
			a.fail(w, r, err)
			return
		}
		c.SecretHash = oidc.HashSecret(secret)
	}
	if err := a.cfg.Store.CreateClient(r.Context(), c); err != nil {
		a.fail(w, r, err)
		return
	}
	// The store may assign the ID, so look it up.
	stored, err := a.cfg.Store.GetClientByClientID(r.Context(), rl.Name, c.ClientID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, rl, "CREATE", "client", stored.ClientID)
	a.auditClaimMappings(r, rl, core.Client{}, stored)
	if err := a.applyLogo(r, rl, stored, logo); err != nil {
		// The client exists; say so, so the operator retries the logo on the client, not a create.
		a.fail(w, r, fmt.Errorf("client created, but its logo was not stored: %w", err))
		return
	}
	if !stored.Enabled {
		// A body without "enabled": true creates a disabled client, which sign-in refuses with a bare
		// "Invalid client." Say so in the operator's log (the end user is told nothing more).
		a.cfg.Logger.Warn("admin: client created disabled; set \"enabled\": true or sign-in will fail",
			"realm", rl.Name, "client_id", stored.ClientID)
	}
	body := map[string]string{"id": stored.ID}
	if secret != "" {
		body["secret"] = secret
	}
	created(w, pathPrefix+"/realms/"+rl.Name+"/clients/"+stored.ID, body)
}

func (a *api) updateClient(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	cur, err := a.cfg.Store.GetClient(r.Context(), rl.Name, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var in idp.Client
	if _, err := decode(r, &in); err != nil {
		a.fail(w, r, err)
		return
	}
	next, err := clientFromWire(in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if next.ClientID != cur.ClientID {
		a.fail(w, r, bad("clientId cannot be changed"))
		return
	}
	next.ID, next.Realm, next.CreatedAt = cur.ID, cur.Realm, cur.CreatedAt
	logo, err := a.wireLogo(in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !next.Public {
		next.SecretHash = cur.SecretHash
	}
	if !a.guardClient(w, r, rl, next) {
		return
	}
	if err := a.cfg.Store.UpdateClient(r.Context(), next); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, rl, "UPDATE", "client", next.ClientID)
	a.auditClaimMappings(r, rl, cur, next)
	if err := a.applyLogo(r, rl, cur, logo); err != nil {
		a.fail(w, r, fmt.Errorf("client updated, but its logo was not stored: %w", err))
		return
	}
	noContent(w)
}

func (a *api) deleteClient(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	cur, err := a.cfg.Store.GetClient(r.Context(), rl.Name, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if strings.EqualFold(rl.Name, a.cfg.AdminRealm) {
		for _, id := range a.cfg.AdminClients {
			if id == cur.ClientID {
				writeErr(w, http.StatusConflict, "the admin client cannot be deleted")
				return
			}
		}
	}
	if err := a.cfg.Store.DeleteClient(r.Context(), rl.Name, cur.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, rl, "DELETE", "client", cur.ClientID)
	noContent(w)
}

func (a *api) regenerateSecret(w http.ResponseWriter, r *http.Request) {
	rl, ok := a.realmOf(w, r)
	if !ok {
		return
	}
	cur, err := a.cfg.Store.GetClient(r.Context(), rl.Name, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if cur.Public {
		a.fail(w, r, bad("public clients have no secret"))
		return
	}
	if strong, err := a.strongClientAuth(r, rl.Name, cur); err != nil {
		a.fail(w, r, err)
		return
	} else if strong {
		writeErr(w, http.StatusConflict, "this client authenticates with a key or certificate; change its authentication settings first")
		return
	}
	secret, err := newSecret()
	if err != nil {
		a.fail(w, r, err)
		return
	}
	cur.SecretHash = oidc.HashSecret(secret)
	if err := a.cfg.Store.UpdateClient(r.Context(), cur); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, rl, "ACTION", "client-secret", cur.ClientID)
	writeJSON(w, http.StatusOK, idp.ClientSecret{Type: "secret", Value: secret})
}

// auditClaimMappings records a change to a client's claim mappings as its own
// admin event, with the rules spelled out, because they decide what a relying
// party is told about a user (for example an admin role).
func (a *api) auditClaimMappings(r *http.Request, rl core.Realm, before, after core.Client) {
	if reflect.DeepEqual(claimMapDoc(before), claimMapDoc(after)) {
		return
	}
	a.audit(r, rl, "UPDATE", "client-claim-mappings", after.ClientID+" "+claimMapSummary(after))
}

func claimMapDoc(c core.Client) [2]any {
	if len(c.ClaimMappings) == 0 && len(c.ClaimDefaults) == 0 {
		return [2]any{}
	}
	return [2]any{c.ClaimMappings, c.ClaimDefaults}
}

// claimMapSummary renders rules and defaults compactly. Every field is already
// validated to be printable, at most 128 characters.
func claimMapSummary(c core.Client) string {
	if len(c.ClaimMappings) == 0 && len(c.ClaimDefaults) == 0 {
		return "rules=none"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "rules=%d defaults=%d", len(c.ClaimMappings), len(c.ClaimDefaults))
	for _, m := range c.ClaimMappings {
		op := "="
		if m.Prefix {
			op = "^="
		}
		fmt.Fprintf(&b, " [%s=%q when %s%s%q prio=%d]", m.Claim, m.Value, m.From, op, m.Match, m.Priority)
	}
	for _, k := range slices.Sorted(maps.Keys(c.ClaimDefaults)) {
		fmt.Fprintf(&b, " [default %s=%q]", k, c.ClaimDefaults[k])
	}
	return b.String()
}

// logoChange is what a create or update body says about the logo: nothing
// (keep), a new image, or "" (remove).
type logoChange struct {
	set    bool
	remove bool
	img    clientlogo.Image
}

// wireLogo validates the logo of a client body before anything is stored. The
// logo must be an uploaded image carried inline: a URL is refused, because the
// pages never load images from other sites.
func (a *api) wireLogo(in idp.Client) (logoChange, error) {
	if in.Logo == nil {
		return logoChange{}, nil
	}
	if *in.Logo == "" {
		return logoChange{remove: true}, nil
	}
	img, err := clientlogo.ParseDataURI(*in.Logo)
	if err != nil {
		return logoChange{}, bad("invalid logo: " + err.Error())
	}
	if _, ok := core.StoreAs[core.ClientLogoStore](a.cfg.Store); !ok {
		return logoChange{}, bad("this store does not keep client logos")
	}
	return logoChange{set: true, img: img}, nil
}

// applyLogo stores or removes the logo of cl (the stored client) and records
// it as its own admin event.
func (a *api) applyLogo(r *http.Request, rl core.Realm, cl core.Client, ch logoChange) error {
	if !ch.set && !ch.remove {
		return nil
	}
	ls, ok := core.StoreAs[core.ClientLogoStore](a.cfg.Store)
	if !ok {
		return nil // only reachable for remove on a store without logos: nothing to remove
	}
	if ch.remove {
		if cl.LogoType == "" {
			return nil
		}
		if err := ls.DeleteClientLogo(r.Context(), rl.Name, cl.ID); err != nil {
			return err
		}
		a.audit(r, rl, "UPDATE", "client-logo", cl.ClientID+" removed")
		return nil
	}
	if cl.LogoVersion == ch.img.Version() && cl.LogoType == ch.img.Type {
		return nil
	}
	err := ls.PutClientLogo(r.Context(), rl.Name, cl.ID, core.ClientLogo{Type: ch.img.Type, Data: ch.img.Data, Version: ch.img.Version()})
	if err != nil {
		return err
	}
	a.audit(r, rl, "UPDATE", "client-logo", fmt.Sprintf("%s %s %d bytes", cl.ClientID, ch.img.Type, len(ch.img.Data)))
	return nil
}
