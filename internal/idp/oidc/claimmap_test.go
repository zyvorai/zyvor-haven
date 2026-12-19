// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp/core"
)

func mapClient(t *testing.T, e *denv, id string, rules []core.ClaimMapping, defaults map[string]string) {
	t.Helper()
	c, err := e.st.GetClientByClientID(context.Background(), "r", id)
	if err != nil {
		t.Fatal(err)
	}
	c.ClaimMappings, c.ClaimDefaults = rules, defaults
	if err := e.st.UpdateClient(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

var fluxRules = []core.ClaimMapping{
	{Claim: "fluxvm_role", From: "group", Match: "fluxvm-admins", Value: "admin", Priority: 100},
	{Claim: "fluxvm_role", From: "group", Match: "fluxvm-operators", Value: "operator", Priority: 50},
	{Claim: "team_lead", From: "role", Match: "admin", Value: "yes"},
}

func userinfoOf(t *testing.T, e *denv, at string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", base+"userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+at)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("userinfo %d %s", w.Code, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func TestClaimMappingEmission(t *testing.T) {
	for _, c := range []struct {
		name, scope string
		groups      []string
		want        string // fluxvm_role, "" = absent
	}{
		{"admin", "openid profile", []string{"/fluxvm-admins"}, "admin"},
		{"operator", "openid profile", []string{"/fluxvm-operators"}, "operator"},
		{"both groups, admin wins", "openid profile", []string{"/fluxvm-operators", "/fluxvm-admins"}, "admin"},
		{"nobody: default", "openid profile", nil, "viewer"},
		{"profile scope not granted", "openid", []string{"/fluxvm-admins"}, ""},
		{"email scope is not enough", "openid email", []string{"/fluxvm-admins"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newDEnv(t, devOpts{})
			mapClient(t, e, "cli", fluxRules, map[string]string{"fluxvm_role": "viewer"})
			setGroups(t, e, c.groups)
			out := deviceTokens(t, e, c.scope)
			id := claimsOf(t, out["id_token"].(string))
			got, _ := id["fluxvm_role"].(string)
			if got != c.want {
				t.Fatalf("id token fluxvm_role=%q want %q", got, c.want)
			}
			// Roles feed rules too (alice has the admin role).
			if _, ok := id["team_lead"]; ok != (c.want != "") {
				t.Fatalf("team_lead present=%v", ok)
			}
			// Never in the access token, so a resource server cannot see it.
			at := claimsOf(t, out["access_token"].(string))
			for _, k := range []string{"fluxvm_role", "team_lead"} {
				if _, ok := at[k]; ok {
					t.Fatalf("%s leaked into the access token", k)
				}
			}
			ui := userinfoOf(t, e, out["access_token"].(string))
			if g, _ := ui["fluxvm_role"].(string); g != c.want {
				t.Fatalf("userinfo fluxvm_role=%q want %q", g, c.want)
			}
		})
	}
}

// A mapping belongs to one client. Another client of the same realm, used by
// the same user, gets no custom claim.
func TestClaimMappingIsPerClient(t *testing.T) {
	e := newDEnv(t, devOpts{})
	mapClient(t, e, "cli", fluxRules, nil)
	c, _ := e.st.GetClientByClientID(context.Background(), "r", "xss")
	if len(c.ClaimMappings) != 0 {
		t.Fatal("setup")
	}
	setGroups(t, e, []string{"/fluxvm-admins"})
	g := e.start("xss", "openid profile")
	b := e.browser()
	b.openAndLogin(g, "alice", "pw")
	if w := b.decide(g.UserCode, "approve"); w.Code != 200 {
		t.Fatalf("approve %d", w.Code)
	}
	e.advance(10 * time.Second)
	code, out := e.poll("xss", g.DeviceCode)
	if code != 200 {
		t.Fatalf("token %d %v", code, out)
	}
	if _, ok := claimsOf(t, out["id_token"].(string))["fluxvm_role"]; ok {
		t.Fatal("claim emitted for a client without mappings")
	}
}

// A stored rule for a reserved claim never overrides a real claim.
func TestClaimMappingCannotOverrideStandardClaims(t *testing.T) {
	e := newDEnv(t, devOpts{})
	mapClient(t, e, "cli", []core.ClaimMapping{
		{Claim: "sub", From: "group", Match: "g", Value: "evil"},
		{Claim: "aud", From: "group", Match: "g", Value: "evil"},
		{Claim: "email", From: "group", Match: "g", Value: "evil@x"},
	}, nil)
	setGroups(t, e, []string{"/g"})
	out := deviceTokens(t, e, "openid profile email")
	id := claimsOf(t, out["id_token"].(string))
	if id["sub"] != "u1" || id["aud"] != "cli" || id["email"] != "a@x" {
		t.Fatalf("standard claims overridden: sub=%v aud=%v email=%v", id["sub"], id["aud"], id["email"])
	}
}
