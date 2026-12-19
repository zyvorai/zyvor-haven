// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// agentAdmin registers an agent owned by alice (made haven-admin) that may use
// the Admin API audience, and returns a function that exchanges its credential
// for a token with the given scope.
func agentAdmin(t *testing.T, h *idHarness, scopes []string) (clientID string, exchange func(scope string) (int, map[string]any)) {
	t.Helper()
	ctx := context.Background()
	u, err := h.st.GetUser(ctx, realm, h.uid)
	if err != nil {
		t.Fatal(err)
	}
	u.Roles = append(u.Roles, "haven-admin")
	if err := h.st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	aud := h.srv.URL + "/admin/v1"
	var ag struct {
		ClientID string `json:"clientId"`
		ID       string `json:"id"`
	}
	if err := json.Unmarshal(h.api(201, "POST", h.r+"/agents", map[string]any{"name": "mcp-admin", "ownerUserId": h.uid,
		"scopes": scopes, "audiences": []string{aud}}), &ag); err != nil {
		t.Fatal(err)
	}
	var cred struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(h.api(201, "POST", h.r+"/agents/"+ag.ID+"/credentials", map[string]any{"ttlSeconds": 600}), &cred); err != nil {
		t.Fatal(err)
	}
	return ag.ClientID, func(scope string) (int, map[string]any) {
		return h.agExchange(ag.ClientID, cred.Secret, url.Values{"scope": {scope}, "audience": {aud}})
	}
}

func TestAdminAcceptsDelegatedAgentToken(t *testing.T) {
	h := newIDHarness(t)
	cid, exchange := agentAdmin(t, h, []string{"haven:admin:read", "haven:admin:write"})

	code, out := exchange("haven:admin:read")
	if code != 200 {
		t.Fatalf("exchange: %d %v", code, out)
	}
	rd, _ := out["access_token"].(string)

	// Read works, write is refused for a read-only token.
	if c, b, _ := h.call("GET", "/realms/"+realm+"/clients", rd, nil); c != 200 {
		t.Fatalf("read with agent token: %d %s", c, b)
	}
	if c, _, _ := h.call("POST", "/realms/"+realm+"/roles", rd, map[string]any{"name": "x"}); c != 403 {
		t.Fatalf("write with read-only agent token: want 403 got %d", c)
	}

	// A write-scoped token writes, and the audit event names the agent, the
	// route (via) and the reason.
	_, out = exchange("haven:admin:write")
	wr, _ := out["access_token"].(string)
	req, _ := http.NewRequest("POST", h.srv.URL+"/admin/v1/realms/"+realm+"/roles", strings.NewReader(`{"name":"viewer"}`))
	req.Header.Set("Authorization", "Bearer "+wr)
	req.Header.Set("X-Haven-Reason", "grant viewer for the audit demo")
	req.Header.Set("X-Haven-Via", "mcp")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("write with write-scoped agent token: %d", resp.StatusCode)
	}
	found := false
	for _, e := range h.eventsOf("ADMIN_CREATE") {
		if strings.Contains(e.Detail, "role viewer") && strings.Contains(e.Detail, "via=mcp by=agent:"+cid+" reason=grant viewer for the audit demo") && e.UserID == "agent:"+cid {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit event with actor, via and reason not found: %+v", h.eventsOf("ADMIN_CREATE"))
	}
}

func TestAdminRejectsAgentTokenWhenNotEntitled(t *testing.T) {
	h := newIDHarness(t)
	_, exchange := agentAdmin(t, h, []string{"haven:admin:read", "other:scope"})

	// Wrong scope: the token has no admin scope at all.
	_, out := exchange("other:scope")
	tok, _ := out["access_token"].(string)
	if c, _, _ := h.call("GET", "/realms/"+realm+"/clients", tok, nil); c != 403 {
		t.Fatalf("token without haven:admin:read: want 403 got %d", c)
	}

	_, out = exchange("haven:admin:read")
	tok, _ = out["access_token"].(string)
	if c, _, _ := h.call("GET", "/realms/"+realm+"/clients", tok, nil); c != 200 {
		t.Fatalf("baseline read: %d", c)
	}

	// The owner loses haven-admin: the same token stops working at once.
	ctx := context.Background()
	u, _ := h.st.GetUser(ctx, realm, h.uid)
	u.Roles = []string{"ops"}
	if err := h.st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := h.call("GET", "/realms/"+realm+"/clients", tok, nil); c != 403 {
		t.Fatalf("owner without haven-admin: want 403 got %d", c)
	}
}

func TestAdminRejectsAgentTokenForOtherAudience(t *testing.T) {
	h := newIDHarness(t)
	// An agent whose audience list does not include the Admin API cannot get a
	// token the Admin API accepts (default aud is its own client id).
	ctx := context.Background()
	u, _ := h.st.GetUser(ctx, realm, h.uid)
	u.Roles = append(u.Roles, "haven-admin")
	_ = h.st.UpdateUser(ctx, u)
	var ag struct{ ClientID, ID string }
	_ = json.Unmarshal(h.api(201, "POST", h.r+"/agents", map[string]any{"name": "noaud", "ownerUserId": h.uid, "scopes": []string{"haven:admin:read"}}), &ag)
	var cred struct{ Secret string }
	_ = json.Unmarshal(h.api(201, "POST", h.r+"/agents/"+ag.ID+"/credentials", map[string]any{}), &cred)
	code, out := h.agExchange(ag.ClientID, cred.Secret, url.Values{"scope": {"haven:admin:read"}})
	if code != 200 {
		t.Fatalf("exchange: %d %v", code, out)
	}
	tok, _ := out["access_token"].(string)
	if c, _, _ := h.call("GET", "/realms/"+realm+"/clients", tok, nil); c != 403 {
		t.Fatalf("token for another audience: want 403 got %d", c)
	}
}
