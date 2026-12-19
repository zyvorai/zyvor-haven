// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestClientClaimMappings(t *testing.T) {
	e := newEnv(t)
	base := "/realms/" + realm + "/clients"
	body := func(mut func(m map[string]any)) map[string]any {
		m := map[string]any{"clientId": "studio", "enabled": true, "publicClient": true,
			"standardFlowEnabled": true, "redirectUris": []string{"https://studio.example.com/cb"}}
		if mut != nil {
			mut(m)
		}
		return m
	}
	rule := func(claim, from, match, value string, prio int) map[string]any {
		return map[string]any{"claim": claim, "from": from, "match": match, "value": value, "priority": prio}
	}
	good := func(m map[string]any) {
		m["claimMappings"] = []any{
			rule("fluxvm_role", "group", "fluxvm-admins", "admin", 100),
			rule("fluxvm_role", "group", "fluxvm-operators", "operator", 50),
		}
		m["claimDefaults"] = map[string]string{"fluxvm_role": "viewer"}
	}
	id := e.createID(base, body(good))
	var got struct {
		ClaimMappings []map[string]any  `json:"claimMappings"`
		ClaimDefaults map[string]string `json:"claimDefaults"`
	}
	if err := json.Unmarshal(e.api(200, "GET", base+"/"+id, nil), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.ClaimMappings) != 2 || got.ClaimMappings[0]["value"] != "admin" || got.ClaimDefaults["fluxvm_role"] != "viewer" {
		t.Fatalf("roundtrip: %+v", got)
	}

	// Every rejected write is a 400 that names the problem and changes nothing.
	long := strings.Repeat("a", 129)
	reject := map[string]func(m map[string]any){
		"reserved claim":   func(m map[string]any) { m["claimMappings"] = []any{rule("sub", "group", "g", "x", 0)} },
		"reserved groups":  func(m map[string]any) { m["claimMappings"] = []any{rule("groups", "group", "g", "x", 0)} },
		"reserved default": func(m map[string]any) { m["claimDefaults"] = map[string]string{"aud": "x"} },
		"bad source":       func(m map[string]any) { m["claimMappings"] = []any{rule("c", "user", "g", "x", 0)} },
		"glob":             func(m map[string]any) { m["claimMappings"] = []any{rule("c", "group", "g*", "x", 0)} },
		"long value":       func(m map[string]any) { m["claimMappings"] = []any{rule("c", "group", "g", long, 0)} },
		"non-string value": func(m map[string]any) {
			m["claimMappings"] = []any{map[string]any{"claim": "c", "from": "group", "match": "g", "value": true}}
		},
		"too many": func(m map[string]any) {
			var rs []any
			for i := 0; i < 21; i++ {
				rs = append(rs, rule("c", "group", "g", "x", i))
			}
			m["claimMappings"] = rs
		},
	}
	for name, mut := range reject {
		code, out, _ := e.call("PUT", base+"/"+id, e.token, body(mut))
		if code != 400 {
			t.Errorf("PUT %s: %d %s", name, code, out)
		}
		nb := body(mut)
		nb["clientId"] = "other-" + strings.ReplaceAll(name, " ", "-")
		if code, out, _ = e.call("POST", base, e.token, nb); code != 400 {
			t.Errorf("POST %s: %d %s", name, code, out)
		}
	}
	if err := json.Unmarshal(e.api(200, "GET", base+"/"+id, nil), &got); err != nil || len(got.ClaimMappings) != 2 {
		t.Fatalf("a rejected write changed the client: %+v %v", got, err)
	}

	// The change is audited with the rules spelled out; an unrelated edit is not.
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) {
		m["claimMappings"] = []any{rule("fluxvm_role", "role", "root", "admin", 7)}
	}))
	e.api(204, "PUT", base+"/"+id, body(func(m map[string]any) {
		m["claimMappings"] = []any{rule("fluxvm_role", "role", "root", "admin", 7)}
		m["name"] = "Studio"
	}))
	evs, err := e.st.ListEvents(context.Background(), realm, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if strings.Contains(ev.Detail, "client-claim-mappings studio") {
			n++
			if ev.Type != "ADMIN_UPDATE" && ev.Type != "ADMIN_CREATE" {
				t.Errorf("type %s", ev.Type)
			}
		}
	}
	// create + the first update; the rename did not change the mappings.
	if n != 2 {
		t.Fatalf("claim mapping audit events: %d, want 2", n)
	}
	var found bool
	for _, ev := range evs {
		found = found || strings.Contains(ev.Detail, `fluxvm_role="admin" when role="root" prio=7`)
	}
	if !found {
		t.Fatal("audit event lacks the rule text")
	}
}
