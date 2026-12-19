// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func cloudBody(h *idHarness) map[string]any {
	return map[string]any{"name": "ci", "issuer": "https://oidc.cluster.example", "jwks": h.jwks(), "audience": "haven",
		"subject": "system:serviceaccount:prod:ci", "scopes": []string{"read"},
		"audiences": []string{"sts.amazonaws.com"}, "omitAzp": true, "subjectTemplate": "system:workload:{client_id}"}
}

func TestWorkloadCloudOptionsEndToEnd(t *testing.T) {
	h := newIDHarness(t)
	var w struct {
		Audiences       []string
		OmitAzp         bool
		SubjectTemplate string
		TokenSubject    string
	}
	if err := json.Unmarshal(h.api(201, "POST", h.r+"/workload-identities", cloudBody(h)), &w); err != nil ||
		len(w.Audiences) != 1 || !w.OmitAzp || w.SubjectTemplate != "system:workload:{client_id}" || w.TokenSubject != "system:workload:wl-ci" {
		t.Fatalf("create: %+v %v", w, err)
	}
	tok := h.jwt("https://oidc.cluster.example", "haven", "system:serviceaccount:prod:ci")
	code, out := h.exchange(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"wl-ci"},
		"subject_token": {tok}, "subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "audience": {"sts.amazonaws.com"}})
	if code != 200 {
		t.Fatalf("exchange %d %v", code, out)
	}
	parts := strings.Split(out["access_token"].(string), ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if _, has := c["azp"]; has || c["aud"] != "sts.amazonaws.com" || c["sub"] != "system:workload:wl-ci" {
		t.Fatalf("claims %v", c)
	}
	// An audience off the list is refused.
	code, out = h.exchange(url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"wl-ci"},
		"subject_token": {tok}, "subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "audience": {"https://evil.example"}})
	if code != 400 || out["error"] != "invalid_target" {
		t.Fatalf("off-list audience %d %v", code, out)
	}
}

func TestWorkloadCloudOptionsValidation(t *testing.T) {
	h := newIDHarness(t)
	with := func(k string, v any) map[string]any { m := cloudBody(h); m[k] = v; return m }
	many := make([]string, 17)
	for i := range many {
		many[i] = "aud" + string(rune('a'+i))
	}
	for name, body := range map[string]map[string]any{
		"wildcard audience":  with("audiences", []string{"*"}),
		"empty audience":     with("audiences", []string{""}),
		"spaced audience":    with("audiences", []string{"a b"}),
		"tab audience":       with("audiences", []string{"a\tb"}),
		"too many audiences": with("audiences", many),
		"unknown variable":   with("subjectTemplate", "x:{user}"),
		"space in template":  with("subjectTemplate", "x y"),
		"quote in template":  with("subjectTemplate", `x"y`),
		"wildcard template":  with("subjectTemplate", "x:*"),
		"uuid template":      with("subjectTemplate", "11111111-2222-3333-4444-555555555555"),
		"long template":      with("subjectTemplate", strings.Repeat("a", 256)),
		"unbalanced":         with("subjectTemplate", "x:{client_id"),
	} {
		code, b, _ := h.call("POST", h.r+"/workload-identities", h.token, body)
		if code != 400 {
			t.Errorf("%s: got %d %s", name, code, b)
		}
	}
	var list []map[string]any
	_ = json.Unmarshal(h.api(200, "GET", h.r+"/workload-identities", nil), &list)
	if len(list) != 0 {
		t.Fatalf("created despite errors: %v", list)
	}
	// Defaults: omitting the options keeps the old behaviour.
	body := cloudBody(h)
	delete(body, "audiences")
	delete(body, "omitAzp")
	delete(body, "subjectTemplate")
	var w struct {
		Audiences       []string
		OmitAzp         bool
		SubjectTemplate string
		TokenSubject    string
	}
	if err := json.Unmarshal(h.api(201, "POST", h.r+"/workload-identities", body), &w); err != nil ||
		len(w.Audiences) != 0 || w.OmitAzp || w.SubjectTemplate != "" || w.TokenSubject != "workload-wl-ci" {
		t.Fatalf("defaults: %+v %v", w, err)
	}
}
