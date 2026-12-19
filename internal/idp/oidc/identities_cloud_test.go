// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/idp/core"
)

const awsAud = "sts.amazonaws.com"

func cloudWorkload(ie *idEnv, mut func(*core.WorkloadIdentity)) {
	ie.workload("ci", func(w *core.WorkloadIdentity) {
		w.Audiences = []string{awsAud, "api://AzureADTokenExchange"}
		if mut != nil {
			mut(w)
		}
	})
}

func TestWorkloadDefaultsUnchanged(t *testing.T) {
	ie := newIDEnv(t)
	ie.workload("ci", nil)
	_, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), nil)
	c := claimsOf(t, out["access_token"].(string))
	if c["sub"] != "workload-wl-ci" || c["aud"] != "wl-ci" || c["azp"] != "wl-ci" {
		t.Fatalf("claims %v", c)
	}
	// With no allow-list, any audience or resource is still refused.
	for _, k := range []string{"audience", "resource"} {
		code, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), url.Values{k: {awsAud}})
		wantErr(t, code, out, 400, "invalid_target")
	}
}

func TestWorkloadAudienceAllowList(t *testing.T) {
	ie := newIDEnv(t)
	cloudWorkload(ie, nil)
	for _, k := range []string{"audience", "resource"} {
		code, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), url.Values{k: {awsAud}})
		if code != 200 {
			t.Fatalf("%s: %d %v", k, code, out)
		}
		c := claimsOf(t, out["access_token"].(string))
		if c["aud"] != awsAud || c["azp"] != "wl-ci" || c["client_id"] != "wl-ci" {
			t.Fatalf("%s: claims %v", k, c)
		}
	}
	// No audience requested: the default stays the client id.
	_, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), nil)
	if claimsOf(t, out["access_token"].(string))["aud"] != "wl-ci" {
		t.Fatalf("default aud: %v", out)
	}
	if ev, ok := ie.lastEvent("WORKLOAD_TOKEN"); !ok || !strings.HasSuffix(ev.Detail, "aud=wl-ci") {
		t.Fatalf("event %+v", ev)
	}
}

func TestWorkloadAudienceNegative(t *testing.T) {
	ie := newIDEnv(t)
	cloudWorkload(ie, nil)
	for name, v := range map[string]url.Values{
		"not on list":  {"audience": {"https://evil.example"}},
		"prefix":       {"audience": {awsAud + "/x"}},
		"case":         {"audience": {"STS.amazonaws.com"}},
		"two":          {"audience": {awsAud, "api://AzureADTokenExchange"}},
		"audience+res": {"audience": {awsAud}, "resource": {"api://AzureADTokenExchange"}},
		"empty":        {"audience": {""}},
		"wildcard":     {"audience": {"*"}},
	} {
		code, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), v)
		if code != 400 || out["error"] != "invalid_target" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	ev, _ := ie.lastEvent("WORKLOAD_TOKEN_ERROR")
	if ev.ClientID != "wl-ci" {
		t.Fatalf("event %+v", ev)
	}
}

func TestWorkloadAzpOption(t *testing.T) {
	for _, omit := range []bool{false, true} {
		ie := newIDEnv(t)
		cloudWorkload(ie, func(w *core.WorkloadIdentity) { w.OmitAzp = omit })
		_, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), url.Values{"audience": {awsAud}})
		c := claimsOf(t, out["access_token"].(string))
		azp, has := c["azp"]
		if c["aud"] != awsAud || c["client_id"] != "wl-ci" {
			t.Fatalf("omit=%v claims %v", omit, c)
		}
		if omit && has {
			t.Fatalf("azp must be omitted: %v", c)
		}
		if !omit && azp != "wl-ci" {
			t.Fatalf("azp must be present: %v", c)
		}
	}
}

func TestWorkloadSubjectTemplate(t *testing.T) {
	ie := newIDEnv(t)
	cloudWorkload(ie, func(w *core.WorkloadIdentity) { w.SubjectTemplate = "system:workload:{realm}:ci" })
	_, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), nil)
	if sub := claimsOf(t, out["access_token"].(string))["sub"]; sub != "system:workload:r:ci" {
		t.Fatalf("sub %v", sub)
	}
	ie2 := newIDEnv(t)
	cloudWorkload(ie2, func(w *core.WorkloadIdentity) { w.SubjectTemplate = "zyvor:{client_id}" })
	_, out = ie2.exchangeJWT("wl-ci", ie2.k8sToken(nil), nil)
	if sub := claimsOf(t, out["access_token"].(string))["sub"]; sub != "zyvor:wl-ci" {
		t.Fatalf("sub %v", sub)
	}
}

// A template that reached the store by some other route (an old row, a bad
// import) still cannot produce a hostile subject: the token is refused.
func TestWorkloadHostileStoredTemplateFailsClosed(t *testing.T) {
	for _, tpl := range []string{"a b", "{user}", "x\"y", "*", "11111111-2222-3333-4444-555555555555"} {
		ie := newIDEnv(t)
		cloudWorkload(ie, func(w *core.WorkloadIdentity) { w.SubjectTemplate = tpl })
		code, out := ie.exchangeJWT("wl-ci", ie.k8sToken(nil), nil)
		wantErr(t, code, out, 500, "server_error")
	}
}
