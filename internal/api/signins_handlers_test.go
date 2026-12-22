// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/auth"
	"github.com/zyvorai/haven/internal/idp"
)

type signinProvider struct {
	idp.Provider
	realm string
	max   int
	evs   []idp.LoginEvent
	err   error
}

func (p *signinProvider) ListLoginEvents(_ context.Context, realm string, max int) ([]idp.LoginEvent, error) {
	p.realm, p.max = realm, max
	return p.evs, p.err
}

func TestConsoleSignins(t *testing.T) {
	sessions := auth.NewStoreFromEnv()
	tok := sessions.Issue("alice", "admin", "local").Token
	p := &signinProvider{evs: []idp.LoginEvent{
		{Time: 3000, Type: "LOGIN", User: "alice", ClientID: "haven-console", IP: "10.0.0.5"},
		{Time: 2000, Type: "LOGIN_ERROR", User: "bob", ClientID: "app", IP: "10.0.0.9", Detail: "account_locked"},
		{Time: 1000, Type: "LOGIN_ERROR", Detail: "rate_limited", IP: "10.0.0.9"},
	}}
	h := NewRouter(idp.NewStaticBackend(p, "http://idp.test", "haven-admin"), nil, sessions)

	if rec := do(t, h, http.MethodGet, "/api/v1/console/signins", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}

	rec := do(t, h, http.MethodGet, "/api/v1/console/signins?realm=acme&limit=2", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if p.realm != "acme" || p.max != 2 {
		t.Fatalf("forwarded realm %q max %d", p.realm, p.max)
	}
	var got struct {
		Realm  string       `json:"realm"`
		Events []signinView `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Realm != "acme" || len(got.Events) != 2 {
		t.Fatalf("response: %+v", got)
	}
	if e := got.Events[0]; e.Outcome != "success" || e.User != "alice" || e.Source != "10.0.0.5" {
		t.Fatalf("success row: %+v", e)
	}
	if e := got.Events[1]; e.Outcome != "failure" || e.Reason != "account_locked" || e.User != "bob" {
		t.Fatalf("failure row: %+v", e)
	}

	// The default realm and limit apply; an oversized limit is capped.
	do(t, h, http.MethodGet, "/api/v1/console/signins?limit=100000", tok, "")
	if p.realm != idp.BootstrapRealm() || p.max != signinsMaxLimit {
		t.Fatalf("defaults: realm %q max %d", p.realm, p.max)
	}
	for _, bad := range []string{"limit=0", "limit=abc", "limit=-3"} {
		if rec := do(t, h, http.MethodGet, "/api/v1/console/signins?"+bad, tok, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", bad, rec.Code)
		}
	}

	// Read-only: no other method is routed.
	if rec := do(t, h, http.MethodPost, "/api/v1/console/signins", tok, "{}"); rec.Code == http.StatusOK {
		t.Fatalf("POST must not succeed: %d", rec.Code)
	}
}

func TestConsoleSigninsEmptyIsArray(t *testing.T) {
	sessions := auth.NewStoreFromEnv()
	tok := sessions.Issue("alice", "admin", "local").Token
	h := NewRouter(idp.NewStaticBackend(&signinProvider{}, "http://idp.test", "haven-admin"), nil, sessions)
	rec := do(t, h, http.MethodGet, "/api/v1/console/signins", tok, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"events":[]`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestConsoleSigninsUnsupportedBackend(t *testing.T) {
	sessions := auth.NewStoreFromEnv()
	tok := sessions.Issue("alice", "admin", "local").Token
	// idp.Provider alone has no ListLoginEvents.
	h := NewRouter(idp.NewStaticBackend(&secretProvider{}, "http://idp.test", "haven-admin"), nil, sessions)
	if rec := do(t, h, http.MethodGet, "/api/v1/console/signins", tok, ""); rec.Code != http.StatusNotImplemented {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
