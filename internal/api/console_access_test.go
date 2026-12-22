// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/auth"
)

func TestConsoleAccess(t *testing.T) {
	sessions := auth.NewStoreFromEnv()
	h := NewRouter(nil, nil, sessions)
	tok := sessions.Issue("alice", "admin", "local").Token

	if rec := do(t, h, http.MethodGet, "/api/v1/console/access", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}

	get := func() map[string]any {
		rec := do(t, h, http.MethodGet, "/api/v1/console/access", tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	closedGate(t)
	if got := get(); got["adminGroups"] != float64(0) || got["adminRoles"] != float64(0) || got["allowAnyUser"] != false {
		t.Fatalf("closed gate: %v", got)
	}

	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "haven-admins, ops")
	t.Setenv("HAVEN_OIDC_ADMIN_ROLES", "console-admin")
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	// The dev opt-in only counts against a loopback identity server (anyUserHonored).
	t.Setenv("HAVEN_OIDC_ISSUER", "http://127.0.0.1:8081/realms/demo")
	got := get()
	if got["adminGroups"] != float64(2) || got["adminRoles"] != float64(1) || got["allowAnyUser"] != true {
		t.Fatalf("configured gate: %v", got)
	}

	// Against a non-loopback issuer the opt-in is requested but not honored, so it is not reported.
	t.Setenv("HAVEN_OIDC_ISSUER", "https://idp.example.com/realms/demo")
	if got := get(); got["allowAnyUser"] != false {
		t.Fatalf("opt-in must not count against a non-loopback issuer: %v", got)
	}

	rec := do(t, h, http.MethodGet, "/api/v1/console/access", tok, "")
	if strings.Contains(rec.Body.String(), "haven-admins") {
		t.Fatalf("group names must not be returned: %s", rec.Body)
	}
}
