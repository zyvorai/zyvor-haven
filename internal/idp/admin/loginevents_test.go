// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/core"
)

func TestLoginEventsAdmin(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	uid := e.createID("/realms/"+realm+"/users", map[string]any{"username": "carol", "enabled": true})
	t0 := time.Now().UTC().Add(-time.Hour)
	add := func(i int, typ, user, detail string) {
		if err := e.st.AppendEvent(ctx, core.Event{Time: t0.Add(time.Duration(i) * time.Second), Realm: realm,
			Type: typ, UserID: user, ClientID: "app", IP: "192.0.2.7", Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	add(1, "LOGIN", uid, "")
	add(2, "LOGIN_ERROR", uid, "account_locked")
	add(3, "ADMIN_CREATE", uid, "user /x")
	add(4, "LOGIN_ERROR", "", "rate_limited")
	add(5, "LOGIN_ERROR", "gone-id", "invalid_credentials")

	var evs []idp.LoginEvent
	if err := json.Unmarshal(e.api(200, "GET", "/realms/"+realm+"/login-events", nil), &evs); err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, v := range evs {
		types = append(types, fmt.Sprintf("%s/%s/%s", v.Type, v.User, v.Detail))
	}
	want := "LOGIN_ERROR//invalid_credentials LOGIN_ERROR//rate_limited LOGIN_ERROR/carol/account_locked LOGIN/carol/"
	// The bootstrap run may log its own events first; compare the newest four.
	if len(types) < 4 || strings.Join(types[:4], " ") != want {
		t.Fatalf("got %v", types)
	}
	for _, v := range evs {
		if strings.HasPrefix(v.Type, "ADMIN_") {
			t.Fatalf("admin event leaked: %+v", v)
		}
	}

	var one []idp.LoginEvent
	_ = json.Unmarshal(e.api(200, "GET", "/realms/"+realm+"/login-events?max=1", nil), &one)
	if len(one) != 1 {
		t.Fatalf("max=1 gave %d", len(one))
	}
	e.api(400, "GET", "/realms/"+realm+"/login-events?max=abc", nil)
	// Same auth as the sibling routes.
	if code, _, _ := e.call("GET", "/realms/"+realm+"/login-events", "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}
