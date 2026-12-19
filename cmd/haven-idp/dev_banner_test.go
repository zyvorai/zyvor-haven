// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

// The console command in the banner must name the dev realm for the console's
// own sign-in (HAVEN_BOOTSTRAP_REALM), not only for the admin client.
func TestDevBannerConsoleCommandNamesRealm(t *testing.T) {
	for _, realm := range []string{"demo", "acme-lab"} {
		var b bytes.Buffer
		printDevBanner(&b, "http://127.0.0.1:8081", "http://127.0.0.1:8081/realms/"+realm, realm, "demo",
			devCreds{Password: "pw", AdminSecret: "sekret"}, []string{"http://localhost:3000/callback"}, false)
		out := b.String()
		for _, want := range []string{"HAVEN_IDP_ADMIN_REALM=" + realm, "HAVEN_BOOTSTRAP_REALM=" + realm, "HAVEN_IDP_ADMIN_CLIENT_SECRET=sekret", "HAVEN_CONSOLE_ALLOW_ANY_USER=true haven-console", "Who may sign in"} {
			if !strings.Contains(out, want) {
				t.Errorf("realm %s: banner lacks %q:\n%s", realm, want, out)
			}
		}
	}
}
