// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import "testing"

func TestIssuerCloudProblems(t *testing.T) {
	for _, ok := range []string{"https://idp.zyvor.dev", "https://id.zyvor.dev/", "https://sso.corp-name.com/base"} {
		if p := issuerCloudProblems(ok); len(p) != 0 {
			t.Errorf("%s: unexpected %v", ok, p)
		}
	}
	for _, bad := range []string{
		"http://idp.zyvor.dev", "https://localhost", "https://127.0.0.1", "https://10.0.0.5", "https://[::1]",
		"https://8.8.8.8", "https://haven", "https://haven.svc.cluster.local", "https://idp.internal", "https://idp.zyvor.dev:8443",
		"https://idp.zyvor.dev?x=1", "https://idp.local", "https://foo.localhost", "https://idp.example", "idp.zyvor.dev", "://",
	} {
		if p := issuerCloudProblems(bad); len(p) == 0 {
			t.Errorf("%s: want a problem", bad)
		}
	}
}
