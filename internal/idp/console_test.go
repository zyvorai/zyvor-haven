// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package idp

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestConsoleRedirectURIs(t *testing.T) {
	uris := ConsoleRedirectURIs("http://212.8.248.187:30742")
	want := []string{
		"http://212.8.248.187:30742/api/v1/auth/oidc/callback",
	}
	for _, w := range want {
		found := false
		for _, u := range uris {
			if u == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing %q in %#v", w, uris)
		}
	}
	for _, u := range uris {
		if strings.Contains(u, "*") {
			t.Fatalf("wildcard redirect URIs are rejected by haven-idp: %s", u)
		}
	}
}

func TestConsoleLogoIsBrandMark(t *testing.T) {
	uri := ConsoleLogo()
	if !strings.HasPrefix(uri, "data:image/svg+xml;base64,") {
		t.Fatalf("console logo does not pass the client logo validator: %.40q", uri)
	}
	brand, err := os.ReadFile("../../docs/assets/brand/mark.svg")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(brand, consoleLogoSVG) {
		t.Fatal("internal/idp/console-logo.svg differs from docs/assets/brand/mark.svg: copy the brand mark over it")
	}
}
