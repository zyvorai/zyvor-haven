// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func noEnv(string) string { return "" }

func TestDevPasswordRandomPerStart(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p := devPassword("", noEnv)
		if len(p) < 20 {
			t.Fatalf("password too short (%d): %q", len(p), p)
		}
		if seen[p] {
			t.Fatalf("password repeated: %q", p)
		}
		seen[p] = true
	}
}

func TestDevPasswordPinPrecedence(t *testing.T) {
	env := func(k string) string {
		if k == devPasswordEnv {
			return "from-env"
		}
		return ""
	}
	if got := devPassword("from-flag", env); got != "from-flag" {
		t.Errorf("flag must win: %q", got)
	}
	if got := devPassword("", env); got != "from-env" {
		t.Errorf("env must pin: %q", got)
	}
}

func TestDevCredsFileHoldsNoPassword(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dev.json")
	c, err := loadDevCreds(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Password != "" {
		t.Fatalf("loadDevCreds must not invent a password: %q", c.Password)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "assword") {
		t.Fatalf("password written to disk: %s", b)
	}
	// The admin secret is still stable across starts.
	d, _ := loadDevCreds(p, false)
	if d != c {
		t.Fatal("admin secret and CSRF key must survive restarts")
	}
}

func TestDevCredsLegacyPasswordIsScrubbed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dev.json")
	old, _ := json.Marshal(map[string]string{"password": "old-pw", "adminSecret": "a", "csrfKey": "c"})
	if err := os.WriteFile(p, old, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadDevCreds(p, false)
	if err != nil || c.AdminSecret != "a" || c.CSRFKey != "c" || c.Password != "" {
		t.Fatalf("%+v %v", c, err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "old-pw") {
		t.Fatalf("legacy password left on disk: %s", b)
	}
}

func TestDevBannerPrintsPassword(t *testing.T) {
	var b strings.Builder
	printDevBanner(&b, "http://127.0.0.1:8081", "http://127.0.0.1:8081/realms/demo", "demo", "demo",
		devCreds{Password: "Pw-123-xyz", AdminSecret: "s"}, nil, false)
	if !strings.Contains(b.String(), "demo / Pw-123-xyz") || !strings.Contains(b.String(), "--password") {
		t.Fatalf("banner:\n%s", b.String())
	}
}
