// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp"
	"github.com/zyvorai/haven/internal/idp/password"
)

func TestClientCreateAgainstARealServer(t *testing.T) {
	ready := make(chan string, 1)
	addr := listenFree(t)
	base := "http://" + addr
	cfg := Config{
		Listen: addr, BaseURL: base, Memory: true, CSRFKey: "k",
		BootstrapRealm: "demo", BootstrapUser: "demo", BootstrapPassword: "a-long-enough-pw-1",
		AdminClientSecret: "admin-secret-admin-secret-admin-secret", PasswordParams: password.TestParams,
		OnReady: func(a string) { ready <- a },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("server did not shut down")
		}
	})
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve never became ready")
	}
	t.Setenv("HAVEN_IDP_ADMIN_CLIENT_SECRET", cfg.AdminClientSecret)
	dir := t.TempDir()
	conn := []string{"--url", base, "--admin-realm", "demo"}
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := cmdClient(append([]string{"create"}, append(append([]string{}, args...), conn...)...),
			cfgIO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb})
		return code, out.String(), errb.String()
	}
	sf := filepath.Join(dir, "kryton.secret")

	code, out, errs := run("--product", "kryton", "--base-url", "https://kryton.example.com/", "--secret-file", sf)
	if code != exitOK {
		t.Fatalf("create: %d %s %s", code, out, errs)
	}
	for _, want := range []string{
		"KRYTON_OIDC_ISSUER=" + base + "/realms/demo", "KRYTON_OIDC_CLIENT_ID=kryton",
		"KRYTON_OIDC_REDIRECT_URL=https://kryton.example.com/api/v1/auth/sso/callback",
		"KRYTON_OIDC_CLIENT_SECRET_FILE=" + func() string { a, _ := filepath.Abs(sf); return a }(), "KRYTON_OIDC_SCOPES='openid profile email groups'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("settings lack %q:\n%s", want, out)
		}
	}
	b, err := os.ReadFile(sf)
	if err != nil || len(strings.TrimSpace(string(b))) < 20 {
		t.Fatalf("secret file: %v %q", err, b)
	}
	secret := strings.TrimSpace(string(b))
	if string(b) != secret || strings.HasSuffix(string(b), "\n") {
		t.Errorf("secret file must have no trailing newline: %q", b)
	}
	if st, _ := os.Stat(sf); st.Mode().Perm() != 0o600 {
		t.Errorf("secret file mode %v", st.Mode())
	}
	if strings.Contains(out+errs, secret) {
		t.Fatal("the secret was printed")
	}
	if !strings.Contains(errs, "groups") {
		t.Errorf("no groups hint: %s", errs)
	}

	// Idempotent: a second run changes nothing and does not touch the secret.
	code, _, errs = run("--product", "kryton", "--base-url", "https://kryton.example.com", "--secret-file", sf)
	if code != exitOK || !strings.Contains(errs, "already exists") {
		t.Fatalf("second run: %d %s", code, errs)
	}
	if b2, _ := os.ReadFile(sf); strings.TrimSpace(string(b2)) != secret {
		t.Fatal("secret changed")
	}
	// A new host is added with --update; --rotate-secret needs a file that does not exist.
	code, _, errs = run("--product", "kryton", "--base-url", "https://kryton2.example.com", "--update")
	if code != exitOK || !strings.Contains(errs, "2 redirect URI(s) added") {
		t.Fatalf("update: %d %s", code, errs)
	}
	sf2 := filepath.Join(dir, "rot.secret")
	if code, _, errs = run("--product", "kryton", "--base-url", "https://kryton.example.com", "--rotate-secret", "--secret-file", sf2); code != exitOK {
		t.Fatalf("rotate: %d %s", code, errs)
	}
	if b3, _ := os.ReadFile(sf2); strings.TrimSpace(string(b3)) == secret || len(b3) == 0 {
		t.Fatal("secret not rotated")
	}
	if code, _, errs = run("--product", "kryton", "--base-url", "https://kryton.example.com", "--rotate-secret", "--secret-file", sf2); code != exitError || !strings.Contains(errs, "not overwritten") {
		t.Fatalf("overwrote a secret file: %d %s", code, errs)
	}

	// Every profile registers and prints settings; fluxvm is a service account.
	for _, p := range []string{"kairon", "veyron", "fluxvm"} {
		args := []string{"--product", p, "--base-url", "https://" + p + ".example.com", "--secret-file", filepath.Join(dir, p+".secret")}
		if code, out, errs := run(args...); code != exitOK || out == "" {
			t.Fatalf("%s: %d %s %s", p, code, out, errs)
		}
	}
	api, err := clientConnect(cfgFlags{url: base, adminRealm: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) *idp.Client {
		c, err := findClient(context.Background(), api, "demo", id)
		if err != nil || c == nil {
			t.Fatalf("find %s: %v", id, err)
		}
		full, err := api.GetClient(context.Background(), "demo", c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return full
	}

	// Kairon: the callback and the home page (a post_logout_redirect_uri must be a registered redirect URI).
	if kc := get("kairon-ui"); len(kc.RedirectURIs) != 2 || kc.RedirectURIs[0] != "https://kairon.example.com/api/v1/auth/oidc/callback" || kc.RedirectURIs[1] != "https://kairon.example.com/" || !kc.StandardFlowEnabled {
		t.Errorf("kairon redirect URIs: %+v", kc.RedirectURIs)
	}

	// Veyron: the role claim mapping and VEYRON_OIDC_ROLE_CLAIM=veyron_group by default.
	if code, out, _ := run("--product", "veyron", "--base-url", "https://veyron.example.com", "--client-id", "veyron-b", "--secret-file", filepath.Join(dir, "vb.secret")); code != exitOK ||
		!strings.Contains(out, "VEYRON_OIDC_ROLE_CLAIM=veyron_group") || !strings.Contains(out, "VEYRON_OIDC_GROUP_WRITE=editors") || strings.Contains(out, "ROLE_CLAIM=groups") {
		t.Fatalf("veyron settings: %d\n%s", code, out)
	}
	vc := get("veyron-b")
	if len(vc.ClaimMappings) != 2 || vc.ClaimMappings[0].Claim != "veyron_group" || vc.ClaimMappings[0].Match != "veyron-admins" || vc.ClaimMappings[1].Match != "editors" {
		t.Errorf("veyron claim mappings: %+v", vc.ClaimMappings)
	}
	// --role-claim=false creates none.
	if code, _, errs := run("--product", "veyron", "--base-url", "https://veyron.example.com", "--client-id", "veyron-c", "--role-claim=false", "--secret-file", filepath.Join(dir, "vc.secret")); code != exitOK {
		t.Fatalf("veyron --role-claim=false: %d %s", code, errs)
	}
	if n := len(get("veyron-c").ClaimMappings); n != 0 {
		t.Errorf("veyron-c has %d claim mappings", n)
	}

	// FluxVM: service account only by default, user login on request.
	if fc := get("fluxvm"); fc.StandardFlowEnabled || len(fc.ClaimMappings) != 0 || !fc.ServiceAccountsEnabled {
		t.Errorf("default fluxvm preset changed: %+v", fc)
	}
	code, out, errs = run("--product", "fluxvm", "--base-url", "https://fluxvm.example.com", "--client-id", "fluxvm-user", "--user-login", "--secret-file", filepath.Join(dir, "fu.secret"))
	if code != exitOK || !strings.Contains(errs, "/console/#/token") || !strings.Contains(errs, "http://localhost:8089/callback") || !strings.Contains(errs, "ID token") {
		t.Fatalf("fluxvm --user-login: %d %s %s", code, out, errs)
	}
	fu := get("fluxvm-user")
	if !fu.StandardFlowEnabled || len(fu.RedirectURIs) != 1 || fu.RedirectURIs[0] != "http://localhost:8089/callback" ||
		len(fu.ClaimMappings) != 1 || fu.ClaimMappings[0].Claim != "fluxvm_role" || fu.ClaimMappings[0].Match != "fluxvm-admins" || fu.ClaimMappings[0].Value != "admin" ||
		fu.ClaimDefaults["fluxvm_role"] != "viewer" {
		t.Errorf("fluxvm user-login client: %+v", fu)
	}
	if code, _, errs := run("--product", "fluxvm", "--base-url", "https://fluxvm.example.com", "--client-id", "fluxvm-x", "--user-login", "--redirect-uri", "http://evil.example/cb", "--secret-file", filepath.Join(dir, "fx.secret")); code != exitUsage {
		t.Errorf("insecure redirect accepted: %d %s", code, errs)
	}
	if code, _, _ := run("--product", "kryton", "--base-url", "https://k.example.com", "--user-login"); code != exitUsage {
		t.Errorf("--user-login on kryton: %d", code)
	}

	for _, bad := range [][]string{
		{"--product", "nope", "--base-url", "https://x.example"},
		{"--product", "kryton", "--base-url", "http://kryton.example.com"},
		{"--product", "kryton", "--base-url", "https://x.example/path"},
		{"--product", "generic", "--base-url", "https://x.example"},
		{"--product", "kryton", "--base-url", "https://x.example", "--client-id", "haven-admin"},
	} {
		if code, _, _ := run(bad...); code != exitUsage {
			t.Errorf("%v: exit %d, want usage", bad, code)
		}
	}
}
