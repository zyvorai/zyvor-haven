// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/haven/internal/idp/clientlogo"
	"github.com/zyvorai/haven/internal/idp/password"
)

// Every built-in product logo passes the validation an uploaded logo goes
// through, is small, and is not a copy of another product's.
func TestProductLogosAreValid(t *testing.T) {
	seen := map[string]string{}
	for name, prof := range products {
		if name == "generic" {
			if prof.Logo != "" {
				t.Error("generic has a built-in logo")
			}
			continue
		}
		if prof.Logo == "" {
			t.Errorf("%s: no built-in logo", name)
			continue
		}
		raw, err := productLogos.ReadFile("logos/" + prof.Logo + ".svg")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(raw) > 2048 {
			t.Errorf("%s: logo is %d bytes, want about 1 KB", name, len(raw))
		}
		img, err := clientlogo.Parse(raw)
		if err != nil || img.Type != clientlogo.TypeSVG {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if other, dup := seen[img.Version()]; dup {
			t.Errorf("%s and %s share a logo", name, other)
		}
		seen[img.Version()] = name
		if uri, err := productLogo(prof.Logo); err != nil || !strings.HasPrefix(uri, "data:image/svg+xml;base64,") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !strings.Contains(mustRead(t, "logos/kryton.svg"), "#ff7a2e") {
		t.Error("the Kryton logo is not the orange Kryton mark")
	}
}

func mustRead(t *testing.T, name string) string {
	t.Helper()
	b, err := productLogos.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClientCreateLogo(t *testing.T) {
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
	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		a := append([]string{"create"}, args...)
		a = append(a, "--url", base, "--admin-realm", "demo")
		code := cmdClient(a, cfgIO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb})
		return code, errb.String()
	}
	logo := func(clientID string) (int, string, []byte) {
		t.Helper()
		resp, err := http.Get(base + "/realms/demo/clients/" + clientID + "/logo")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), b
	}
	sf := func(n string) string { return filepath.Join(dir, n+".secret") }

	// A preset sets its own logo on creation.
	if code, errs := run("--product", "kryton", "--base-url", "https://kryton.example.com", "--secret-file", sf("kryton")); code != exitOK {
		t.Fatalf("create: %d %s", code, errs)
	}
	code, typ, body := logo("kryton")
	if code != 200 || typ != "image/svg+xml" || !strings.Contains(string(body), "#ff7a2e") {
		t.Fatalf("kryton logo: %d %s %.80s", code, typ, body)
	}
	for _, p := range []string{"kairon", "veyron", "fluxvm"} {
		id := map[string]string{"kairon": "kairon-ui", "veyron": "veyron", "fluxvm": "fluxvm"}[p]
		if code, errs := run("--product", p, "--base-url", "https://"+p+".example.com", "--secret-file", sf(p)); code != exitOK {
			t.Fatalf("%s: %d %s", p, code, errs)
		}
		if code, typ, _ := logo(id); code != 200 || typ != "image/svg+xml" {
			t.Errorf("%s logo: %d %s", p, code, typ)
		}
	}

	// --no-logo, and the generic product, set none.
	if code, errs := run("--product", "generic", "--client-id", "plain", "--base-url", "https://plain.example.com", "--secret-file", sf("plain")); code != exitOK {
		t.Fatalf("generic: %d %s", code, errs)
	}
	if code, _, _ := logo("plain"); code != 404 {
		t.Errorf("generic client has a logo: %d", code)
	}
	if code, errs := run("--product", "kryton", "--client-id", "kryton-nologo", "--no-logo", "--base-url", "https://k2.example.com", "--secret-file", sf("nl")); code != exitOK {
		t.Fatalf("no-logo: %d %s", code, errs)
	}
	if code, _, _ := logo("kryton-nologo"); code != 404 {
		t.Errorf("--no-logo client has a logo: %d", code)
	}

	// --update fills a missing logo ...
	if code, errs := run("--product", "kryton", "--client-id", "kryton-nologo", "--base-url", "https://k2.example.com", "--update"); code != exitOK || !strings.Contains(errs, "Set the logo") {
		t.Fatalf("update: %d %s", code, errs)
	}
	if code, _, _ := logo("kryton-nologo"); code != 200 {
		t.Errorf("--update did not set the logo: %d", code)
	}
	// ... and does not replace one that is there.
	var custom bytes.Buffer
	if err := png.Encode(&custom, image.NewNRGBA(image.Rect(0, 0, 32, 32))); err != nil {
		t.Fatal(err)
	}
	pngFile := filepath.Join(dir, "mine.png")
	if err := os.WriteFile(pngFile, custom.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, errs := run("--product", "generic", "--client-id", "mine", "--logo-file", pngFile, "--base-url", "https://mine.example.com", "--secret-file", sf("mine")); code != exitOK {
		t.Fatalf("logo-file: %d %s", code, errs)
	}
	if code, typ, body := logo("mine"); code != 200 || typ != "image/png" || !bytes.Equal(body, custom.Bytes()) {
		t.Fatalf("custom logo: %d %s", code, typ)
	}
	if code, errs := run("--product", "generic", "--client-id", "mine", "--base-url", "https://mine.example.com", "--update"); code != exitOK || strings.Contains(errs, "Set the logo") {
		t.Fatalf("update over a set logo: %d %s", code, errs)
	}
	if _, typ, _ := logo("mine"); typ != "image/png" {
		t.Errorf("--update replaced the logo: %s", typ)
	}
	// An explicit file replaces it.
	svgFile := filepath.Join(dir, "mine.svg")
	if err := os.WriteFile(svgFile, []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><circle cx="4" cy="4" r="3" fill="#0a84ff"/></svg>`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, errs := run("--product", "generic", "--client-id", "mine", "--logo-file", svgFile, "--base-url", "https://mine.example.com", "--update"); code != exitOK || !strings.Contains(errs, "Set the logo") {
		t.Fatalf("replace: %d %s", code, errs)
	}
	if _, typ, _ := logo("mine"); typ != "image/svg+xml" {
		t.Errorf("--logo-file --update did not replace: %s", typ)
	}

	// A bad logo file stops before anything is created, with the reason.
	bad := map[string][]byte{
		"script.svg": []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><script>alert(1)</script></svg>`),
		"huge.png":   append(custom.Bytes(), make([]byte, 70<<10)...),
		"page.html":  []byte("<html></html>"),
	}
	for name, b := range bad {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		code, errs := run("--product", "generic", "--client-id", "bad-"+name[:3], "--logo-file", p, "--base-url", "https://bad.example.com", "--secret-file", sf(name))
		if code != exitUsage || !strings.Contains(errs, "--logo-file") {
			t.Errorf("%s: %d %s", name, code, errs)
		}
		if c, _, _ := logo("bad-" + name[:3]); c != 404 {
			t.Errorf("%s: client created", name)
		}
	}
	if code, errs := run("--product", "generic", "--client-id", "x", "--logo-file", filepath.Join(dir, "missing.png"), "--base-url", "https://x.example.com"); code != exitUsage || !strings.Contains(errs, "missing.png") {
		t.Errorf("missing file: %d %s", code, errs)
	}
	if code, errs := run("--product", "kryton", "--logo-file", pngFile, "--no-logo", "--base-url", "https://x.example.com"); code != exitUsage || !strings.Contains(errs, "cannot be combined") {
		t.Errorf("both flags: %d %s", code, errs)
	}
}
