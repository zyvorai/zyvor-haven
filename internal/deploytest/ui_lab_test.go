// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package deploytest

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLabConsoleManifestDefaults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "k8s", "ui", "deployment.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range parse(t, raw) {
		switch o.kind() {
		case "Secret":
			t.Errorf("Secret %s must not be part of the lab manifest", o.name())
		case "ConfigMap":
			if got := strMap(o["data"])["HAVEN_LAB_LOGIN"]; got != "0" {
				t.Errorf("HAVEN_LAB_LOGIN = %q, want \"0\"", got)
			}
		}
	}
}

// fakeKubectl keeps each Secret value as base64 in a file under $STATE.
const fakeKubectl = `#!/bin/sh
case "$*" in
  *"get secret platform-idp"*) cat "$STATE/plane" 2>/dev/null || true ;;
  *"get secret haven-idp-admin"*) cat "$STATE/ui" 2>/dev/null || true ;;
  *"create secret generic"*) base64 | tr -d '\n' ;;
  "apply -f -") cat > "$STATE/ui"; echo x >> "$STATE/applied" ;;
  *) exit 1 ;;
esac
`

func TestLabConsoleAdminSecret(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	bin, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(repoRoot(t), "scripts", "lib", "haven-ui-secret.sh")
	ensure := func(want string) string {
		t.Helper()
		cmd := exec.Command(bash, "-c", `set -euo pipefail; . "$1"; haven_ui_admin_secret`, "bash", lib)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STATE="+state)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("got %q, %v; want %q", out, err, want)
		}
		b, err := os.ReadFile(filepath.Join(state, "ui"))
		if err != nil {
			t.Fatal(err)
		}
		v, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		return string(v)
	}
	set := func(name, value string) {
		t.Helper()
		enc := base64.StdEncoding.EncodeToString([]byte(value))
		if err := os.WriteFile(filepath.Join(state, name), []byte(enc), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	first := ensure("generated")
	if len(first) != 64 {
		t.Fatalf("generated value has length %d, want 64", len(first))
	}
	if ensure("kept") != first {
		t.Fatal("the generated value changed on the second run")
	}
	set("ui", "CHANGE_ME_DEV_ONLY_admin_client_secret")
	if v := ensure("generated"); strings.HasPrefix(v, "CHANGE_ME") || v == first {
		t.Fatal("a placeholder value was not replaced by a new one")
	}
	set("plane", "from-the-plane")
	if ensure("plane") != "from-the-plane" {
		t.Fatal("the plane value was not copied")
	}
}
