// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyvorai/haven/internal/auth"
	"github.com/zyvorai/haven/internal/idp"
)

type accessEnv struct {
	h    http.Handler
	tok  string
	path string
}

func newAccessEnv(t *testing.T, withFile bool) *accessEnv {
	t.Helper()
	closedGate(t)
	e := &accessEnv{path: filepath.Join(t.TempDir(), "access.json")}
	if withFile {
		t.Setenv(accessFileEnv, e.path)
	} else {
		t.Setenv(accessFileEnv, "")
	}
	sessions := auth.NewStoreFromEnv()
	e.tok = sessions.Issue("alice", "admin", "local").Token
	be := idp.NewStaticBackend(nil, "http://127.0.0.1:19999", "haven-admin")
	e.h = NewRouter(be, nil, sessions)
	t.Setenv("HAVEN_OIDC_ISSUER", "http://127.0.0.1:19999/realms/demo")
	return e
}

func (e *accessEnv) put(t *testing.T, body string) (int, accessSettingsView) {
	t.Helper()
	rec := do(t, e.h, http.MethodPut, "/api/v1/console/access/settings", e.tok, body)
	var v accessSettingsView
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	return rec.Code, v
}

func (e *accessEnv) get(t *testing.T) accessSettingsView {
	t.Helper()
	rec := do(t, e.h, http.MethodGet, "/api/v1/console/access/settings", e.tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body)
	}
	var v accessSettingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAccessSettingsReadOnlyWithoutFile(t *testing.T) {
	e := newAccessEnv(t, false)
	v := e.get(t)
	if v.Configurable || !strings.Contains(v.Reason, "HAVEN_CONSOLE_ACCESS_FILE") || v.Gate != "closed" {
		t.Fatalf("view: %+v", v)
	}
	if code, _ := e.put(t, `{"adminGroups":["ops"]}`); code != http.StatusForbidden {
		t.Fatalf("PUT without a file: %d", code)
	}
	if oidcAdminGroups() != nil && len(oidcAdminGroups()) != 0 {
		t.Fatal("gate must be unchanged")
	}
}

func TestAccessSettingsRequireSession(t *testing.T) {
	e := newAccessEnv(t, true)
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if rec := do(t, e.h, m, "/api/v1/console/access/settings", "", `{}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a session: %d", m, rec.Code)
		}
	}
	// A session that is not an administrator is refused.
	sessions := auth.NewStoreFromEnv()
	viewer := sessions.Issue("eve", "viewer", "local").Token
	h := NewRouter(nil, nil, sessions)
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if rec := do(t, h, m, "/api/v1/console/access/settings", viewer, `{"adminGroups":["x"]}`); rec.Code != http.StatusForbidden {
			t.Fatalf("%s as non-admin: %d", m, rec.Code)
		}
	}
	if _, err := os.Stat(e.path); err == nil {
		t.Fatal("file must not be written")
	}
}

func TestAccessSettingsSaveAtomic0600AndGateUsesIt(t *testing.T) {
	e := newAccessEnv(t, true)
	if v := e.get(t); !v.Configurable || v.Gate != "closed" {
		t.Fatalf("initial: %+v", v)
	}
	code, v := e.put(t, `{"adminGroups":["/haven-admins"," ops "],"adminRoles":["console-admin"]}`)
	if code != http.StatusOK || v.Gate != "role-based" || strings.Join(v.AdminGroups, ",") != "haven-admins,ops" {
		t.Fatalf("save: %d %+v", code, v)
	}
	fi, err := os.Stat(e.path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", fi, err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(e.path), ".haven-access-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	// The saved group is what the gate checks.
	if got := oidcAdminGroups(); strings.Join(got, ",") != "haven-admins,ops" {
		t.Fatalf("gate groups: %v", got)
	}
	// The count-only checklist route sees the file and names the gate.
	rec := do(t, e.h, http.MethodGet, "/api/v1/console/access", e.tok, "")
	if !strings.Contains(rec.Body.String(), `"gate":"role-based"`) || !strings.Contains(rec.Body.String(), `"adminGroups":2`) || strings.Contains(rec.Body.String(), "haven-admins") {
		t.Fatalf("access: %s", rec.Body)
	}
}

func TestAccessSettingsEnvAndFileAreUnioned(t *testing.T) {
	e := newAccessEnv(t, true)
	t.Setenv("HAVEN_OIDC_ADMIN_GROUPS", "env-group")
	if code, _ := e.put(t, `{"adminGroups":["file-group"]}`); code != http.StatusOK {
		t.Fatalf("save: %d", code)
	}
	if got := oidcAdminGroups(); strings.Join(got, ",") != "env-group,file-group" {
		t.Fatalf("union: %v", got)
	}
	// Env still holds the gate open, so the file may be emptied.
	if code, _ := e.put(t, `{}`); code != http.StatusOK {
		t.Fatalf("empty file with env group: %d", code)
	}
}

func TestAccessSettingsRefuseLastAdmin(t *testing.T) {
	e := newAccessEnv(t, true)
	if code, _ := e.put(t, `{"adminGroups":["ops"]}`); code != http.StatusOK {
		t.Fatalf("seed: %d", code)
	}
	before, _ := os.ReadFile(e.path)
	if code, _ := e.put(t, `{"adminGroups":[],"adminRoles":[]}`); code != http.StatusConflict {
		t.Fatalf("removing the last group: %d, want 409", code)
	}
	after, _ := os.ReadFile(e.path)
	if string(before) != string(after) {
		t.Fatal("a refused change must not touch the file")
	}
	// Swapping the last entry for another is fine.
	if code, _ := e.put(t, `{"adminRoles":["boss"]}`); code != http.StatusOK {
		t.Fatalf("swap: %d", code)
	}
}

func TestAccessSettingsNeverEnableAnyUser(t *testing.T) {
	e := newAccessEnv(t, true)
	// Unknown fields are rejected, so a body cannot carry an opt-in.
	for _, body := range []string{`{"allowAnyUser":true}`, `{"adminGroups":["a"],"allowAnyUser":true}`} {
		if code, _ := e.put(t, body); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, code)
		}
	}
	// A hand-written file cannot carry it either: it is unusable and turns the dev opt-in off.
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	be := idp.NewStaticBackend(nil, "http://127.0.0.1:19999", "haven-admin")
	s := &Server{Backend: be}
	if !s.allowAnyUser() {
		t.Fatal("precondition: opt-in honored on loopback")
	}
	if err := os.WriteFile(e.path, []byte(`{"allowAnyUser":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.allowAnyUser() || s.gateState() != "closed" {
		t.Fatalf("broken file: allowAnyUser=%v gate=%s", s.allowAnyUser(), s.gateState())
	}
	if v := e.get(t); v.Configurable || v.Reason == "" {
		t.Fatalf("broken file must be read-only with a reason: %+v", v)
	}
	if code, _ := e.put(t, `{"adminGroups":["ops"]}`); code != http.StatusConflict {
		t.Fatalf("PUT over a broken file: %d", code)
	}
	// On a non-loopback IdP the opt-in stays off whatever the file says.
	_ = os.Remove(e.path)
	remote := &Server{Backend: idp.NewStaticBackend(nil, "https://idp.example.com", "haven-admin")}
	t.Setenv("HAVEN_OIDC_ISSUER", "https://idp.example.com/realms/demo")
	if remote.allowAnyUser() || remote.gateState() != "closed" {
		t.Fatalf("non-loopback: %v %s", remote.allowAnyUser(), remote.gateState())
	}
}

func TestAccessSettingsReportsAnyUserState(t *testing.T) {
	e := newAccessEnv(t, true)
	t.Setenv("HAVEN_CONSOLE_ALLOW_ANY_USER", "true")
	if v := e.get(t); v.Gate != "allow-any-user" {
		t.Fatalf("loopback: %+v", v)
	}
	// Adding the first group from allow-any-user is allowed (it only narrows).
	if code, v := e.put(t, `{"adminGroups":["ops"]}`); code != http.StatusOK || v.Gate != "role-based" {
		t.Fatalf("%d %+v", code, v)
	}
}

func TestAccessSettingsValidation(t *testing.T) {
	e := newAccessEnv(t, true)
	long := strings.Repeat("a", 129)
	for _, body := range []string{
		`{"adminGroups":["bad\nname"]}`, `{"adminGroups":[""]}`, `{"adminRoles":["` + long + `"]}`,
		`{"adminGroups":["<script>"]}`, `not json`,
	} {
		if code, _ := e.put(t, body); code != http.StatusBadRequest {
			t.Fatalf("%q: %d, want 400", body, code)
		}
	}
	many := make([]string, maxGateEntries+1)
	for i := range many {
		many[i] = "g" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	b, _ := json.Marshal(map[string]any{"adminGroups": many})
	if code, _ := e.put(t, string(b)); code != http.StatusBadRequest {
		t.Fatalf("too many: %d", code)
	}
}

func TestAccessSettingsChangeIsAuditedWithoutSecrets(t *testing.T) {
	e := newAccessEnv(t, true)
	var logs strings.Builder
	restore := captureLogs(&logs)
	defer restore()
	e.put(t, `{"adminGroups":["ops"]}`)
	out := logs.String()
	if !strings.Contains(out, "access.update") || !strings.Contains(out, "group:ops") || !strings.Contains(out, "alice") {
		t.Fatalf("audit line missing: %q", out)
	}
	if strings.Contains(out, e.tok) {
		t.Fatal("session token leaked into the log")
	}
}

func captureLogs(w io.Writer) func() {
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(w, nil)))
	return func() { slog.SetDefault(old) }
}
