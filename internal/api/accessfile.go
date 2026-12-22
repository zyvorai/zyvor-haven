// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// The console admin gate is "a token carries one of these IdP groups or realm
// roles". HAVEN_OIDC_ADMIN_GROUPS and HAVEN_OIDC_ADMIN_ROLES set it from the
// environment. When HAVEN_CONSOLE_ACCESS_FILE names a JSON file, the groups and
// roles in it are added to the environment's (the union is the gate), and a
// signed-in administrator can edit the file's part from the console. The file
// can only ever add groups and roles; it has no field for the local-development
// "any user" opt-in, which stays an environment setting honored for a loopback
// identity server only.

const (
	accessFileEnv     = "HAVEN_CONSOLE_ACCESS_FILE"
	maxGateEntries    = 50
	maxGateEntryBytes = 128
)

type accessSettings struct {
	AdminGroups []string `json:"adminGroups"`
	AdminRoles  []string `json:"adminRoles"`
}

var (
	accessFileMu    sync.Mutex // serialises read-modify-write of the file
	gateEntryFormat = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:@/+=-]*$`)
)

func accessFilePath() string { return strings.TrimSpace(os.Getenv(accessFileEnv)) }

// readAccessFile returns the saved settings. A missing file is empty settings,
// not an error. A file that cannot be read or parsed is an error: callers then
// treat the gate as having no file entries and never widen it (see
// anyUserHonored).
func readAccessFile() (accessSettings, error) {
	path := accessFilePath()
	if path == "" {
		return accessSettings{}, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-chosen HAVEN_CONSOLE_ACCESS_FILE
	if errors.Is(err, fs.ErrNotExist) {
		return accessSettings{}, nil
	}
	if err != nil {
		return accessSettings{}, err
	}
	var st accessSettings
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return accessSettings{}, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	return st, nil
}

// fileSettings is readAccessFile for the gate checks: on error it logs and
// reports broken=true.
func fileSettings() (st accessSettings, broken bool) {
	st, err := readAccessFile()
	if err != nil {
		slog.Error("console access file unusable; its entries are ignored and allow-any-user is disabled", "err", err)
		return accessSettings{}, true
	}
	return st, false
}

// accessFileBroken is true when HAVEN_CONSOLE_ACCESS_FILE is set but unusable.
func accessFileBroken() bool {
	if accessFilePath() == "" {
		return false
	}
	_, err := readAccessFile()
	return err != nil
}

// writeAccessFile saves st atomically with mode 0600: temp file in the same
// directory, fsync, rename.
func writeAccessFile(st accessSettings) error {
	path := accessFilePath()
	if path == "" {
		return errors.New("no access file configured")
	}
	body, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".haven-access-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(body, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// cleanGateList trims, validates and de-duplicates the entries. Groups lose one
// leading "/", the way the gate compares them.
func cleanGateList(kind string, in []string) ([]string, error) {
	if len(in) > maxGateEntries {
		return nil, fmt.Errorf("at most %d %s", maxGateEntries, kind)
	}
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if kind == "groups" {
			v = strings.TrimPrefix(v, "/")
		}
		if v == "" || len(v) > maxGateEntryBytes || !gateEntryFormat.MatchString(v) {
			return nil, fmt.Errorf("invalid %s entry %q", kind, sanitizeLog(v))
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out, nil
}

func envGroups() []string { return splitList(os.Getenv("HAVEN_OIDC_ADMIN_GROUPS")) }
func envRoles() []string  { return splitList(os.Getenv("HAVEN_OIDC_ADMIN_ROLES")) }

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range append(append([]string{}, a...), b...) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// gateState names the gate as an operator sees it.
func (s *Server) gateState() string {
	switch {
	case len(oidcAdminGroups()) > 0 || len(oidcAdminRoles()) > 0:
		return "role-based"
	case s.allowAnyUser():
		return "allow-any-user"
	}
	return "closed"
}

type accessSettingsView struct {
	Gate         string   `json:"gate"`
	Configurable bool     `json:"configurable"`
	Reason       string   `json:"reason,omitempty"`
	EnvGroups    []string `json:"envGroups"`
	EnvRoles     []string `json:"envRoles"`
	AdminGroups  []string `json:"adminGroups"` // saved in the file
	AdminRoles   []string `json:"adminRoles"`
}

func (s *Server) accessSettingsView() accessSettingsView {
	v := accessSettingsView{Gate: s.gateState(), EnvGroups: nonNil(envGroups()), EnvRoles: nonNil(envRoles()),
		AdminGroups: []string{}, AdminRoles: []string{}}
	switch {
	case accessFilePath() == "":
		v.Reason = "HAVEN_CONSOLE_ACCESS_FILE is not set, so the admin gate can only be changed through HAVEN_OIDC_ADMIN_GROUPS and HAVEN_OIDC_ADMIN_ROLES."
	default:
		st, err := readAccessFile()
		if err != nil {
			v.Reason = "The access file is unreadable or invalid; fix or remove it on the server. Its entries are ignored and allow-any-user is off until then."
			break
		}
		v.Configurable = true
		v.AdminGroups, v.AdminRoles = nonNil(st.AdminGroups), nonNil(st.AdminRoles)
	}
	return v
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ConsoleAccessSettings is GET /api/v1/console/access/settings: the gate state
// and the group and role names behind it (names are not secrets, but the count-only
// /console/access stays what the checklist reads).
func (s *Server) ConsoleAccessSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminSession(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.accessSettingsView())
}

// UpdateConsoleAccessSettings is PUT /api/v1/console/access/settings. It
// replaces the file's group and role lists. Rules: the caller must be an
// administrator session; the file must be configured and healthy; the change
// may not leave the gate with no group and no role when it had one (that would
// lock every administrator out: 409); nothing here can turn on allow-any-user.
// The route authenticates with the Bearer session header, which a cross-site
// request cannot set, so it needs no separate CSRF token (as the other
// mutating console routes).
func (s *Server) UpdateConsoleAccessSettings(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireAdminSessionUser(w, r)
	if !ok {
		return
	}
	var body struct {
		AdminGroups []string `json:"adminGroups"`
		AdminRoles  []string `json:"adminRoles"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: only adminGroups and adminRoles are accepted"})
		return
	}
	groups, err := cleanGateList("groups", body.AdminGroups)
	if err == nil {
		var roles []string
		roles, err = cleanGateList("roles", body.AdminRoles)
		body.AdminRoles = roles
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	roles := body.AdminRoles

	accessFileMu.Lock()
	defer accessFileMu.Unlock()
	if accessFilePath() == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "read-only: HAVEN_CONSOLE_ACCESS_FILE is not set"})
		return
	}
	old, err := readAccessFile()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the access file is unreadable or invalid; fix or remove it on the server first"})
		return
	}
	hadGate := len(union(envGroups(), old.AdminGroups)) > 0 || len(union(envRoles(), old.AdminRoles)) > 0
	willGate := len(union(envGroups(), groups)) > 0 || len(union(envRoles(), roles)) > 0
	if hadGate && !willGate {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "refused: this would remove the last admin group or role and lock every administrator out of single sign-on"})
		return
	}
	if err := writeAccessFile(accessSettings{AdminGroups: groups, AdminRoles: roles}); err != nil {
		slog.Error("console access file write failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save the access file"})
		return
	}
	s.audit(r, "access.update", sess.User, "console", fmt.Sprintf("groups %d->%d roles %d->%d added=%v removed=%v",
		len(old.AdminGroups), len(groups), len(old.AdminRoles), len(roles),
		diffList(prefixed("group:", groups), prefixed("group:", old.AdminGroups), prefixed("role:", roles), prefixed("role:", old.AdminRoles)),
		diffList(prefixed("group:", old.AdminGroups), prefixed("group:", groups), prefixed("role:", old.AdminRoles), prefixed("role:", roles))))
	writeJSON(w, http.StatusOK, s.accessSettingsView())
}

func prefixed(p string, in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = p + v
	}
	return out
}

// diffList returns the entries in (a1+a2) that are not in (b1+b2).
func diffList(a1, b1, a2, b2 []string) []string {
	have := map[string]bool{}
	for _, v := range append(append([]string{}, b1...), b2...) {
		have[v] = true
	}
	out := []string{}
	for _, v := range append(append([]string{}, a1...), a2...) {
		if !have[v] {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) requireAdminSession(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.requireAdminSessionUser(w, r)
	return ok
}

func (s *Server) requireAdminSessionUser(w http.ResponseWriter, r *http.Request) (sess sessionUser, ok bool) {
	se, found := s.sessionFromRequest(r)
	if !found {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionUser{}, false
	}
	if se.Role != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "administrator role required"})
		return sessionUser{}, false
	}
	return sessionUser{User: se.User}, true
}

type sessionUser struct{ User string }
