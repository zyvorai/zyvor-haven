// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package core

import (
	"strings"
	"testing"
)

func TestWorkloadSubjectTemplate(t *testing.T) {
	good := map[string]string{
		"":                               "workload-wl-ci",
		"workload-{client_id}":           "workload-wl-ci",
		"system:workload:ci":             "system:workload:ci",
		"zyvor:{realm}:{client_id}":      "zyvor:acme:wl-ci",
		"zyvor:acme:fluxvm-host:backup":  "zyvor:acme:fluxvm-host:backup",
		"repo/{realm}@{client_id}.x_y-z": "repo/acme@wl-ci.x_y-z",
	}
	for tpl, want := range good {
		if err := ValidateSubjectTemplate(tpl); err != nil {
			t.Fatalf("%q: %v", tpl, err)
		}
		got, err := RenderWorkloadSubject(tpl, "wl-ci", "acme")
		if err != nil || got != want {
			t.Fatalf("%q: got %q %v, want %q", tpl, got, err, want)
		}
	}
	for _, tpl := range []string{
		"{user}", "{CLIENT_ID}", "{client_id", "client_id}", "{{client_id}}", "${client_id}", "{client_id:x}",
		"a b", "a\tb", "a\nb", "a\"b", "a\\b", "a*b", "a?b", "a%b", "a;b", "<x>", "é",
		"11111111-2222-3333-4444-555555555555", strings.Repeat("a", MaxWorkloadSubjectLen+1),
	} {
		if err := ValidateSubjectTemplate(tpl); err == nil {
			t.Fatalf("template %q must be refused", tpl)
		}
	}
}

func TestRenderWorkloadSubjectChecksValues(t *testing.T) {
	if _, err := RenderWorkloadSubject("x:{client_id}", "a b", "r"); err == nil {
		t.Fatal("unsafe client id")
	}
	if _, err := RenderWorkloadSubject("x:{realm}", "c", "r*"); err == nil {
		t.Fatal("unsafe realm")
	}
	if _, err := RenderWorkloadSubject("x:{client_id}", strings.Repeat("a", 300), "r"); err == nil {
		t.Fatal("too long")
	}
}
