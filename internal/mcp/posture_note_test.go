// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import "testing"

func TestMarkUnassessed(t *testing.T) {
	// Local report shape: {"report": {...}}.
	m := map[string]any{"report": map[string]any{"realmCount": float64(0), "score": float64(100), "grade": "A"}}
	markUnassessed(m)
	r := m["report"].(map[string]any)
	if r["grade"] != "n/a" || r["score"] != nil || r["note"] == nil {
		t.Errorf("empty report must be n/a with a note: %v", r)
	}
	// Console shape: realmCount at the top level.
	c := map[string]any{"realmCount": float64(0), "score": float64(100), "grade": "A"}
	markUnassessed(c)
	if c["grade"] != "n/a" || c["note"] == nil {
		t.Errorf("console empty report: %v", c)
	}
	// A real assessment is untouched.
	ok := map[string]any{"realmCount": float64(2), "score": float64(90), "grade": "A"}
	markUnassessed(ok)
	if ok["grade"] != "A" || ok["note"] != nil || ok["score"] != float64(90) {
		t.Errorf("assessed report must not change: %v", ok)
	}
}
