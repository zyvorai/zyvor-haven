// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package core

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

var fluxRules = []ClaimMapping{
	{Claim: "fluxvm_role", From: "group", Match: "fluxvm-admins", Value: "admin", Priority: 100},
	{Claim: "fluxvm_role", From: "group", Match: "fluxvm-operators", Value: "operator", Priority: 50},
}
var fluxDefaults = map[string]string{"fluxvm_role": "viewer"}

func TestEvalClaimMappings(t *testing.T) {
	for _, c := range []struct {
		name          string
		rules         []ClaimMapping
		defaults      map[string]string
		roles, groups []string
		want          map[string]string
	}{
		{"admin group", fluxRules, fluxDefaults, nil, []string{"/fluxvm-admins"}, map[string]string{"fluxvm_role": "admin"}},
		{"operator group", fluxRules, fluxDefaults, nil, []string{"/fluxvm-operators"}, map[string]string{"fluxvm_role": "operator"}},
		{"both: highest priority wins", fluxRules, fluxDefaults, nil, []string{"/fluxvm-operators", "/fluxvm-admins"}, map[string]string{"fluxvm_role": "admin"}},
		{"neither: default", fluxRules, fluxDefaults, nil, []string{"/other"}, map[string]string{"fluxvm_role": "viewer"}},
		{"no default, no match", fluxRules, nil, nil, []string{"/other"}, nil},
		{"group rule ignores a role of the same name", fluxRules, fluxDefaults, []string{"fluxvm-admins"}, nil, map[string]string{"fluxvm_role": "viewer"}},
		{"role rule ignores a group of the same name",
			[]ClaimMapping{{Claim: "r", From: "role", Match: "admin", Value: "x"}}, nil, nil, []string{"/admin"}, nil},
		{"role rule", []ClaimMapping{{Claim: "r", From: "role", Match: "admin", Value: "x"}}, nil, []string{"admin"}, nil, map[string]string{"r": "x"}},
		{"tie goes to the earlier rule",
			[]ClaimMapping{{Claim: "r", From: "group", Match: "a", Value: "first", Priority: 5}, {Claim: "r", From: "group", Match: "b", Value: "second", Priority: 5}},
			nil, nil, []string{"/b", "/a"}, map[string]string{"r": "first"}},
		{"nested group matched by path", []ClaimMapping{{Claim: "r", From: "group", Match: "eng/dev", Value: "x"}}, nil, nil, []string{"/eng/dev"}, map[string]string{"r": "x"}},
		{"exact does not match a prefix", []ClaimMapping{{Claim: "r", From: "group", Match: "eng", Value: "x"}}, nil, nil, []string{"/eng/dev", "/engineers"}, nil},
		{"prefix", []ClaimMapping{{Claim: "r", From: "group", Match: "eng", Prefix: true, Value: "x"}}, nil, nil, []string{"/engineers"}, map[string]string{"r": "x"}},
		{"separate claims are independent",
			[]ClaimMapping{{Claim: "a", From: "group", Match: "g", Value: "1"}, {Claim: "b", From: "group", Match: "g", Value: "2", Priority: 0}},
			map[string]string{"c": "3"}, nil, []string{"/g"}, map[string]string{"a": "1", "b": "2", "c": "3"}},
		{"reserved system: groups never match", []ClaimMapping{{Claim: "r", From: "group", Match: "system:masters", Value: "x"}}, nil, nil, []string{"/system:masters"}, nil},
		{"no rules", nil, nil, []string{"admin"}, []string{"/x"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := EvalClaimMappings(c.rules, c.defaults, c.roles, c.groups)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}

func TestEvalIsDeterministic(t *testing.T) {
	rules := []ClaimMapping{{Claim: "r", From: "group", Match: "a", Value: "1", Priority: 1}, {Claim: "r", From: "group", Match: "b", Value: "2", Priority: 1}}
	for i := 0; i < 50; i++ {
		if got := EvalClaimMappings(rules, nil, nil, []string{"/b", "/a"}); got["r"] != "1" {
			t.Fatalf("run %d: %v", i, got)
		}
	}
}

// Bad data that reached the store some other way still cannot write a
// reserved claim or exceed the limits.
func TestEvalIgnoresInvalidStoredRules(t *testing.T) {
	rules := []ClaimMapping{
		{Claim: "sub", From: "group", Match: "g", Value: "attacker"},
		{Claim: "groups", From: "group", Match: "g", Value: "attacker"},
		{Claim: "Bad-Name", From: "group", Match: "g", Value: "x"},
		{Claim: "ok", From: "other", Match: "g", Value: "x"},
		{Claim: "ok", From: "group", Match: "g", Value: "line\nbreak"},
		{Claim: "good", From: "group", Match: "g", Value: "y"},
	}
	got := EvalClaimMappings(rules, map[string]string{"iss": "evil", "sid": "evil"}, nil, []string{"/g"})
	if !reflect.DeepEqual(got, map[string]string{"good": "y"}) {
		t.Fatalf("got %v", got)
	}
	many := make([]ClaimMapping, MaxClaimRules+1)
	for i := range many {
		many[i] = ClaimMapping{Claim: "r", From: "group", Match: "g", Value: fmt.Sprint(i), Priority: i}
	}
	if got := EvalClaimMappings(many, nil, nil, []string{"/g"}); got["r"] != fmt.Sprint(MaxClaimRules-1) {
		t.Fatalf("rule beyond the cap was used: %v", got)
	}
}

func TestValidateClaimMappings(t *testing.T) {
	ok := ClaimMapping{Claim: "fluxvm_role", From: "group", Match: "g", Value: "admin"}
	if err := ValidateClaimMappings(fluxRules, fluxDefaults); err != nil {
		t.Fatal(err)
	}
	with := func(f func(*ClaimMapping)) []ClaimMapping { m := ok; f(&m); return []ClaimMapping{m} }
	long := func(n int) string { return strings.Repeat("a", n) }
	bad := map[string][]ClaimMapping{
		"empty claim":        with(func(m *ClaimMapping) { m.Claim = "" }),
		"upper claim":        with(func(m *ClaimMapping) { m.Claim = "Role" }),
		"dash claim":         with(func(m *ClaimMapping) { m.Claim = "a-b" }),
		"digit first":        with(func(m *ClaimMapping) { m.Claim = "1a" }),
		"claim too long":     with(func(m *ClaimMapping) { m.Claim = long(MaxClaimNameLen + 1) }),
		"bad from":           with(func(m *ClaimMapping) { m.From = "user" }),
		"empty match":        with(func(m *ClaimMapping) { m.Match = "" }),
		"glob match":         with(func(m *ClaimMapping) { m.Match = "eng-*" }),
		"match too long":     with(func(m *ClaimMapping) { m.Match = long(MaxClaimMatchLen + 1) }),
		"padded match":       with(func(m *ClaimMapping) { m.Match = " g" }),
		"empty value":        with(func(m *ClaimMapping) { m.Value = "" }),
		"value too long":     with(func(m *ClaimMapping) { m.Value = long(MaxClaimValueLen + 1) }),
		"control in value":   with(func(m *ClaimMapping) { m.Value = "a\x00b" }),
		"invisible in value": with(func(m *ClaimMapping) { m.Value = "a\u200bb" }),
		"negative priority":  with(func(m *ClaimMapping) { m.Priority = -1 }),
		"priority too high":  with(func(m *ClaimMapping) { m.Priority = MaxClaimPriority + 1 }),
		"too many rules":     make([]ClaimMapping, MaxClaimRules+1),
	}
	for i := range bad["too many rules"] {
		bad["too many rules"][i] = ok
	}
	for name, rules := range bad {
		if err := ValidateClaimMappings(rules, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := ValidateClaimMappings(bad["too many rules"][:MaxClaimRules], nil); err != nil {
		t.Errorf("exactly %d rules rejected: %v", MaxClaimRules, err)
	}
	for _, r := range []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp", "acr", "amr", "auth_time", "sid", "act", "cnf",
		"at_hash", "c_hash", "jti", "typ", "scope", "groups", "roles", "email", "name", "preferred_username", "realm_access"} {
		if err := ValidateClaimMappings(with(func(m *ClaimMapping) { m.Claim = r }), nil); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("reserved %q: %v", r, err)
		}
		if err := ValidateClaimMappings(nil, map[string]string{r: "x"}); err == nil {
			t.Errorf("reserved default %q accepted", r)
		}
	}
	if ValidateClaimMappings(nil, map[string]string{"a": ""}) == nil {
		t.Error("empty default accepted")
	}
	d := map[string]string{}
	for i := 0; i <= MaxClaimDefaults; i++ {
		d[fmt.Sprintf("c%d", i)] = "v"
	}
	if ValidateClaimMappings(nil, d) == nil {
		t.Error("too many defaults accepted")
	}
	delete(d, "c0")
	if err := ValidateClaimMappings(nil, d); err != nil {
		t.Error(err)
	}
}

func TestCloneClaimMappings(t *testing.T) {
	r, d := CloneClaimMappings(fluxRules, fluxDefaults)
	r[0].Value = "x"
	d["fluxvm_role"] = "x"
	if fluxRules[0].Value != "admin" || fluxDefaults["fluxvm_role"] != "viewer" {
		t.Fatal("clone aliases its input")
	}
	if r, d := CloneClaimMappings(nil, nil); r != nil || d != nil {
		t.Fatal("empty input should stay nil")
	}
}
