// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package configcode

import (
	"strings"
	"testing"
)

func TestClaimMappingsConfigAsCode(t *testing.T) {
	src := `apiVersion: ` + APIVersion + `
kind: ` + KindRealm + `
realm: acme
clients:
  - clientId: studio
    public: true
    redirectUris: ["https://a.example/cb"]
    claimMappings:
      - {claim: fluxvm_role, from: group, match: fluxvm-admins, value: admin, priority: 100}
      - {claim: fluxvm_role, from: group, match: fluxvm-operators, value: operator, priority: 50}
    claimDefaults:
      fluxvm_role: viewer
`
	d, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(d.Clients[0].ClaimMappings) != 2 || d.Clients[0].ClaimDefaults["fluxvm_role"] != "viewer" {
		t.Fatalf("parsed %+v", d.Clients[0])
	}

	// Apply, read back, no drift.
	f := newFake()
	applyAll(t, fakeSC{f}, d, Options{})
	live := liveFrom(t, f, "acme")
	if plan := Diff(d, live, Options{}); len(plan.Changes) != 0 {
		t.Fatalf("drift after apply: %+v", plan.Changes)
	}
	// A changed rule is an update that names the field.
	d.Clients[0].ClaimMappings[0].Value = "root"
	plan := Diff(d, live, Options{})
	var shown bool
	for _, c := range plan.Changes {
		for _, fc := range c.Fields {
			shown = shown || (fc.Field == "claimMappings" && strings.Contains(fc.New, `"root"`))
		}
	}
	if !shown {
		t.Fatalf("diff lacks the claimMappings change: %+v", plan.Changes)
	}

	// Validation: reserved claim, too many rules.
	d.Clients[0].ClaimMappings[0].Claim = "sub"
	if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "clients[0].claimMappings") {
		t.Fatalf("reserved claim: %v", err)
	}
}
