// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mcp

import (
	"errors"
	"fmt"
	"strings"
)

func (h *Haven) prompts() []Prompt {
	return []Prompt{
		{Name: "onboard_product", Description: "Register an OIDC client (and optionally an agent identity) for a Zyvor product in Haven, with the right redirect URIs.",
			Arguments: []PromptArg{{"product", "kryton, veyron, kairon or fluxvm", true}, {"base_url", "The product's public https origin", true}, {"realm", "Realm (default: the server's)", false}},
			Render: func(a map[string]string) (string, error) {
				p, ok := presetFor(a["product"])
				if !ok {
					return "", fmt.Errorf("unknown product %q", a["product"])
				}
				if !strings.HasPrefix(a["base_url"], "https://") && !strings.HasPrefix(a["base_url"], "http://localhost") {
					return "", errors.New("base_url must be an https origin")
				}
				return fmt.Sprintf("Onboard %s (%s) to Haven.\n\n1. Call session_info and confirm writes are enabled.\n2. Call product_presets and check the redirect path for %s.\n"+
					"3. Call list_clients (search %q) to see whether a client already exists; do not duplicate it.\n4. Call register_product_client with product=%s, base_url=%s%s and a reason that names the ticket or request.\n"+
					"5. Tell the user where the client secret file is (the secret is never shown) and which product setting must match the redirect URI: %s\n"+
					"6. Call audit_findings for the realm and report any finding that mentions the new client.\n\nDo not widen redirect URIs, add wildcards, or turn PKCE off.",
					p.Product, a["base_url"], p.Product, p.ClientID, p.Product, a["base_url"], realmHint(a["realm"]), p.Note), nil
			}},
		{Name: "register_agent_access", Description: "Give an AI agent or MCP server its own Haven identity instead of a shared admin key.",
			Arguments: []PromptArg{{"name", "Agent name, lowercase", true}, {"owner", "Username of the person the agent acts for", true}, {"audience", "Resource the agent will call, e.g. https://mcp.example.com/mcp", false}},
			Render: func(a map[string]string) (string, error) {
				return fmt.Sprintf("Set up a Haven agent identity named %q acting for user %q.\n\n1. Call get_user for the owner and note their roles; an agent can never have more than its owner.\n"+
					"2. Call list_agents to check the name is free.\n3. Call register_agent with the least scopes that work (read-only first), audiences=[%q] and a reason.\n"+
					"4. Explain to the user that no credential was issued: an administrator issues one (shown once, short TTL) and the agent exchanges it for 5-minute tokens carrying an `act` claim.\n"+
					"5. Point to docs/agents.md. Never ask the user to paste a credential into this conversation.", a["name"], a["owner"], a["audience"]), nil
			}},
		{Name: "security_review", Description: "Review a realm's security posture and propose fixes.",
			Arguments: []PromptArg{{"realm", "Realm to review", false}},
			Render: func(a map[string]string) (string, error) {
				return "Review the security of Haven realm " + realmOrDefault(a["realm"]) + ".\n\n1. get_realm for hardening settings.\n2. audit_findings with min_severity=medium; group by rule and explain each fix in one line.\n" +
					"3. list_clients: flag public clients without PKCE, clients with many redirect URIs, disabled clients still present.\n4. signing_keys_status: confirm one ACTIVE key.\n5. list_agents and list_agent_credentials: flag credentials close to expiry or never used.\n" +
					"6. audit_events (limit 100): summarise recent admin changes and anything via=mcp.\nOnly propose changes; do not apply any without the user's go-ahead.", nil
			}},
		{Name: "access_review", Description: "Walk through privileged and stale access for a realm.",
			Arguments: []PromptArg{{"realm", "Realm to review", false}},
			Render: func(a map[string]string) (string, error) {
				return "Run an access review of realm " + realmOrDefault(a["realm"]) + ".\n\n1. access_review_report (needs the console API) for privileged and stale accounts.\n2. list_role_grants state=all: time-boxed grants that are still active or were recently revoked.\n" +
					"3. list_consent_grants: grants to clients you do not recognise.\n4. For each risky item, say what you would revoke (revoke_role_grant, revoke_session, revoke_consent_grant) and wait for approval.", nil
			}},
		{Name: "recover_realm", Description: "Compare a realm with a recovery point and, if asked, restore into a new realm.",
			Arguments: []PromptArg{{"realm", "Realm that drifted or was damaged", true}},
			Render: func(a map[string]string) (string, error) {
				return "Investigate realm " + a["realm"] + " against Time Machine.\n\n1. list_recovery_points for the realm and pick the newest before the problem.\n2. recovery_point_diff: list what was added or removed since.\n" +
					"3. audit_events to find who changed it.\n4. Do not restore in place (it is not possible). If the user wants a restore, propose a new realm name and call restore_recovery_point only after they confirm; remind them that client secrets are regenerated and users have no passwords.", nil
			}},
	}
}

func realmHint(r string) string {
	if r == "" {
		return ""
	}
	return " and realm=" + r
}

func realmOrDefault(r string) string {
	if r == "" {
		return "(the default realm)"
	}
	return r
}
