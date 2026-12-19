# Haven for AI agents

Haven is built so that an agent never needs a person's password or a shared admin key. This page is the map for an
agent author (or an agent reading it): which Haven features exist for agents, how to give an agent its own identity,
and where the guard rails are. A plain-text version is at [llms.txt](llms.txt).

## Pick the surface

| You want | Use |
|---|---|
| An agent that **administers** Haven (look at config, onboard an app, review access) | the [MCP server](mcp.md): `haven mcp serve` |
| An agent that **acts for a person** against your own API or MCP server | an [agent identity](agent-identities.md): RFC 8693 token exchange, short-lived tokens with an `act` claim, resource indicators ([RFC 8707](mcp-resource-indicators.md)) |
| An agent that must **ask a person first** | [CIBA](ciba.md): out-of-band approval; or the consent screen ([mcp-clients-and-consent.md](mcp-clients-and-consent.md)) |
| A CLI or script that **signs a person in** | [device flow](device-flow.md) and the [`haven` CLI](haven-cli.md) |
| A **pod or CI job** with no secret | [workload identity](workload-identity.md) |

## Give an agent its own identity (3 steps)

An agent identity is a non-human client with an **owner** (a user), a scope allow-list, and short-lived revocable
credentials. It can never do more than its owner.

1. **Make the owner an administrator** of the admin realm: a user holding the realm role `haven-admin`. The Admin API
   re-checks this on every agent call and answers `403` while the owner lacks it. **A fresh realm has no `haven-admin`
   role** (neither `haven-idp dev` nor the bootstrap admin creates it, and `GET .../roles` returns `[]`), so create it
   once and give it to the owner. `$REALM` is the admin realm (`demo` under `haven-idp dev`, `HAVEN_IDP_ADMIN_REALM`
   otherwise) and `$ADMIN_TOKEN` is a token of the `haven-admin` service account (the *client* of that name is not the
   *role*):

    ```sh
    # once per realm: create the role (201; 409 if it already exists)
    curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      "$HAVEN_URL/admin/v1/realms/$REALM/roles" -d '{"name":"haven-admin","description":"Administers Haven"}'
    # find the owner's id, then assign the role (204)
    curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "$HAVEN_URL/admin/v1/realms/$REALM/users?username=<owner>"
    curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      "$HAVEN_URL/admin/v1/realms/$REALM/users/<owner id>/roles" -d '[{"name":"haven-admin"}]'
    ```

    To let the agent use the Admin API, register it (in the same realm) with scope `haven:admin:read` (look) and,
    only if it should change things, `haven:admin:write`, and the audience `<public Haven URL>/admin/v1`:

    ```sh
    curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      "$HAVEN_URL/admin/v1/realms/$REALM/agents" \
      -d '{"name":"haven-mcp","ownerUserId":"<owner id>","scopes":["haven:admin:read"],
           "audiences":["'"$HAVEN_URL"'/admin/v1"],"tokenTtlSeconds":300}'
    ```

2. **Issue a credential** (shown once; 60 s to 7 days; at most 5 active). Put it in a file with mode 0600, never in chat,
   a command line or a repository:

    ```sh
    curl -sS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      "$HAVEN_URL/admin/v1/realms/$REALM/agents/<agent id>/credentials" -d '{"ttlSeconds":86400,"note":"mcp on my laptop"}' \
      | jq -r .secret > ~/.config/haven/agent.cred && chmod 600 ~/.config/haven/agent.cred
    ```

3. **Point the agent at it**: `HAVEN_AGENT_CLIENT_ID=agent-...`, `HAVEN_AGENT_CREDENTIAL_FILE=...` (see [mcp.md](mcp.md)).

Stop an agent instantly: revoke its credential (`DELETE .../credentials/{id}` or `POST .../revoke-credentials`), disable it
(`POST .../agents/{id}/disable`), or remove the owner's `haven-admin` role. Tokens already issued last at most 15 minutes.

## What an agent should know before it acts

* Start with `session_info`; it says whether writes are on and what the caps are.
* Prefer read tools and `audit_findings` to understand a realm before proposing a change.
* Every write needs a `reason` that a human will read in the audit log: say why, name the ticket.
* Never ask a person to paste a secret into the conversation. New client secrets are written to a file on the host that runs the MCP server; tell the person where.
* Destructive tools need the exact name in `confirm`. Do not guess it, and do not retry with a different name to get past a refusal.
* Restores go into a **new** realm; check `recovery_point_diff` first.
* `created-by=mcp` clients are yours to change; others belong to people. If a tool says it is out of scope, ask.

## Audit and review

Every write made through the MCP server appears in the realm's admin events as
`<resource> <name> | via=mcp by=agent:<client id> reason=<text>`; agent token issues appear as `AGENT_TOKEN` events with the
owner as user and the agent as client. Review them with `audit_events`, or `GET /admin/v1/realms/{r}/events`.
