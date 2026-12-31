# MCP server: let an AI agent administer Haven

`haven mcp serve` is a [Model Context Protocol](https://modelcontextprotocol.io) server for Haven. It lets Claude Code,
Claude Desktop, Cursor or any MCP client look at a Haven identity server (realms, clients, users, sessions, Guard
posture, Time Machine, Access Review) and, when you allow it, change it safely.

It is part of the `haven` binary (standard library only, no new dependency), speaks MCP `2025-06-18` and negotiates
down to `2025-03-26` and `2024-11-05`, and runs over **stdio** (a local client starts it) or **Streamable HTTP** (a
remote client calls it). It talks to a running `haven-idp` over the [Admin API](agent-identities.md) and, optionally,
to the Haven console.

!!! warning "Read-only by default"
    With no flags the server can only read. Every tool that changes state needs `--allow-write` **and** a reason that
    is written to Haven's audit log. Deletes, restores and disabling a realm also need `--allow-destructive` **and** the
    exact name repeated as `confirm`. The agent can never mint tokens for another user or read a credential.

## Quick start

```sh
haven-idp dev                                  # a throwaway Haven; prints the admin client secret
# register an agent identity for the server and issue it a credential: docs/agents.md
export HAVEN_URL=http://127.0.0.1:8081 HAVEN_REALM=demo
export HAVEN_AGENT_CLIENT_ID=agent-...
export HAVEN_AGENT_CREDENTIAL_FILE=$HOME/.config/haven/agent.cred   # mode 0600
haven mcp tools          # what this configuration would offer
haven mcp serve          # stdio
```

## How it authenticates (prefer an agent identity)

Credentials come **only** from the environment or from files. There is no flag that takes a token, a password or a
secret, so nothing sensitive lands in shell history or `ps`, and tokens are never logged or returned to the model.

| Mode | Environment | What happens |
|---|---|---|
| **Agent identity** (preferred) | `HAVEN_AGENT_CLIENT_ID`, `HAVEN_AGENT_CREDENTIAL` or `HAVEN_AGENT_CREDENTIAL_FILE`, `HAVEN_REALM` | The server exchanges the credential (RFC 8693 token exchange) for a **5-minute access token** carrying an `act` claim, renews it before it expires and re-reads the file each time, so a rotated credential needs no restart. Haven's audit log records `agent:<id>` as the actor and the owner as the subject. |
| Static token | `HAVEN_TOKEN` or `HAVEN_TOKEN_FILE` | A short-lived access token of the `haven-admin` service account. Re-read from the file on every call. Use it for a quick test, not for a long-running agent. |

The agent token is limited three ways: its **scope** (`haven:admin:read` for read-only; the server asks for
`haven:admin:write` only when started with `--allow-write`), its **audience** (it must be the Admin API's own URL, so
the token is useless anywhere else) and its **owner** (the Admin API re-checks on every call that the owner still exists, is
enabled and holds `haven-admin`; revoke the credential, disable the agent or remove the owner's role and access stops
at once). See [agents.md](agents.md) for setting this up and [agent-identities.md](agent-identities.md) for the model.

DPoP is not used here: the Admin API refuses sender-constrained tokens as bearer tokens, so the CLI does not send a proof.

### Optional: the console API

Time Machine, Access Review and Credential Center live in the Haven console, which has its own sign-in. To enable
those tools set `HAVEN_CONSOLE_URL` and `HAVEN_CONSOLE_TOKEN` (or `HAVEN_CONSOLE_TOKEN_FILE`), a console session token
(`POST /api/v1/auth/login`). The console keeps sessions in memory, so the token lasts until the console restarts. Without
them those tools answer with a clear "needs the console API" error; everything else, including `security_posture` and
`audit_findings`, works from the Admin API alone.

## Client configuration

=== "Claude Code"

    ```sh
    claude mcp add haven -e HAVEN_URL=https://auth.example.com -e HAVEN_REALM=platform \
      -e HAVEN_AGENT_CLIENT_ID=agent-... -e HAVEN_AGENT_CREDENTIAL_FILE=$HOME/.config/haven/agent.cred \
      -- haven mcp serve
    ```

    or check [examples/mcp/claude-code.mcp.json](https://github.com/zyvorai/zyvor-haven/blob/main/examples/mcp/claude-code.mcp.json) into a project as `.mcp.json`.

=== "Claude Desktop"

    `claude_desktop_config.json` (use the absolute path of `haven`):

    ```json
    {"mcpServers": {"haven": {"command": "/usr/local/bin/haven", "args": ["mcp", "serve"],
      "env": {"HAVEN_URL": "https://auth.example.com", "HAVEN_REALM": "platform",
              "HAVEN_AGENT_CLIENT_ID": "agent-...", "HAVEN_AGENT_CREDENTIAL_FILE": "/Users/you/.config/haven/agent.cred"}}}}
    ```

=== "Cursor"

    `.cursor/mcp.json` has the same shape as the Claude Desktop file ([example](https://github.com/zyvorai/zyvor-haven/blob/main/examples/mcp/cursor.mcp.json)).

=== "Remote (HTTP)"

    Run the server somewhere reachable and give clients a **Haven-issued token** (see below):

    ```sh
    haven mcp serve --transport http --listen 127.0.0.1:8787 \
      --http-issuer https://auth.example.com/realms/platform --http-audience https://mcp.example.com/mcp
    ```

    ```json
    {"mcpServers": {"haven": {"type": "http", "url": "https://mcp.example.com/mcp",
      "headers": {"Authorization": "Bearer ${HAVEN_MCP_TOKEN}"}}}}
    ```

## Remote HTTP with a Haven-issued token

The HTTP transport always requires a bearer token. Two kinds are accepted, and either one lets a request in:

* **A token issued by Haven for this MCP server** (`--http-issuer`, `--http-audience`, optional `--http-scope`, default
  `haven:mcp`). The server verifies the ES256/RS256 signature against the issuer's JWKS and checks `iss`, `exp`, `nbf`,
  `aud` (must be the resource identifier you gave, [RFC 8707](mcp-resource-indicators.md)) and `scope`. The easy way to get one
  is an agent identity whose audience is the MCP URL: register it with scope `haven:mcp` and
  `audiences: ["https://mcp.example.com/mcp"]`, and exchange its credential as in [agent-identities.md](agent-identities.md).
  The server also publishes [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata at
  `/.well-known/oauth-protected-resource` and names it in its `401` challenge.
* **A shared token** in `HAVEN_MCP_HTTP_TOKEN` or `HAVEN_MCP_HTTP_TOKEN_FILE`, compared in constant time.

What the caller proved is only "may talk to this MCP server". What the server may do in Haven is decided by **its own**
agent identity and flags, never by the caller. Requests with an `Origin` header must come from a loopback host or from
`--allow-origin` (DNS-rebinding protection). The server speaks plain HTTP: terminate TLS in front of it, and it refuses an
`http://` Haven URL unless the host is loopback (or `--insecure-http`, for a lab).

## Tools

All names are `snake_case`. Read tools carry `readOnlyHint`; write tools carry `destructiveHint` and `idempotentHint`.
Arguments are closed objects (unknown fields are an error). Lists are capped (default 50, at most 200) and each result at 64 KiB.

**Read (always on)**

| Tool | What it returns |
|---|---|
| `session_info` | mode, caps, default realm, whether the console is configured, Haven's version. Start here. |
| `list_realms`, `get_realm` | realms; one realm's hardening settings |
| `list_clients`, `get_client` | OIDC clients (OIDCClient): type, flows, PKCE, redirect URIs, whether this integration created it. Never a secret |
| `list_users`, `get_user` | users; one user with roles and groups |
| `list_roles`, `list_groups` | realm roles; groups |
| `list_sessions` | live SSO sessions (user, IP, user agent, clients). No cookies |
| `list_consent_grants` | OAuth consent grants (which user allowed which client or MCP server which scopes) |
| `list_identity_providers` | federation: upstream IdPs with secrets redacted |
| `signing_keys_status` | signing keys (kid, type, ACTIVE/PASSIVE) and whether one is active |
| `audit_events` | recent admin events; writes made here show `via=mcp by=agent:... reason=...` |
| `guard_status` | the realm's admission-gate view: mode, threshold, score, findings |
| `security_posture` | Guard posture. Uses the console's `/api/v1/security/posture` when configured, otherwise the same engine over the Admin API. The admin realm is left out unless `include_admin_realm` is true; when no realm is left (a dev stack has only the admin realm) the result says `grade: "n/a"`, `score: null` and a `note: no application realms were assessed` instead of a perfect score |
| `audit_findings` | flat `haven-audit` findings with rule, severity, fix; filter by severity or rule |
| `list_role_grants` | time-boxed (JIT) role grants |
| `list_agents`, `list_agent_credentials` | agent identities and credential **metadata** (never the secret) |
| `product_presets` | redirect URI presets for Kryton, Veyron, Kairon, FluxVM |
| `list_recovery_points`, `recovery_point_diff` | Time Machine recovery points; drift of the live realm against one (console) |
| `access_review_report` | privileged and stale accounts, break-glass coverage; records no decision (console) |
| `credential_inventory` | confidential-client secret age and rotation due; metadata only (console) |

**Write (`--allow-write`; every one needs `reason`)**

| Tool | Notes |
|---|---|
| `create_client` | secure by default: PKCE S256, exact `https` redirect URIs (loopback `http` allowed), no wildcards, no password or implicit grant. A confidential client's secret is written to a 0600 file and **not returned** |
| `update_client` | name, redirect URIs, web origins, enabled. Same validation; PKCE and flows cannot be changed here |
| `register_product_client` | `create_client` with the redirect URIs a Zyvor product expects (`product_presets`) |
| `register_agent` | registers an agent identity. Issues **no credential**; refuses `haven:admin:write` and any role |
| `create_user` | enabled user with no password (pending `UPDATE_PASSWORD`); optional emailed invite |
| `add_user_to_group` | by user id or username, group id, name or path |
| `grant_role_temporarily` | time-boxed role (`duration_minutes`, capped); `haven-admin` can never be granted |
| `rotate_client_secret` | needs `confirm=<client_id>`; the old secret stops at once; the new one goes to a file |
| `revoke_session`, `revoke_role_grant`, `revoke_consent_grant` | end a session; end a time-boxed grant (optionally its sessions); revoke a consent |

**Destructive (`--allow-write --allow-destructive`; every one needs `confirm`)**

| Tool | Notes |
|---|---|
| `delete_client` | only clients this integration created (unless `--manage-all`); built-in, admin, agent and workload clients never |
| `delete_user` | `confirm=<username>`; users holding `haven-admin` are refused |
| `restore_recovery_point` | restores a Time Machine recovery point into a **new** realm only (`confirm=<new_realm>`); never in place, never the admin realm. Clients come back with new secrets, users without passwords |
| `disable_realm` | `confirm=<realm>`; the admin realm is refused. Reversible: nothing is deleted |

There are also two resources (`haven://realms`, `haven://products`, template `haven://realm/{name}`) and five prompts:
`onboard_product`, `register_agent_access`, `security_review`, `access_review` and `recover_realm`.

## Safety model

| Layer | What it does |
|---|---|
| Modes | read-only unless `--allow-write`; destructive needs `--allow-destructive` on top; `--read-only` (or `HAVEN_MCP_READ_ONLY=true`) overrides both. Hidden tools are not listed, and a call to one says which flag is missing |
| `--allow-tools a,b` | only these tools exist |
| Reason | writes require 10 to 300 characters; sent as `X-Haven-Reason` and recorded in the audit detail (`... \| via=mcp by=agent:agent-x reason=...`) |
| Scope of change | `update_client`, `rotate_client_secret` and `delete_client` act only on clients created by this integration, which carry `[created-by=mcp]` in their name (Haven's client model has no label field), unless `--manage-all`. Haven's own `haven-admin` and `haven-console`, agent and workload clients, and the built-ins are never changed |
| Confirm by name | destructive tools and `rotate_client_secret` need the exact name repeated |
| Caps per session | `--max-clients 10`, `--max-users 20`, `--max-agents 5`, `--max-redirects 10`, `--max-grant-minutes 480`, `--rate-limit 120` calls per minute |
| Secrets | new client secrets go to `--secret-dir` (create-only, 0600, a bare file name, never overwritten); `--reveal-secrets` returns one once instead |
| Redaction | everything sent to the model passes a redactor: values under keys like `secret`, `password`, `hash`, `token`, `credential`, `recovery`, `totp`; private-key blocks; JWTs; `Bearer` tokens; `hvag_` credentials; Argon2/PBKDF2/bcrypt hashes; and the exact tokens this process holds |
| No token minting | no tool issues a token, issues an agent credential or reads one. `register_agent` creates the identity only; a human issues the credential |
| Transport | tokens never in flags or logs; Haven URL must be `https` (loopback `http` allowed); redirects are not followed; Origin check on HTTP; logs go to stderr and stdout carries only protocol messages |

Guard still applies: realm and client writes go through [Guard as an admission gate](guard-gate.md) on the server side
(`warn` or `enforce`), so a write that would add a critical finding is refused or flagged even if the agent asked.

## What it does not do

* **Reasons for console tools** (`restore_recovery_point`) are recorded in the MCP server's log only; the console has no audit log.
* **Client labels**: `created-by=mcp` is a name suffix, not a separate field, so a human can rename it away.
* **Step-up**: the Admin API's `acr`/`max_age` step-up for admin users does not apply to agent actors; the credential's short
  life, scope and owner checks take its place.
* **DPoP and mTLS** for the MCP's own calls are not implemented.
* No bulk operations, no user passwords, no email template or branding changes, no SCIM, no realm creation or deletion.

## Running it in Kubernetes

The Helm chart can run the HTTP transport as a separate Deployment. It is **off by default**:

```sh
helm upgrade --install haven charts/haven \
  --set mcp.enabled=true --set mcp.agent.clientId=agent-... --set mcp.agent.credentialSecret.name=haven-mcp-agent \
  --set mcp.http.issuer=https://auth.example.com/realms/platform --set mcp.http.audience=https://mcp.example.com/mcp
```

**The `ghcr.io/zyvorai/haven-mcp` image is not publicly available**, so `mcp.enabled=true` with the default
`mcp.image.repository` ends in `ImagePullBackOff`. Build it from `Dockerfile.mcp`, push it to a registry your
cluster can pull from, and point the chart at it:

```sh
docker build -f Dockerfile.mcp -t <registry>/haven-mcp:0.2.2 .
docker push <registry>/haven-mcp:0.2.2
# add to the helm command above:
#   --set mcp.image.repository=<registry>/haven-mcp --set mcp.image.tag=0.2.2
```

The chart starts read-only; set `mcp.allowWrite` and
`mcp.allowDestructive` deliberately. When the server reaches haven-idp through an in-cluster URL, set `mcp.adminAudience` to the
public URL plus `/admin/v1`: the agent token's audience must be the Admin API's public address.

## Testing it yourself

* Unit tests: `go test ./internal/mcp/...` (handshake, schemas, gating, caps, redaction, malformed JSON-RPC, HTTP auth).
* End to end against a real `haven-idp dev` (and optionally `haven-console`): [scripts/e2e-mcp.py](https://github.com/zyvorai/zyvor-haven/blob/main/scripts/e2e-mcp.py).
* The MCP Inspector: `npx @modelcontextprotocol/inspector --cli -e HAVEN_URL=... -e HAVEN_TOKEN_FILE=... haven mcp serve --method tools/list`.
