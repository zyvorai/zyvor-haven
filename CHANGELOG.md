# Changelog

All notable changes to Haven are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2027-01-02

### Security

- Lab deploy (`scripts/deploy-remote.sh`), including its podman fallback, no longer turns on the `demo`/`demo` console login or uses the placeholder admin client secret. **Upgrade effect:** the demo login is off unless `HAVEN_LAB_LOGIN=1`.

### Changed

- Lab deploy (`scripts/deploy-remote.sh`): the `demo` login is now opt-in (`HAVEN_LAB_LOGIN=1`), and Secret `haven-ui/haven-idp-admin` is no longer part of `deploy/k8s/ui/deployment.yaml`: the script creates it and keeps it across deploys. See [lab-host.md](docs/lab-host.md).

## [0.2.2] - 2026-12-23

### Security

- Single sign-on no longer registers a redirect URI taken from the request. The public `/api/v1/auth/oidc/login` route added the `Host` or `X-Forwarded-Host` address to the `haven-console` client, so an unauthenticated caller could register their own and capture an admin's authorization code. Set `HAVEN_CONSOLE_PUBLIC_URL` (chart `console.publicUrl`) to the console's address. **Action:** remove unknown redirect URIs and web origins from the `haven-console` client; they are not removed automatically. If your console address is not registered yet, sign-in fails until you set it.

### Added

- `docs/proof-levels.md` (what each feature claim is backed by: CI, unit tests, a manual run, or nothing) and `docs/sso-for-zyvor-products.md` (using Haven as the OIDC SSO for Veyron, Kairon and FluxVM, with the settings each product actually reads and where it has no OIDC login).
- Helm values `console.trustProxy`, `console.trustProxyHops`, `idp.trustProxy` and `idp.trustProxyHops` (env `HAVEN_TRUST_PROXY`, `HAVEN_TRUST_PROXY_HOPS`, `HAVEN_IDP_TRUST_PROXY`, `HAVEN_IDP_TRUST_PROXY_HOPS`) so chart installs can state the proxy hop count and avoid the "hops unset" startup warning. Defaults keep the previous rendering.
- A test (`FirstRunChecklist.links.test.ts`) that fails when a documentation link in the first-run checklist points at a docs page or heading that does not exist.
- Console smoke test (Playwright, throwaway `haven-idp dev` only) now also checks the dev login notes, signs out and back in, fails on any console error or 5xx on every nav page, and creates then deletes a realm; CI also runs the UI unit tests (vitest).
- Optional console session persistence: set `HAVEN_CONSOLE_SESSION_FILE` and `HAVEN_CONSOLE_SESSION_KEY` and sessions survive a restart (AES-256-GCM file, mode 0600, atomic write, tokens stored only as hashes, expired or unreadable data dropped). Default stays in-memory.

- The Deck's external Postgres and https certificate cards are now probed: a TCP connect to `HAVEN_CONSOLE_DB_ADDR` and the expiry of the identity server's TLS certificate (warn under 14 days). Probes are timeout-bounded, cached and run off the request path; unconfigured or plain-HTTP cases stay "Not checked".


### Changed

- The sign-in screens say where the password comes from. The console form explains that "Sign in with Haven" uses an identity-server account and that the local account is set by `HAVEN_CONSOLE_USER` and `HAVEN_CONSOLE_PASSWORD`. The `haven-idp dev` sign-in page says which user to use and that the password is printed in the terminal where the dev server was started (new `oidc.Config.LoginNote`; empty on production servers).


### Added

- CI also runs on `merge_group` (`checks_requested`) so a merge queue can run the required checks, and `docs/contributing.md` documents the recommended branch-protection settings (macOS is not required).

- Console admin gate setting. With `HAVEN_CONSOLE_ACCESS_FILE` set, an administrator can see the gate state (closed, allow-any-user, role-based) and add or remove the admin groups and roles from Settings ("Who may sign in"). The groups and roles in the 0600 JSON file are added to those of `HAVEN_OIDC_ADMIN_GROUPS` / `HAVEN_OIDC_ADMIN_ROLES`. New `GET`/`PUT /api/v1/console/access/settings`; `GET /api/v1/console/access` gains `gate`. The setting cannot enable allow-any-user (still env-only and loopback-only), refuses removing the last admin group or role (409), and every change is logged as `access.update`. Without the variable the card is read-only and says why.

- Sign-in activity on the Access Review page: the newest sign-in outcomes of the selected realm (time, user, outcome, source), failures highlighted. Backed by a read-only `GET /api/v1/console/signins?realm=&limit=` console route and a new read-only `GET /admin/v1/realms/{realm}/login-events` identity-server admin route (same auth as its siblings). It returns what the audit already stores (no passwords or tokens).
- A browser smoke test in CI (`hack/e2e-smoke.sh`, Playwright in `ui/web/e2e`): it starts `haven-idp dev` and the console, signs in with the dev test user, opens every top-level page expecting its heading and no console errors, then signs out. Read-only; run it locally with `hack/e2e-smoke.sh`.

### Fixed

- The Deck's trend and its screen-reader label counted "Not checked" rows (external Postgres, plain-HTTP certificate) as healthy ("6 of the last 6 checks healthy"); they now count only what was checked.
- Federation Hub no longer requests connections for a hard-coded `platform` realm (a 404 in the browser console) before the realm list has loaded.


### Added

- A first-run checklist on the Command Deck: whether an admin group or role is set for console sign-in, a first Time Machine recovery point exists, backups are configured and the identity server uses TLS. Each row says done, to do or unknown, with a link; dismiss it once and it stays hidden. It reads a new read-only `GET /api/v1/console/access` (counts of admin groups and roles, never their names).

### Changed

- `haven-idp` audit: the failed password that locks an account is now recorded with detail `account_locked` (it was `invalid_credentials`), so the audit stream shows when a lock starts. The login page response is unchanged on purpose (`200` generic error while locked, `429` from the per-address ceiling), so it cannot be used to find locked accounts. An earlier report of "no lockout after 40 attempts" was a misreading of this: the account locks at 5 failures; 40 is the per-address ceiling. Behaviour is documented in `docs/faq.md`.
- Proxy settings are harder to get wrong: `haven-idp` and `haven-console` now log a `WARN` at start-up when trust-proxy is on but the hop count is unset (default `1`, meaning one proxy), when hops is set without trust-proxy (ignored), when hops is not a positive integer, when `HAVEN_IDP_TRUST_PROXY=true` is used (only `1` enables it), or when only the other service's variable is present. The hop counts are not derived from each other (the two services can sit behind different chains). `docs/console.md` has one table for both. Behaviour is otherwise unchanged.

### Changed (security)

- **`HAVEN_CONSOLE_ALLOW_ANY_USER=true` is honored only for a loopback identity server.** The console now ignores the dev opt-in unless both the identity server URL (`HAVEN_IDP_URL`) and the OIDC issuer have a loopback host (`localhost`, `127.0.0.0/8`, `::1`; names are not resolved). Otherwise it logs an `ERROR` at startup saying the opt-in is ignored and why, and SSO sign-in stays refused (`admin_not_configured`). Loopback behaviour (`haven-idp dev`) is unchanged. **Upgrade note:** the lab manifest `deploy/k8s/ui/deployment.yaml` and Helm `console.sso.allowAnyUser` pointed at an in-cluster identity server, so they no longer open the gate; set `HAVEN_OIDC_ADMIN_GROUPS` or `HAVEN_OIDC_ADMIN_ROLES` (the manifest no longer sets the variable). `api.AdminGateWarning` now takes the identity server URL.
- **`haven-idp dev` prints a fresh random test-user password on every start** (24 characters from `crypto/rand`) instead of the same one forever. Pin it with `--password VALUE` or `HAVEN_IDP_DEV_PASSWORD` (the flag wins). The password is no longer written to `dev.json` (an old one is removed on the next start). With `--persist` the persisted test user's password is updated to the printed one at start. The admin client secret and CSRF key are unchanged: random once, kept in the 0600 `dev.json`, renewed by `--reset-creds`.


### Fixed

- The Command Deck health card no longer overlaps. After a few polls the "Healthy checks since you opened the Deck" trend appeared as a third column beside the ring and squeezed the check names to one letter, with the caption drawn over the list. The trend now has its own row under the ring and the list.
- The Command Deck no longer shows the identity server as "vhaven-idp". The admin API reported the placeholder name `haven-idp` as its version and the console put a `v` in front. `haven-idp` now reports its real version (release images are built with `-X main.buildVersion`, so they no longer say `dev`), and the console shows `v0.2.1`, or a build label such as `dev` as it is.
- The health ring no longer counts what Haven cannot observe. With an external database or a plain-HTTP dev server, "Postgres primary" and "Certificate" show **Not checked** and are left out of the "n of m healthy" count instead of showing a green **Healthy**.
- The Reconcile Timeline agrees with the health ring. For an external plane it now lists Certificates and Backups from the same data (Certificates "Not checked", Backups "Needs attention") instead of "Pending".

## [0.2.1] - 2026-12-21

A security and upgrade-notes release on top of 0.2.0. No database migration, no API change.

### Upgrade notes

- **Behind a CDN plus an ingress, set `HAVEN_TRUST_PROXY_HOPS=2` (console) and `HAVEN_IDP_TRUST_PROXY_HOPS=2` (identity server).** Haven now takes the client address from `X-Forwarded-For` counted from the right: the entry just left of the proxies you operate. The new settings (default `1`, right for a single ingress) say how many proxies append to the header. Without them, a two-proxy setup sees the CDN's address for every client, so failed-login throttling shares one bucket. Nothing changes for a single ingress.

### Changed (security)

- Console sign-in throttling and the audit log no longer trust the first `X-Forwarded-For` entry, which is client-supplied behind an appending proxy and let a caller rotate the address it was throttled and audited under (#98). The identity server's client address now also has to parse as an IP, joins split header lines and honours the hop count (#99).
- Failed password sign-ins are also counted per user name across all addresses (`HAVEN_LOGIN_USER_MAX`, default 25 in ten minutes, then a five minute pause; `0` disables). The per-address limit cannot see one account guessed from many addresses. The trade-off is documented in `docs/console.md`.

## [0.2.0] - 2026-12-20

The first release of the current code (native `haven-idp`; the Keycloak engine is gone). The `0.1.x` images and charts on GHCR predate it.

### Upgrade notes

- **Breaking default: the console admin gate is closed.** With neither `HAVEN_OIDC_ADMIN_GROUPS` nor `HAVEN_OIDC_ADMIN_ROLES` set, "Sign in with Haven" no longer makes every user of the realm a console administrator; it is refused (`/login?sso_error=admin_not_configured`). Set one of them before upgrading (Helm: `console.sso.adminGroups` / `console.sso.adminRoles`). For local development only, `HAVEN_CONSOLE_ALLOW_ANY_USER=true` restores the old behaviour. Details under "Changed (security)" below.
- **Database migration `0029_workload_cloud_federation.sql`** runs at `haven-idp` start under the advisory lock. It only adds three columns to `workload_identities` (`audiences text[]`, `omit_azp boolean`, `subject_template text`), each with `ADD COLUMN IF NOT EXISTS` and a `NOT NULL` default that keeps the old behaviour (`'{}'`, `false`, `''`), so existing rows and an older binary that does not know the columns keep working. Migrations are forward-only (see [deploy-native.md](docs/deploy-native.md)): there is no down migration, and rolling back means re-pinning the previous image against the migrated schema. Take a CNPG backup before upgrading.
- Also breaking, since 0.1.x: the Keycloak engine, its CRD fields, console routes and `KEYCLOAK_*` variables were removed (see "Removed").

### Changed (design)

- Apple blue accent everywhere: primary buttons are the apple.com pill (`#0071e3`), links `#0066cc` light / `#2997ff` dark. The Haven mark, page glows, charts, diagrams, icons, cards and client preset logos move to pure Apple blue; purple, indigo and orange are gone (amber/yellow stays for warnings). The `kryton` preset logo is Kryton's new blue mark.

### Changed (top navigation)

- Console and account console: the sidebar is gone. A sticky 44px translucent top navbar (apple.com style) carries the Haven mark, the twelve console pages in four dropdown groups (Overview, Identity, Security, More), the command palette button, realm chip with identity-server status dot, theme toggle and sign out. Keyboard accessible (Esc, arrow keys, focus returns to the trigger); under 834px it becomes a full-screen accordion menu with page scroll locked. Pages use the full width up to 1360px.
- Account console (`/realms/{realm}/account`): the seven pages sit inline in the same kind of bar, with a CSS-only hamburger on phones. It works without JavaScript and the CSP is unchanged.

### Added (cloud federation)

- Workload identities gain three optional, default-off fields so a Haven token can be trusted by AWS, GCP or Azure: `audiences` (allow-list for the `audience`/`resource` request parameter; the granted value becomes `aud`), `omitAzp` (leave `azp` out, which AWS reads as the audience) and `subjectTemplate` (the `sub`, from `{client_id}` and `{realm}` plus safe static text). Postgres migration `0029_workload_cloud_federation.sql`. `haven-idp` logs a startup warning when `HAVEN_IDP_BASE_URL` cannot work as a public HTTPS cloud issuer. Signing stays ES256 only. Docs: [cloud-federation.md](docs/cloud-federation.md) (cloud-side snippets are unreviewed examples; nothing was run against a real cloud account)

### Changed (client presets)

- `haven-idp client create --product kairon` now also registers `<base>/` as a redirect URI (as the `kryton` preset does), next to `<base>/api/v1/auth/oidc/callback`. Opt-in RP-initiated logout in Kairon (`KAIRON_UI_OIDC_IDP_LOGOUT`, zyvorai/zyvor-kairon#528, not in a released Kairon yet) can then land on the home page after sign-out, because Haven requires `post_logout_redirect_uri` to equal a registered redirect URI. Existing clients get it with `client create --update`. Docs: [integrations/kairon.md](docs/integrations/kairon.md#sign-out)

### Added (sign-in page, progressive enhancement)

- The hosted sign-in page gets a "Show" password toggle (`aria-pressed`, `aria-controls`) and a polite Caps Lock hint (`aria-live`), from one small static inline script (about 1 KB). Both are optional: without JavaScript the page is the same complete password form (the toggle stays hidden, the hint stays empty). Passkey autofill (`autocomplete="username webauthn"`, conditional mediation) was already there and is unchanged.
- Content-Security-Policy: the sign-in page now sends `script-src 'nonce-<n>'` in every case, where it used to do so only when passkeys were enabled. The nonce is from `crypto/rand`, fresh per response, and the page is `no-store`. No `unsafe-inline`, no external script, no `connect-src`. Every other page keeps no `script-src` (scripts blocked by `default-src 'none'`). Translated (de, hi). A "remember username" feature was left out on purpose (it would need browser storage). Docs: [passkeys.md](docs/passkeys.md#sign-in-page-script)

### Changed (security): console admin gate is closed by default

**UPGRADE NOTE (breaking default).** Until now, when `HAVEN_OIDC_ADMIN_GROUPS` and `HAVEN_OIDC_ADMIN_ROLES` were both unset, **every user of the console's realm** became a console administrator through "Sign in with Haven". The gate now defaults to **closed**: with neither set, haven-console refuses single sign-on sign-in with a message that points at the setup documentation (`/login?sso_error=admin_not_configured`; the identity server is not even contacted), and logs a `WARN` at startup. Password sign-in (`HAVEN_CONSOLE_USER`) is unchanged.

- **Before upgrading**, set `HAVEN_OIDC_ADMIN_GROUPS` (or `HAVEN_OIDC_ADMIN_ROLES`) to a group or role of the console's realm, or with the Helm chart `console.sso.adminGroups` / `console.sso.adminRoles`.
- **Local development**: `HAVEN_CONSOLE_ALLOW_ANY_USER=true` restores the old behaviour when no group or role is set; it never widens a configured group or role, and the console logs a loud `WARN` at startup. The `haven-idp dev` banner now prints it in its console command; chart value `console.sso.allowAnyUser`; the lab manifest `deploy/k8s/ui/deployment.yaml` sets it because it also enables the demo login.
- Helm `NOTES.txt` says when the gate is closed or open. Docs: [console.md](docs/console.md#who-may-sign-in), [install-helm.md](docs/install-helm.md).

### Added (graphics)

- Nine diagrams in `docs/assets/diagrams/` (architecture, authorization code with PKCE, device flow, passkey sign-in, agent token exchange with the `act` claim, claim mapper, integrations map with proof levels, session and logout, deployment topologies), light and dark, referenced from the README and the relevant docs pages. A 45-icon, 24px stroke icon set (`docs/assets/icons/`), a README hero banner, feature grid and "how it works" strip, 1200x630 social cards and square avatars (`docs/assets/marketing/`), and a gallery page (`docs/graphics.md`).
- Hosted pages: scene illustrations for sign-in, consent, two-step setup, passkeys, device and out-of-band approval, signed out, and the error pages (invalid client, expired link or session, too many attempts, generic), empty states in the account console (no devices, applications, agents, passkeys) and a security checkup with a score ring on the account overview. Inline SVG and the page stylesheet only; the page policy is unchanged.
- Console: icon set (`Glyph`), severity marks with a distinct shape per level on Guard findings, entity icons in realm tabs and tables, illustrated empty states for users, roles, identity providers and events, a health trend and per-check tick strips on the Deck, and a new 404 page.

### Added (brand and UI)

- Haven now has its own logomark and wordmark (shield with keyhole), a small brand kit in `docs/assets/brand/` (mark, mono mark, wordmark light and dark, favicon, social card), used by the README, the docs site, the playground, the console and the hosted pages.
- Every hosted page ends with a small "Secured by Haven" line (translated: de, hi); the account pages show the Haven mark. The pages' Content-Security-Policy is unchanged.
- Account overview: a "Finish setting up" card that points to adding a passkey and turning on two-step verification.

### Added (per-client logo)

- A client (application) can have its own **logo**, shown on the hosted sign-in, consent, device approval and sign-out pages instead of the generated initial tile. It is an uploaded image (PNG, JPEG, WebP or sanitised SVG, at most 64 KB, recognised by its magic bytes; SVG rebuilt from a closed vocabulary with no script, handler, style, image or external reference) that Haven stores and serves from `GET /realms/{realm}/clients/{clientId}/logo` with `nosniff`, a strict per-response CSP, a content-hash `ETag` and a one-year cache. The browser never loads an image from another site; the pages' policy gains `img-src 'self'` only on a page that shows a logo. Admin API `logo` (data URI, write) and `logoUri` (read), migration `0028_client_logo.sql`, `OIDCClient.spec.logo`, `haven-idp client create --logo-file PATH|--no-logo`, a logo field with live preview in the console client form. A dynamic registration `logo_uri` is still stored as metadata only: it is not fetched or shown. `haven-idp client create --product kryton|kairon|veyron|fluxvm` sets a built-in product logo on creation (and with `--update` when the client has none). Docs: [branding-and-i18n.md](docs/branding-and-i18n.md#per-client-logo)

### Fixed (end-to-end test findings)

- The "Use it from the Haven console" command printed by `haven-idp dev` now includes `HAVEN_BOOTSTRAP_REALM=<realm>`; without it "Sign in with Haven" failed with "OIDC client setup failed: identity backend returned 404" because the console looks in `platform`. That error now says the realm may not exist and names `HAVEN_BOOTSTRAP_REALM`; docs/console.md shows the dev command
- The `haven-console` OIDC client gets the Haven shield mark as its logo when the console creates it, and when it updates an existing console client that has none (an existing logo is never replaced), so Haven's sign-in shows the mark instead of an "H" tile
- The account sign-in page is headed "Your Haven account" (de: "Ihr Haven-Konto", hi: "आपका Haven खाता") instead of "Sign in to Haven account", which wrapped onto two lines; page headings use `text-wrap: balance` and a long one is set slightly smaller (checked at 320, 400 px and desktop)
- `haven-idp init --dir <missing>` creates the directory (mode 0700) instead of failing; `haven-idp --help` and `-h` print the usage and exit 0
- `go test ./...` works on a fresh clone: `cmd/haven-console/dist/.gitkeep` is tracked so `//go:embed all:dist` compiles without a UI build (`make ui-build` keeps it; `make test` runs `./...`); haven-console logs a warning when no UI is embedded
- PostgreSQL start: `migrating schema: N pending`, one line per applied migration and `migrations done in Xs` are logged (the port opens only after them on a first start)
- MCP `security_posture`: when no application realm was assessed (a dev stack has only the admin realm) it reports `grade: "n/a"`, `score: null` and a `note` instead of 100 / A
- A client created through the Admin API without `"enabled": true` is disabled; the log now says so (`client created disabled`, `oidc: authorize refused ... client is disabled`) while the user still sees only "Invalid client."
- The consent page names its account link relative to the host the user is browsing, not the issuer host

### Documentation

- claim-mapping: the example sets `"enabled": true`; `haven-idp client create` exists; new troubleshooting entries for "Invalid client." and the silent first-start migrations
- agents.md: how to create the `haven-admin` role and give it to the agent owner (verified against `haven-idp dev`)
- README, getting-started and quick-start: installing Go 1.27.1+ on Ubuntu 24.04 (apt's Go is too old)

### Added

- `haven-idp client create --product fluxvm --user-login [--redirect-uri URI]`: also enables the authorization code flow and the `fluxvm_role` claim mapping so a user can get an ID token for FluxVM Studio's token page; `--product veyron` now registers a `veyron_group` claim mapping (groups `veyron-admins` and `editors`) and prints `VEYRON_OIDC_ROLE_CLAIM=veyron_group` (`--role-claim=false` skips it); `--update` adds missing mappings to an existing client
- Redesigned sign-in for all hosted pages and the console: "Sign in to {product}" header, passkey first with password fallback, light/dark, 320 px, accessible errors, per-address login limit, lock-out hint; the account console now redirects to sign-in instead of a dead end ([docs/ux-login-gaps.md](docs/ux-login-gaps.md))
- Console SSO: `HAVEN_OIDC_ADMIN_GROUPS`/`ROLES` gate, `HAVEN_OIDC_SSO_ONLY`, `HAVEN_OIDC_PROVIDER_NAME`, `HAVEN_LOGIN_NOTICE`, `HAVEN_OIDC_IDP_LOGOUT`, token handed over in the URL fragment, friendly `sso_error` codes, password-login guard and audit log
- `haven-idp client create|products`: register Kryton, Kairon, Veyron, FluxVM or any app as an OIDC client ([docs/integrations](docs/integrations/README.md))
- Claim mapping: a client can declare up to 20 rules that turn a user's groups or roles into a custom string claim in its ID token and userinfo (for example group `fluxvm-admins` to `fluxvm_role=admin`, default `viewer`), so a product such as FluxVM Studio can read a role from Haven. Declarative only (exact or prefix match, fixed value, priority, per-claim default), reserved claims refused, never in an access token, emitted only with the `profile` scope. Admin API `claimMappings`/`claimDefaults`, `OIDCClient` spec, config as code, a dedicated audit event, and Guard rule HAVEN031 for an administrative value from a broad group (docs/claim-mapping.md)
- `haven mcp serve`: a Model Context Protocol server so AI agents can administer Haven (docs/mcp.md, docs/agents.md, docs/llms.txt, server.json). Stdio and Streamable HTTP (protocol 2025-06-18, negotiates down), standard library only, no new dependency. 40 snake_case tools with read-only, destructive and idempotent annotations: realms, clients, users, groups, roles, sessions, consent grants, federation IdPs, signing keys, audit events, Guard posture and `haven-audit` findings, Time Machine recovery points and drift diff, Access Review, credential inventory, time-boxed grants, agent identities. Read-only by default; writes need `--allow-write` and a reason that lands in the audit log, deletes and restores need `--allow-destructive` and the exact name as `confirm`; restore only into a new realm. Clients it creates are secure by default (PKCE S256, exact https redirect URIs, no wildcards) and marked `created-by=mcp`; new client secrets are written to a 0600 file, never returned. Caps, rate limit, allow-list and redaction of secrets, tokens, hashes and private keys. Credentials only from the environment or files. Resources, prompts, a Helm option (off by default, `Dockerfile.mcp`), client configs for Claude Code, Claude Desktop and Cursor, and `scripts/e2e-mcp.py`
- Admin API: an agent identity's access token (RFC 8693 `act` claim, audience `<public URL>/admin/v1`, scope `haven:admin:read` or `haven:admin:write`) is accepted when the agent is enabled and its owner is an enabled `haven-admin`; the audit actor is `agent:<client id>`. Static admin keys are no longer the only way for automation to call it
- Admin API: an optional `X-Haven-Reason` (10 to 300 characters) and `X-Haven-Via` header on a write are recorded in the audit event detail (`... | via=mcp by=agent:... reason=...`)
- `haven-idp`, Haven's own OpenID Connect identity server, as the only identity engine, with its container image (`ghcr.io/zyvorai/haven-idp`, first published with 0.2.0), the `haven` CLI and the `OIDCClient` resource
- Haven Guard: deterministic OIDC/Keycloak security posture scoring and drift detection, a live `/api/v1/security/posture` + SARIF API, an offline `haven-audit` CI CLI, and a console Guard page
- Time Machine: immutable per-realm recovery points with drift diff (clients, users, roles, groups, IdPs, access bindings) and safe restore into a new realm
- Credential Center: confidential-client secret inventory, rotation with overlap detection, and explicit retirement, never exposing the previous secret
- Federation Hub: guided onboarding templates for Microsoft Entra ID, Google Workspace, GitHub, generic OIDC, and SAML 2.0, with secret/certificate redaction on every response
- Haven Guard realm hardening rules HAVEN014-023 (TLS requirement, password policy, token and session lifetimes including SSO max and offline idle, user and admin events, refresh-token rotation); settings a source omits produce no finding and the baseline fingerprint is unchanged
- Policy as code: `haven-audit --policy` evaluates declarative organisation rules (JSON, RE2 patterns, size caps, credential-bearing paths rejected) and merges them into text, JSON and SARIF output
- Access Review: privileged/stale account report, break-glass coverage check and recertification campaigns (`/api/v1/access-review`, `haven-audit access-review`, console page); decisions are recorded, Keycloak is never changed
- `haven-audit --waivers`: accepted-risk waivers with mandatory reason, approver and expiry; expired waivers reopen their finding and unused waivers are reported
- `haven-audit --known` / `--write-known`: gate CI on findings that are new since a saved baseline
- Haven Guard rules HAVEN024-030: login events kept forever, refresh-token reuse, loose brute-force lockout, offline sessions without a maximum lifespan, Full Scope Allowed, `offline_access` as a default scope, per-client access token lifespan above one hour (settings a source omits produce no finding; fingerprints unchanged)
- `haven-audit --format markdown` (PR comment / job summary) and `--format junit` (CI test reports, waived findings as skipped cases)
- `haven-audit rules` and `haven-audit explain RULE`: built-in rule catalog and per-rule remediation, with a test that keeps the docs table in sync
- `haven-audit diff --ignore GLOB` and `--format markdown`
- `haven-audit diff`: secret-redacting, field-level comparison of two realm exports for GitOps review
- docs/RESEARCH.md: identity-platform research and ranked ideas
- Optional persistent console volume (`console.persistence`) for durable Time Machine history, restricted to `console.replicas=1`
- CI now runs gofmt, golangci-lint, govulncheck and gosec, and tests with `-race`

### Changed

- Docs: integration pages updated to the end-to-end results: Veyron works with Veyron main (ES256, zyvorai/veyron PR #319; not in the 0.7.0 image), FluxVM verified (an ID token gives the role, access tokens are read-only, Studio takes a pasted token), Kairon has no RP-initiated logout yet
- Console usability pass: an expired session now returns to the sign-in page with a notice and, after signing in, back to the exact page and query you were on; API and network failures show readable messages with a retry instead of raw JSON/HTML; dialogs (create realm, set password, client secret, confirmations) are real modals with focus trap, Escape, focus return, inline validation and disabled-while-submitting; irreversible actions (delete realm, remove identity provider) need the name typed, and secret rotation/retirement and closing an access-review campaign now ask first; tables sort, filter and page and show a next-step empty state; IDs and secrets have copy buttons; times show relative with the exact time on hover; toasts confirm actions; skip link, focus-to-content and page titles on navigation; form validation for realm names, redirect URIs, emails, passwords and server URLs. Adds vitest unit tests
- Go 1.27.1, controller-runtime v0.25.2, current golang.org/x, Prometheus, zap and OpenAPI modules (Kubernetes libraries stay on v0.37.1, the latest stable)
- PostgreSQL image 16.15
- Images: golang 1.27.1-alpine, node 24 LTS, nginx 1.30.5-alpine, distroless static-debian13, all pinned by digest
- Release workflow: Helm v4.3.0, setup-buildx-action v4, action-gh-release v3; UI on Vite 8.3.2
- Dependencies refreshed (`go get -u`): controller-runtime v0.25.3, client-go/api/apimachinery v0.37.2, prometheus client_golang v1.25.0, golang.org/x; UI on react-router-dom 7.18.6 and @vitejs/plugin-react 6.3.0
- Operators: CloudNativePG 1.30.2, cert-manager v1.21.3; docs build runs on Python 3.14
- Version 0.2.0 everywhere, kept in step by `hack/check-versions.sh` in CI (source of truth: `HAVEN_VERSION` in `versions.env`); chart image tags default to `appVersion`
- Release workflow: refuses a tag that does not match the tree, an undated changelog or an already published chart; publishes nothing on a manual run unless asked; creates the GitHub release only once images and chart can be pulled anonymously
- `make dev` builds `haven-idp` from the clone and loads it into kind, k3d, k3s or minikube instead of expecting a published image

### Removed

- **Breaking:** the Keycloak engine. `IdentityPlane` loses `spec.engine`, `spec.keycloak`, `status.keycloak`, `status.endpoints.keycloak|account|admin` and the `ProvisioningKeycloak` phase; the controller no longer renders or watches Keycloak CRs or `KeycloakRealmImport`, and its RBAC for `k8s.keycloak.org` is gone. The unreconciled `RealmBundle` CRD is removed. Existing planes only need the stale fields dropped (the API server prunes them once the new CRD is applied); see "Upgrading" in docs/architecture.md
- **Breaking:** the Keycloak Admin REST backend of the console (`internal/keycloak`, `KEYCLOAK_URL`, `KEYCLOAK_ADMIN_USER`, `KEYCLOAK_ADMIN_PASSWORD`; `HAVEN_IDP_BACKEND` accepts only `native`) and the Helm value `identity.backend`
- **Breaking:** console API routes `/api/v1/keycloak/{status,config,connect,admin-password}` are now `/api/v1/identity-server/{status,config,connect,admin-password}`, the payload field `keycloakUrl` is `identityServerUrl` and the error body field `keycloak` is `identityServer`; the console UI and API must be upgraded together
- **Breaking:** the plane condition `KeycloakReady` is now `IdentityProviderReady` in the console's plane status (the controller already emitted that name for `haven-idp` planes)
- Kept on purpose: `haven-idp import-keycloak`, legacy Keycloak password-hash verification for imported users, and the ability of Haven Guard / `haven-audit` to read a realm export JSON file

### Held back

- `k8s.io/kube-openapi` stays at the 20260721 pseudo-version: the 20261104 revision moves to `structured-merge-diff/v7`, which apimachinery v0.37.2 (still on v6) cannot compile against
- PostgreSQL stays on 16.15 (the newest 16.x CloudNativePG image tag); a major bump needs a `pg_upgrade` or dump/restore migration Haven does not provide
- The `go` directive and the golang/node image digests stay at 1.27.1 / 24.21.0 (digest-pinned); a bump needs new digests
- Unverified action pins left as is: golangci/golangci-lint-action v9, golang/govulncheck-action v1, softprops/action-gh-release v3

### Fixed

- `haven-idp client create` wrote the client secret file with a trailing newline, which made kairon-ui fail with `invalid_client`; the file now holds exactly the secret (still 0600, create-only), so `kubectl create secret --from-file` works as is
- Image licence labels said `LicenseRef-Zyvor-Production-1.0`; they now match `LICENSE` (`LicenseRef-Zyvor-Production-2.0`), including on locally built images
- Chart metadata and documentation pointed at `zyvorai.github.io/haven/`, which does not exist
- `make dev` and the dev overlay referred to an image that cannot be pulled
- haven-console: the unauthenticated `/readyz` caches its result (3 s, up and down alike) and shares one identity-backend call between concurrent requests, so it can no longer be used to drive one backend `Status` call per request; error strings are unchanged
- haven-console: every response carries a Content-Security-Policy (self-only, no inline script), `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy` and `Permissions-Policy`, plus HSTS when the request is HTTPS (directly or via `X-Forwarded-Proto: https`)
- haven-console API: an identity-backend 404 or 501 is relayed as 404 or 501 with a clear message instead of 502 (5xx stays 502); unknown `/api/` paths answer a JSON 404
- haven-console: unauthenticated `/healthz` and `/readyz`; non-GET/HEAD requests to the SPA are 405 and a missing file (for example `/config.json`) is 404 instead of the HTML shell
- haven-console startup no longer fails to register its client with `invalid redirect URI` / `invalid web origin`: it sent wildcard redirect URIs and Keycloak's `+` web origin, which haven-idp rejects; it now sends exact callback URIs and origins
- Console accessibility: WCAG AA colour contrast on the accent, success and muted text colours, `<main>` and banner landmarks on every page, heading order, labelled action columns, and a real 404 page
- CI: gosec v2.29.0 could not read Go 1.27 export data ("export data version 5") and failed every run; pinned to v2.30.0

- Console API request bodies are capped at 4 MiB (handlers decoded JSON straight from the request body without a limit)
- Time Machine and Access Review capture return an error instead of dereferencing a nil client when Keycloak is not connected
- `haven-audit` caps input files and stdin at 64 MiB

### Security

- Each new IdentityPlane gets a random database password instead of the fixed `change-me-dev-only`; existing planes keep their stored password
- OIDC PKCE cookies are always cleared with HttpOnly and SameSite attributes

## 0.1.1 – 0.1.4 — 2026-11-20

Images (`haven-console`, `haven-controller`) and the Helm chart were published to GHCR as `0.1.1` to `0.1.4`. No changelog entries were written for them, and the repository has no Git tag or GitHub release for them today. They are builds of the earlier Keycloak-based Haven and do not match the current code or documentation; no `haven-idp` image was published. Their licence metadata is that of the time of publication (the `0.1.1` chart is annotated `Apache-2.0`, the `0.1.4` chart and images `LicenseRef-Zyvor-Production-1.0`).

## [0.1.0] — 2026-09-04

### Added

- Initial Haven identity plane: compose overlays, console, controller scaffolding, Helm chart, and documentation
- Full Apache License 2.0 `LICENSE` and `NOTICE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, DCO (the licence has changed since; see `LICENSE`)
- GitHub Actions CI and Dependabot
- Multi-arch `haven-console` and `haven-controller` images and a Helm chart, pushed to GHCR by the release workflow

The `0.1.0` images and chart are no longer on GHCR, and there is no `v0.1.0` tag or GitHub release.

[Unreleased]: https://github.com/zyvorai/zyvor-haven/compare/v0.2.3...main
[0.2.3]: https://github.com/zyvorai/zyvor-haven/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/zyvorai/zyvor-haven/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/zyvorai/zyvor-haven/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/zyvorai/zyvor-haven/releases/tag/v0.2.0
