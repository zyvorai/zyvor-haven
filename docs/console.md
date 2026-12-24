---
hero:
  eyebrow: CONSOLE
  title: Haven console
---

The Haven console is a Go API (`haven-console`) with an embedded React UI. It operates `haven-idp` through its Admin API (`HAVEN_IDP_BACKEND=native`) and shows live IdentityPlane health from `haven-controller`.

---

## Routes

| Route | Purpose |
|---|---|
| `/` | Product landing |
| `/login` | Axiom-style sign-in (OIDC / local / lab demo) |
| `/deck` | Command Deck — plane health cards + reconcile timeline |
| `/planes` | Fleet list of IdentityPlane instances |
| `/atlas` | Topology: Console → Ingress → haven-idp → Postgres |
| `/realms` | Realm Studio — tenants, users, clients, IdPs, events |
| `/clients` | Cross-realm OIDC clients |
| `/security` | Haven Guard: posture score and findings for the connected realms |
| `/federation` | Federation Hub: upstream identity providers |
| `/credentials` | Credential Center: confidential-client secret inventory and rotation |
| `/time-machine` | Time Machine: recovery points, drift diff and undo |
| `/backups` | Backups: CNPG database backup status + Time Machine recovery points |
| `/deploy` | Deploy wizard (intent / profile) |
| `/access-review` | Access Review: privileged and stale accounts, break-glass check, recertification campaigns ([details](access-review.md)) |
| `/settings` | Identity-server connection, theme, password changes |

Console routes (except `/` and `/login`) require a Bearer session. Unauthenticated API calls return `401`.

### HTTP behaviour

- **Health.** `GET /healthz` always answers `200 {"status":"ok"}`. `GET /readyz` answers `200 {"status":"ready"}` when the console can reach the identity backend, otherwise `503` (3 s timeout). Both are unauthenticated and sit outside `/api`; the API also has `GET /api/v1/health`.
- **Security headers** on every response: a `Content-Security-Policy` that allows only the console's own assets and `/api` (no framing, no objects), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin` and a restrictive `Permissions-Policy`. `Strict-Transport-Security` is added only when the request arrived over TLS, directly or with `X-Forwarded-Proto: https` from your proxy.
- **Errors from the identity backend.** A `404` or `501` from `haven-idp` is relayed as `404` ("not found in the identity backend") or `501` ("not supported by the identity backend"). Transport failures and other upstream errors stay `502`, because the console itself is healthy. An unknown path under `/api/` returns a JSON `404`, never the web app.
- **Web app routing.** Extension-less `GET`/`HEAD` paths fall back to `index.html` (client routes); other methods get `405`, and a missing file such as `/missing.js` gets `404`.

UX and information architecture: [ux.md](ux.md).

---

## Authentication

| Method | Credentials | Notes |
|---|---|---|
| OIDC (haven-idp) | `haven-console` public client + PKCE | Enabled when `HAVEN_OIDC_ISSUER` is set, or derived from the identity server URL plus `HAVEN_BOOTSTRAP_REALM` (default `platform`) as `<url>/realms/<realm>`. `HAVEN_OIDC_CLIENT_ID` overrides the client id |
| Lab demo | `demo` / `demo` | **Opt-in**: only when `HAVEN_LAB_LOGIN` is `1` / `true` / `yes` |
| Local console | `HAVEN_CONSOLE_USER` / `HAVEN_CONSOLE_PASSWORD` | Role `admin` |

Sessions live in memory (~12h). Sign out revokes the token.

At startup the console creates or updates the public `haven-console` client (PKCE S256, no direct access grants) in the bootstrap realm. Its redirect URIs are exact, never wildcards, because `haven-idp` rejects wildcards: `<console URL>/api/v1/auth/oidc/callback` for each public console base, plus `http://localhost:30742`, `http://localhost:8080`, `http://127.0.0.1:30742` and `http://127.0.0.1:8080` with the same path. Wildcard URIs left by older versions are dropped, and web origins are the matching exact origins.

**Set `HAVEN_CONSOLE_PUBLIC_URL`** (chart value `console.publicUrl`) to the address users open the console at. It is registered at start-up and used for every redirect. Signing in never registers an address taken from the request, because `Host` and `X-Forwarded-Host` are chosen by the caller. Without the setting, an address other than the localhost ones above must already be registered: an operator plane seeds its callback through `HAVEN_IDP_CONSOLE_REDIRECTS`, or a signed-in admin reconnects the identity server in Settings.

Earlier versions registered the request's host at sign-in. Check the `haven-console` client's redirect URIs and web origins and remove any you do not recognise: they are not removed automatically.

The console reaches the identity server with `HAVEN_IDP_BACKEND=native`, `HAVEN_IDP_URL`, `HAVEN_IDP_ADMIN_REALM`, `HAVEN_IDP_ADMIN_CLIENT_ID` (default `haven-admin`) and `HAVEN_IDP_ADMIN_CLIENT_SECRET` (or `HAVEN_IDP_ADMIN_CLIENT_SECRET_FILE`). The Helm chart wires these from the plane's `platform-idp` secret ([deploy-native.md](deploy-native.md#2-controller-and-console)).

The `haven-console` client is created with the Haven shield mark as its logo, so Haven's sign-in page shows it instead of an initial tile. A logo you set on the client yourself is never replaced.

To try the console against `haven-idp dev`, use the command its banner prints. `HAVEN_BOOTSTRAP_REALM` must name the realm the dev server runs (`demo` by default, or its `--realm`), otherwise "Sign in with Haven" fails with "OIDC client setup failed: identity backend returned 404":

```sh
HAVEN_IDP_BACKEND=native HAVEN_IDP_URL=http://127.0.0.1:8081 HAVEN_IDP_ADMIN_REALM=demo \
HAVEN_BOOTSTRAP_REALM=demo HAVEN_IDP_ADMIN_CLIENT_SECRET=<printed secret> \
HAVEN_CONSOLE_ALLOW_ANY_USER=true haven-console
```

The last variable is the [dev opt-in of the admin gate](#who-may-sign-in); the banner prints it for you.

### Who may sign in

!!! warning "Upgrade note: the admin gate is now closed by default"
    Before this change, with `HAVEN_OIDC_ADMIN_GROUPS` and `HAVEN_OIDC_ADMIN_ROLES` both unset, **every user of the console's realm** became a console administrator after "Sign in with Haven". Now, with neither set, single sign-on sign-in is **refused**.

Single sign-on is allowed only for members of a group or holders of a realm role you name:

| Setting | Meaning |
|---|---|
| `HAVEN_OIDC_ADMIN_GROUPS` | Groups (ID token `groups` claim) whose members may sign in. |
| `HAVEN_OIDC_ADMIN_ROLES` | Realm roles (access token `realm_access.roles`) whose holders may sign in. |
| `HAVEN_CONSOLE_ACCESS_FILE` | Path of a JSON file (`{"adminGroups": [...], "adminRoles": [...]}`, mode 0600, written atomically) that an administrator edits under Settings, "Who may sign in". Its groups and roles are added to the two variables above. It cannot enable `HAVEN_CONSOLE_ALLOW_ANY_USER`, and the console refuses a change that would remove the last group or role (409). A file that cannot be parsed is ignored, allow-any-user is switched off, and the card turns read-only. Unset: the card is read-only. Every change is logged as `access.update`. |
| `HAVEN_CONSOLE_ALLOW_ANY_USER=true` | **Local development only.** Lets every user of the realm in when neither of the above is set. It does not widen a configured group or role. It is honored **only when the identity server is a loopback host** (see below). The console logs a `WARN` line at startup while it is on. `haven-idp dev` prints it in its console command. |

**Loopback only.** The console ignores `HAVEN_CONSOLE_ALLOW_ANY_USER` unless the identity server URL (`HAVEN_IDP_URL`) and the OIDC issuer (`HAVEN_OIDC_ISSUER` if set, else `HAVEN_IDP_URL` plus `/realms/<realm>`) both have a loopback host: `localhost`, an address in `127.0.0.0/8`, or `::1`. Names are not resolved, so a DNS name that points at 127.0.0.1 does not count, and neither does a cluster service name such as `platform-idp.identity.svc`. Otherwise the console logs an `ERROR` line at startup saying the opt-in is ignored and why, and single sign-on sign-in stays refused (`admin_not_configured`) until you set `HAVEN_OIDC_ADMIN_GROUPS` or `HAVEN_OIDC_ADMIN_ROLES`. Behaviour against a loopback identity server (`haven-idp dev`) is unchanged.

With none of the three, "Sign in with Haven" returns to the sign-in page with: "Single sign-on is not set up for this console yet: no admin group or role is configured ...". The console logs a `WARN` at startup that says the same, and the audit log records `sso.failure` with `admin_not_configured`. The identity server is not contacted. Password sign-in (`HAVEN_CONSOLE_USER`) is not affected.

To fix an install: create a group or role in the console's realm (for example `haven-admins`), add the people who administer Haven, and set `HAVEN_OIDC_ADMIN_GROUPS=haven-admins` (add the console client to `HAVEN_IDP_GROUPS_CLAIM_CLIENTS` on the identity server so the token carries `groups`). With the Helm chart, set `console.sso.adminGroups` or `console.sso.adminRoles`.

### Single sign-on settings

| Variable | Effect |
|---|---|
| `HAVEN_OIDC_ADMIN_GROUPS` | Comma separated groups (ID token `groups`) allowed to sign in. Adds the `groups` scope. Add the console client to `HAVEN_IDP_GROUPS_CLAIM_CLIENTS` on the server. |
| `HAVEN_OIDC_ADMIN_ROLES` | Same with realm roles from the access token (`realm_access.roles`). If both are unset, sign-in is refused (see [Who may sign in](#who-may-sign-in)); `HAVEN_CONSOLE_ALLOW_ANY_USER=true` is the local-development opt-in. |
| `HAVEN_OIDC_SSO_ONLY` | Hide the password form (still reachable with `/login?method=password`). |
| `HAVEN_OIDC_PROVIDER_NAME` | Button label, default `Haven`. |
| `HAVEN_LOGIN_NOTICE` | Banner on the sign-in page. |
| `HAVEN_OIDC_IDP_LOGOUT` | Sign-out also ends the Haven session (RP-initiated logout; `post_logout_redirect_uri` is `<console>/login`, registered automatically). |
| `HAVEN_CONSOLE_PUBLIC_URL` | The console's public address. The only address sign-in registers as a redirect URI. |
| `HAVEN_TRUST_PROXY` | Read the client address from `X-Forwarded-For` (only behind a trusted proxy). Failed-login throttling and the audit log use it. |
| `HAVEN_LOGIN_USER_MAX` | Failed password sign-ins for one user name, from any address, within ten minutes before that name is paused for five (default `25`; `0` turns it off). It stops one account being guessed from many addresses, which the per-address limit cannot see. The cost: someone who knows an administrator's name can keep it paused by failing on purpose, so the ceiling is high on purpose. |
| `HAVEN_TRUST_PROXY_HOPS` | How many proxies you operate append to `X-Forwarded-For` in front of Haven (default `1`). The client is the entry that many places from the right; anything further left is client-supplied and ignored. Set `2` behind a CDN plus an ingress. |

The callback returns the session token in the URL fragment (`/login#haven_token=...`) and errors as `/login?sso_error=` with `denied`, `state`, `unavailable`, `exchange`, `token`, `no_access` or `admin_not_configured`; details are only logged. Password logins pause after 5 failures in 10 minutes (429 with `Retry-After`) and every sign-in event is logged with `audit=true`.

### Client address behind proxies

Failed-login throttling and the audit log count a client by its address. Behind a proxy that address comes from `X-Forwarded-For`, counted from the right. The console and the identity server each have their own pair of settings, and **they are not derived from each other**: the two can sit behind different chains, so a guess in either direction would be wrong for someone. Set both pairs.

| Proxies in front of the service | Console (`haven-console`) | Identity server (`haven-idp`) |
|---|---|---|
| None (direct connection) | leave both unset | leave both unset |
| One (a single ingress or gateway) | `HAVEN_TRUST_PROXY=1`, `HAVEN_TRUST_PROXY_HOPS=1` | `HAVEN_IDP_TRUST_PROXY=1`, `HAVEN_IDP_TRUST_PROXY_HOPS=1` |
| Two (CDN plus ingress) | `HAVEN_TRUST_PROXY=1`, `HAVEN_TRUST_PROXY_HOPS=2` | `HAVEN_IDP_TRUST_PROXY=1`, `HAVEN_IDP_TRUST_PROXY_HOPS=2` |

Notes:

- Hops default to `1`. That is right for one proxy; with two, every client appears to come from the CDN and shares one throttling bucket. A too-large value is safe (the connection address is used when the header is shorter), a too-small one is not.
- The console accepts `1`, `true`, `yes` or `on` for the trust switch; the identity server accepts only `1`.
- The Helm chart and the controller turn `HAVEN_IDP_TRUST_PROXY=1` on for the identity server; the hop count is yours to set.
- Both services log a `WARN` at start-up when trust is on and hops is unset (stating the default of 1), when hops is set but trust is off (ignored), when hops is not a positive integer, or when only the other service's variable is present in the environment. Setting hops to `1` explicitly silences the first warning. A longer `X-Forwarded-For` chain cannot be used to detect a wrong value, because everything left of your proxies is client-supplied.

### Keeping sessions across restarts

By default console sessions live in memory (12 hours), so restarting `haven-console` signs everyone out. To keep them:

| Variable | Meaning |
|---|---|
| `HAVEN_CONSOLE_SESSION_FILE` | Path of the session file. Unset (the default) keeps sessions in memory only. |
| `HAVEN_CONSOLE_SESSION_KEY` | Secret the file is encrypted with (AES-256-GCM, key derived from it). Required: with the file set and no key the console logs a `WARN` and stays in memory. Use a long random value; it is separate from the console password so changing the password does not sign people out. |

The file is written with mode `0600` by temp file and rename, on every sign-in, sign-out and SSO token update. Sessions are indexed by a hash of their token, so bearer tokens are never on disk, and the SSO ID token kept for sign-out is only inside the encrypted file. Expired sessions are dropped on load. A file that is missing, unreadable, tampered with or encrypted with another key is ignored: the console starts with no sessions and logs a `WARN` naming the file and the reason, never its content. Changing the key therefore signs everyone out. The directory must be writable and persistent (a mounted volume, not a container's scratch space), and a single console process should own the file.

### Change passwords (UI)

| Target | Where |
|---|---|
| Console sign-in | Settings → Passwords → Change console password |
| Realm user | Realm Studio → Users → Set password (optional temporary flag) |

Lab `demo` cannot change its own password. Persist console password changes in `HAVEN_CONSOLE_*` (or its secret) before a pod restart.

---

## Lab remote deploy

`./scripts/deploy-remote.sh <host> <user>` deploys the console to a lab k3s host on NodePort `30742`. It predates `haven-idp` and has not been verified against a haven-idp plane: see [lab-host.md](lab-host.md).

---

## Local UI development

```bash
make ui-install
make ui-dev          # Vite → http://localhost:5173
go run ./cmd/haven-console
```

API is under `/api/v1`. The Vite proxy (when configured) forwards to the local Go server.

---

## External plane mode

When the CloudNativePG CRDs are absent, the controller reports `phase: ProvisioningDatabase` with a `DatabaseReady=False` / `CNPGMissing` condition for a plane: the identity server needs CNPG. The console can still be pointed at any reachable `haven-idp` through `HAVEN_IDP_URL`.

---

### Health probes on the Deck

With an external identity server the console cannot read Postgres or the certificate from a controller, so those two cards used to say "Not checked". Two bounded probes now fill them in where Haven can do so honestly:

- **Postgres**: set `HAVEN_CONSOLE_DB_ADDR` to `host:port` (or a `postgres://` URL; only the host and port are used, the credentials, database name and query are discarded and never logged or shown). The console opens a TCP connection and closes it. "reachable" means the server accepts connections; it does not mean queries work. Unset, the card stays "Not checked".
- **Certificate**: when `HAVEN_IDP_URL` is `https://`, the console reads the expiry of the certificate the server presents and shows the days remaining. Under 14 days, or expired, the card needs attention. The chain is not verified by this probe (it reports expiry only). A plain `http://` URL stays "Not checked".

Each probe has a 3 second timeout, runs in the background and is cached for 10 seconds, so the Deck request never waits on it. The first request after start shows "Not checked" until the first probe finishes.

## Related docs

- [Tutorials](tutorials.md) — realm, client, password recipes
- [Runbook → Path D](runbook.md#path-d)
- [CLI](cli.md) — Makefile and deploy script
