# Haven as single sign-on for Zyvor products

Which Zyvor products can sign people in through Haven (`haven-idp`) over OpenID Connect, with the exact settings each reads. Verified by reading each product's source and docs (FluxVM at `494443a`, Veyron at `bfe2f56` v0.8.0 in development, Kairon at `1a74a10` v0.10.14, all 2026-12-20/21); anything not found in their code is marked as not supported. Per-product registration commands and Haven-side detail are in [integrations/](integrations/README.md). How far each was actually run is in [proof-levels.md](proof-levels.md#zyvor-product-integrations).

| Product | OIDC login for people | Where |
|---|---|---|
| Veyron | Yes (console "Sign in with SSO", API bearer tokens) | `VEYRON_OIDC_*` |
| Kairon | Yes (kairon-ui "Sign in with SSO") | `KAIRON_UI_OIDC_*` / Helm `ui.oidc.*` |
| FluxVM fleet console (`fluxvm-agent central`) | Yes in code | `--oidc-*` flags / `FLUXVM_OIDC_*` |
| FluxVM Studio (the node console) | **No.** No sign-in page | Bearer JWTs only on the API |

## Facts about Haven all three rely on

- Issuer: `https://HAVEN/realms/REALM`, discovery at `/.well-known/openid-configuration`.
- Haven signs **ES256 only**. A product must verify ES256 (Veyron since 0.7.1; 0.7.0 and older refuse Haven's tokens).
- Redirect URIs are exact; no wildcards.
- `groups` appears in the ID token only for clients listed in `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=realm/client[,...]` and when the `groups` scope is requested. Otherwise use a claim mapping ([claim-mapping.md](claim-mapping.md)), which is released with the `profile` scope.
- Register the client with `haven-idp client create --product veyron|kairon|fluxvm ...`; it prints the values below. The secret file has no trailing newline.

## Veyron: supported

Register: `haven-idp client create --product veyron --base-url https://veyron.example.com --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./veyron.secret`. The redirect URI to register is `https://veyron.example.com/api/v1/auth/sso/callback`.

Settings on the Veyron API (names from Veyron's `docs/sso.md` and `docs/identity.md`):

```
VEYRON_OIDC_ISSUER=https://haven.example.com/realms/platform
VEYRON_OIDC_CLIENT_ID=veyron
VEYRON_OIDC_CLIENT_SECRET=<contents of veyron.secret>
VEYRON_OIDC_REDIRECT_URIS=https://veyron.example.com/api/v1/auth/sso/callback
VEYRON_OIDC_PROVIDER_NAME=Haven
VEYRON_OIDC_ROLE_CLAIM=veyron_group
```

- Discovery supplies the authorization, token and JWKS URLs; `VEYRON_OIDC_AUTHORIZATION_URL`, `VEYRON_OIDC_TOKEN_URL`, `VEYRON_OIDC_JWKS_URL` are only for when discovery is unreachable from the pod.
- `VEYRON_OIDC_AUDIENCE` (optional) applies only to the API bearer-token check; sign-in always requires the client id in `aud`. `VEYRON_API_KEY` must be set for bearer tokens.
- Roles: Veyron reads `VEYRON_OIDC_ROLE_CLAIM` (default `groups`) from the ID token. Without a role claim everyone is read-only (or denied with `VEYRON_OIDC_DEFAULT_ROLE=deny`). The `--product veyron` preset registers a claim mapping that emits `veyron_group`. Alternatively set `VEYRON_OIDC_SCOPES="openid profile email groups"` and list the client in `HAVEN_IDP_GROUPS_CLAIM_CLIENTS`; Veyron's docs say that route was not run end to end.
- Group-to-role names: `VEYRON_OIDC_GROUP_ADMIN`, `VEYRON_OIDC_GROUP_WRITE`, `VEYRON_OIDC_GROUP_READONLY`; per-namespace roles with `VEYRON_OIDC_ROLE_MAP`.
- Helm: `oidc.*` values or `oidc.existingSecret` (Veyron chart). `VEYRON_OIDC_AUDIENCE` and `_USERINFO_URL` are not carried by the chart values; put them in your own Secret.

## Kairon: supported

Register: `haven-idp client create --product kairon --base-url https://kairon.example.com ...` (client `kairon-ui`, redirect URIs `<base>/api/v1/auth/oidc/callback` and `<base>/`). Run Haven with `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=platform/kairon-ui` if you use groups.

kairon-ui environment (from `cmd/kairon-ui/main.go`; Helm equivalents under `ui.oidc.*`):

```
KAIRON_UI_OIDC_ISSUER_URL=https://haven.example.com/realms/platform
KAIRON_UI_OIDC_CLIENT_ID=kairon-ui
KAIRON_UI_OIDC_CLIENT_SECRET=<contents of kairon-ui.secret>   # optional for a public client
KAIRON_UI_OIDC_REDIRECT_URL=https://kairon.example.com/api/v1/auth/oidc/callback
KAIRON_UI_SESSION_SECRET=<random>                               # required once OIDC is on
KAIRON_UI_OIDC_SCOPES=openid,profile,email,groups
KAIRON_UI_OIDC_GROUPS_CLAIM=groups
KAIRON_UI_OIDC_ADMIN_GROUPS=kairon-admins
```

- Issuer, client id and redirect URL must be set together; kairon-ui refuses to start otherwise, and also if discovery fails.
- The session is named after the `email` claim (`KAIRON_UI_OIDC_USERNAME_CLAIM`, default `email`), so every user needs an email in Haven.
- Without `KAIRON_UI_OIDC_ADMIN_GROUPS` an SSO user is a normal, non-admin operator. `KAIRON_UI_OIDC_NAMESPACE_GROUPS` maps groups to namespaces when namespace scoping is on.
- Sign-out: `KAIRON_UI_OIDC_IDP_LOGOUT=true` ends the Haven session too; `KAIRON_UI_OIDC_POST_LOGOUT_REDIRECT_URL` must be a registered redirect URI.

## FluxVM

### Studio (node console): no OIDC login

Studio has no sign-in of its own. The FluxVM API accepts bearer JWTs, and Studio's token page forwards a pasted token. This is token validation, not single sign-on. In `config.toml`:

```toml
[auth]
oidc_issuer   = "https://haven.example.com/realms/platform"
oidc_audience = "fluxvm"
```

The role comes from the claim `fluxvm_role` (or `role`), values `admin` or `read-only` (default `read-only`). Haven puts claim-mapped claims in the ID token only, so an access token is always read-only. Register with `--product fluxvm --user-login` for the mapping. Details: [integrations/fluxvm.md](integrations/fluxvm.md).

### Fleet console (`fluxvm-agent central`): OIDC login in code

FluxVM's changelog describes "console sign-in with SSO" for the fleet console: authorization code with PKCE, ID token verified against the provider's JWKS (ES256 among the algorithms), members with roles per tenant. Flags and environment variables (from the agent's source):

```
--oidc-issuer   (FLUXVM_OIDC_ISSUER)
--oidc-client-id (FLUXVM_OIDC_CLIENT_ID)
--oidc-client-secret-file (FLUXVM_OIDC_CLIENT_SECRET_FILE)
--oidc-provider-name (FLUXVM_OIDC_PROVIDER_NAME)
--public-url    (FLUXVM_PUBLIC_URL)
--sso-operator  (FLUXVM_SSO_OPERATORS)
```

`--oidc-issuer` cannot be combined with `--no-auth`. People signing in need an email that was added as a member (or listed with `--sso-operator`); an unknown email is refused. **Not verified with Haven**: the Haven integration docs and tests cover Studio's bearer path only. The callback redirect URI to register was not checked here; read it from FluxVM's fleet SSO docs before registering the client.
