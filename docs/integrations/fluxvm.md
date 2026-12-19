# FluxVM Studio

**Works.** Verified against FluxVM 0.4.36 with Haven main: Haven's ES256 tokens are accepted, and an ID token carrying `fluxvm_role=admin` gives an admin session.

FluxVM validates bearer JWTs; it does not run a browser login. Studio has no OIDC login either: its token page (`/console/#/token`) forwards whatever token you paste as `Authorization: Bearer`.

## Register

Service callers (client credentials), read-only:

```bash
haven-idp client create --product fluxvm --base-url https://fluxvm.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./fluxvm.secret
```

Client `fluxvm`, confidential service account, no redirect URIs. Callers fetch a token with the client-credentials grant and send `Authorization: Bearer`.

People (an ID token with a role), add `--user-login`:

```bash
haven-idp client create --product fluxvm --user-login --redirect-uri http://localhost:8089/callback \
  --base-url https://fluxvm.example.com --url https://haven.example.com \
  --admin-realm platform --realm platform --secret-file ./fluxvm.secret
```

This keeps the service account and also enables the authorization code flow with the redirect URI (default `http://localhost:8089/callback`; https, or http for localhost only), and registers the claim mapping group `fluxvm-admins` to `fluxvm_role=admin`, default `viewer` ([claim-mapping.md](../claim-mapping.md)). On an existing client use `--update`. The secret file has no trailing newline, so `kubectl create secret --from-file` works as is.

The client is created with the FluxVM logo: violet rounded square with three stacked bars. It is shown on the Haven sign-in, consent and sign-out pages; `--logo-file PATH` uses another image, `--no-logo` none (`--update` adds the logo only when the client has none).

## Get an ID token and use it in Studio

1. Open the authorization endpoint in a browser: `https://haven.example.com/realms/platform/protocol/openid-connect/auth?client_id=fluxvm&response_type=code&scope=openid%20profile&redirect_uri=<redirect-uri>&code_challenge=<S256 challenge>&code_challenge_method=S256&state=x`. Sign in; the browser lands on the redirect URI with `?code=...` (nothing needs to listen there; copy the code from the address bar).
2. Exchange it at the token endpoint with the client secret and your PKCE verifier: `curl -s -u fluxvm:$(cat fluxvm.secret) -d grant_type=authorization_code -d code=... -d redirect_uri=<redirect-uri> -d code_verifier=... .../protocol/openid-connect/token`.
3. Take `id_token` from the response and paste it into Studio at `/console/#/token`.

The `profile` scope is required: the claim mapping only fires with it.

## What FluxVM sees

FluxVM reads the role from the `fluxvm_role` (or `role`) claim, and **only the ID token carries it**. Haven never puts claim-mapped claims in an access token (docs/claim-mapping.md), so:

| Token | Result |
|---|---|
| ID token of a `fluxvm-admins` member | admin (a DELETE reaches the handler) |
| ID token of anyone else | read-only (`viewer`) |
| Any access token (client credentials or user) | read-only; POST/DELETE answer 403 "admin role required" |

Keep static `[[auth.tokens]]` for service administrators.

## FluxVM settings (`config.toml`)

```toml
[auth]
oidc_issuer   = "https://haven.example.com/realms/platform"
oidc_audience = "fluxvm"   # Haven puts the client id in aud
```

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: fluxvm, namespace: fluxvm}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: FluxVM
  serviceAccount: true
  secretRef: {name: fluxvm-oidc}
```

For user login add `redirectUris`, `claimMappings` and `claimDefaults` as in [claim-mapping.md](../claim-mapping.md).
