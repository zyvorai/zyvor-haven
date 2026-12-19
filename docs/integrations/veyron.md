# Veyron

**Not run.** Registration values only; the Rust build was not run for this work.

## Register

```bash
haven-idp client create --product veyron --base-url https://veyron.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./veyron.secret
```

Client `veyron`, confidential. Redirect URI: `<base>/api/v1/auth/sso/callback` (`/console` is only where the browser lands after sign-in).

## Veyron settings

```
VEYRON_OIDC_ISSUER=https://haven.example.com/realms/platform
VEYRON_OIDC_CLIENT_ID=veyron
VEYRON_OIDC_CLIENT_SECRET=$(cat veyron.secret)
VEYRON_OIDC_AUDIENCE=veyron
VEYRON_OIDC_AUTHORIZATION_URL=https://haven.example.com/realms/platform/protocol/openid-connect/auth
VEYRON_OIDC_TOKEN_URL=https://haven.example.com/realms/platform/protocol/openid-connect/token
VEYRON_OIDC_JWKS_URL=https://haven.example.com/realms/platform/protocol/openid-connect/certs
VEYRON_OIDC_USERINFO_URL=https://haven.example.com/realms/platform/protocol/openid-connect/userinfo
VEYRON_OIDC_REDIRECT_URIS=https://veyron.example.com/api/v1/auth/sso/callback
```

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: veyron, namespace: veyron}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: Veyron
  redirectUris: [https://veyron.example.com/api/v1/auth/sso/callback]
  secretRef: {name: veyron-oidc}
```

## Known gaps (from reading Veyron's source, `src/api/sso.rs`)

- Veyron accepts **RS256** access tokens only; Haven signs ES256. Sign-in will fail until Veyron accepts ES256 or Haven offers RS256.
- Haven access tokens have `realm_access.roles`, not a `groups` claim; role mapping needs Veyron to read that.
