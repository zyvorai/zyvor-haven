# Kryton

Tested end to end against `haven-idp dev` (browser SSO, groups to roles, logout).

## Register

```bash
haven-idp client create --product kryton --base-url https://kryton.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./kryton.secret
```

Client `kryton`, confidential, authorization code + PKCE. Redirect URIs: `<base>/api/v1/auth/sso/callback` and `<base>/`.

Run Haven with `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=platform/kryton`.

The client is created with the Kryton logo: orange hexagon with a K built from two blocks (the Kryton brand mark, `docs/assets/brand/mark.svg` of the Kryton repository). It is shown on the Haven sign-in, consent and sign-out pages; `--logo-file PATH` uses another image, `--no-logo` none (`--update` adds the logo only when the client has none).

## Kryton settings

```
KRYTON_OIDC_ISSUER=https://haven.example.com/realms/platform
KRYTON_OIDC_CLIENT_ID=kryton
KRYTON_OIDC_CLIENT_SECRET_FILE=/run/secrets/kryton.secret
KRYTON_OIDC_REDIRECT_URL=https://kryton.example.com/api/v1/auth/sso/callback
KRYTON_OIDC_SCOPES=openid profile email groups
KRYTON_OIDC_GROUPS_CLAIM=groups
KRYTON_OIDC_ROLE_MAP=[{"group":"kryton-admins","role":"admin","projects":["*"]}]
KRYTON_OIDC_PROVIDER_NAME=Haven
KRYTON_OIDC_IDP_LOGOUT=true
```

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: kryton, namespace: kryton}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: Kryton
  redirectUris:
    - https://kryton.example.com/api/v1/auth/sso/callback
    - https://kryton.example.com/
  secretRef: {name: kryton-oidc}
```

The groups opt-in is the server variable above, not a CRD field.

## Tested

A user in group `kryton-admins` signs in through the Haven page ("Sign in to Kryton") and lands authenticated with the mapped role; sign-out ends the Haven session (the password is asked again).
