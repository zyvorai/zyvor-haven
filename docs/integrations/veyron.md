# Veyron

**Works with Veyron main.** Sign-in was verified end to end (Haven ES256 ID token accepted, roles through a claim mapping, API checks by role).

!!! warning "Veyron version"
    ES256 support is zyvorai/veyron PR #319. It is **not** in the published image 0.7.0 / `latest` (2026-12-11), which accepts RS256 only and rejects Haven's tokens. You need the next Veyron release or a build from main.

## Register

```bash
haven-idp client create --product veyron --base-url https://veyron.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./veyron.secret
```

Client `veyron`, confidential. Redirect URI: `<base>/api/v1/auth/sso/callback` (`/console` is only where the browser lands after sign-in).

The preset also creates the role claim mapping (see [Roles](#roles)); `--role-claim=false` skips it. The secret file has no trailing newline.

The client is created with the Veyron logo: blue rounded square with a white V. It is shown on the Haven sign-in, consent and sign-out pages; `--logo-file PATH` uses another image, `--no-logo` none (`--update` adds the logo only when the client has none).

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
VEYRON_OIDC_ROLE_CLAIM=veyron_group
VEYRON_OIDC_GROUP_ADMIN=veyron-admins
VEYRON_OIDC_GROUP_WRITE=editors
```

## Roles

Veyron requests only `openid profile email`, so Haven sends no `groups` claim and every user would get the read-only role. The documented way to give Veyron roles is a Haven [claim mapping](../claim-mapping.md) on the `veyron` client, which works with the `profile` scope. `client create --product veyron` registers it:

```json
"claimMappings": [
  {"claim": "veyron_group", "from": "group", "match": "veyron-admins", "value": "veyron-admins", "priority": 100},
  {"claim": "veyron_group", "from": "group", "match": "editors",       "value": "editors",       "priority": 50}
]
```

and prints `VEYRON_OIDC_ROLE_CLAIM=veyron_group`. Result: members of `veyron-admins` are admin, `editors` can write, everyone else is read-only. For an existing client run the command again with `--update` to add the rules.

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: veyron, namespace: veyron}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: Veyron
  redirectUris: [https://veyron.example.com/api/v1/auth/sso/callback]
  claimMappings:
    - {claim: veyron_group, from: group, match: veyron-admins, value: veyron-admins, priority: 100}
    - {claim: veyron_group, from: group, match: editors,       value: editors,       priority: 50}
  secretRef: {name: veyron-oidc}
```

## Verified

Veyron main (b4cd435, includes #319) with Haven main: browser sign-in works. With the mapping, an admin gets admin (`/auth/sessions` 200), an editor and a viewer get 403 there, and a viewer cannot delete a VM (403). Without it all three users were read-only.
