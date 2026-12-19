# Kairon (kairon-ui)

## Register

```bash
haven-idp client create --product kairon --base-url https://kairon.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform --secret-file ./kairon-ui.secret
```

Client `kairon-ui`, confidential. Redirect URI: `<base>/api/v1/auth/oidc/callback`. Run Haven with `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=platform/kairon-ui`.

The client is created with the Kairon logo: teal clock face (a ring with a single hand). It is shown on the Haven sign-in, consent and sign-out pages; `--logo-file PATH` uses another image, `--no-logo` none (`--update` adds the logo only when the client has none).

## kairon-ui settings

```
KAIRON_UI_OIDC_ISSUER_URL=https://haven.example.com/realms/platform
KAIRON_UI_OIDC_CLIENT_ID=kairon-ui
KAIRON_UI_OIDC_CLIENT_SECRET=$(cat kairon-ui.secret)
KAIRON_UI_OIDC_REDIRECT_URL=https://kairon.example.com/api/v1/auth/oidc/callback
KAIRON_UI_OIDC_SCOPES=openid,profile,email,groups
KAIRON_UI_OIDC_GROUPS_CLAIM=groups
KAIRON_UI_OIDC_ADMIN_GROUPS=kairon-admins
```

Every user needs an email address in Haven: Kairon names the session after the `email` claim.

## Kubernetes

```yaml
apiVersion: identity.haven.dev/v1alpha1
kind: OIDCClient
metadata: {name: kairon-ui, namespace: kairon-system}
spec:
  planeRef: {name: platform, namespace: identity}
  displayName: Kairon
  redirectUris: [https://kairon.example.com/api/v1/auth/oidc/callback]
  secretRef: {name: kairon-ui-oidc}
```

## Tested

Run locally against `haven-idp dev` (kairon-ui built from source, `-insecure-http`). A user in `kryton-admins` (set as `KAIRON_UI_OIDC_ADMIN_GROUPS` for the test) signs in on the Haven page ("Sign in to Kairon") and Kairon issues a session token with `isAdmin=true`. This confirmed that kairon-ui verifies Haven's ES256 ID tokens; the earlier source reading that suggested RS256 only was wrong for this version.

Sign-out: kairon-ui has no RP-initiated logout yet. Signing out clears only the Kairon session (`POST /api/v1/auth/logout`), the Haven session stays, and the next SSO sign-in is silent (no password prompt). This stays so until Kairon adds an `end_session` redirect.

The client secret file written by `client create` has no trailing newline, so `kubectl create secret generic kairon-ui-oidc --from-file=client-secret=./kairon-ui.secret` works as is (a trailing newline caused `invalid_client`).

Pitfalls found while testing: the user must have an email address in Haven (otherwise Kairon answers "identity provider did not return an email claim"), and the client secret must be the one written by `client create` (a client created without it fails with `invalid_client`). The Kairon session was not exercised against a real cluster (the Kubernetes API was a dead stub).
