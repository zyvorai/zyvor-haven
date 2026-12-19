# Integrating Zyvor products with Haven

![Integrations map with proof levels: Kryton, Veyron, FluxVM and Kubernetes verified end to end, Kairon verified locally, Grafana and Argo CD client presets only.](../assets/diagrams/integrations-map.svg){ loading=lazy }

Haven (`haven-idp`) is the identity provider the other Zyvor products sign in with. One command
registers a product and prints its settings:

```bash
haven-idp client products
haven-idp client create --product kryton --base-url https://kryton.example.com \
  --url https://haven.example.com --admin-realm platform --realm platform \
  --secret-file ./kryton.secret            # the secret goes to the file (0600), never to the terminal
# local try-out against `haven-idp dev`:
haven-idp client create --dev --port 8081 --product kryton --base-url http://127.0.0.1:18080
```

Admin API credentials come from `HAVEN_IDP_ADMIN_CLIENT_SECRET` (or `_FILE`). `--update` adds
missing redirect URIs (and the product's logo, when the client has none) to an existing client, `--rotate-secret` issues a new secret, `--format json`
prints machine-readable settings.

Each product is registered with its own **logo**, shown on Haven's sign-in, consent, device and sign-out pages instead of
a generated initial: Kryton's orange hexagon mark, and a small original mark for Kairon, Veyron and FluxVM (about 0.5 KB
SVG each, embedded in `haven-idp`). `--logo-file PATH` replaces it with your own PNG, JPEG, WebP or SVG (64 KB at most,
uploaded to Haven, never loaded from a URL), `--no-logo` leaves the client without one; the `generic` product has none
unless you pass a file. See [Per-client logo](../branding-and-i18n.md#per-client-logo).

The secret file has **no trailing newline** (mode 0600, created only, never overwritten), so
`kubectl create secret generic kairon-ui-oidc --from-file=client-secret=./kairon-ui.secret` and
`$(cat file)` both give exactly the secret. (A trailing newline made kairon-ui answer `invalid_client`.)

## Status

| Product | Result against a local `haven-idp dev` |
|---|---|
| [Kryton](kryton.md) | **Works.** Sign-in, group to role mapping and RP-initiated logout tested end to end. |
| [Kairon](kairon.md) | **Works.** Sign-in through the Haven page and a Kairon admin session issued (no cluster behind it). |
| [Veyron](veyron.md) | **Works** with Veyron main (includes zyvorai/veyron PR #319, ES256). Not in the published image 0.7.0/`latest` of 2026-12-11: needs the next Veyron release or a build from main. Roles through the `veyron_group` claim mapping. |
| [FluxVM Studio](fluxvm.md) | **Works.** ES256 tokens accepted. An ID token with `fluxvm_role=admin` gives admin; access tokens stay read-only. Studio has no OIDC login: paste the token. |

## Facts every integration relies on

- Issuer: `https://HAVEN/realms/REALM`; discovery at `/.well-known/openid-configuration`.
- Haven signs **ES256 only**. Kryton, Kairon, FluxVM and Veyron main verified to accept it (Veyron releases up to 0.7.0 accept RS256 only).
- The ID token carries `groups` only for clients listed in `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=realm/client[,...]` and when the `groups` scope is requested. Group values have no leading slash.
- Access tokens carry `realm_access.roles` and the client id as `aud`.
- Redirect URIs are exact (no wildcards); `post_logout_redirect_uri` must be one of them.
- Logout without `id_token_hint` shows a confirmation page.
