# Integrating Zyvor products with Haven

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
missing redirect URIs to an existing client, `--rotate-secret` issues a new secret, `--format json`
prints machine-readable settings.

## Status

| Product | Result against a local `haven-idp dev` |
|---|---|
| [Kryton](kryton.md) | **Works.** Sign-in, group to role mapping and RP-initiated logout tested end to end. |
| [Kairon](kairon.md) | **Works.** Sign-in through the Haven page and a Kairon admin session issued (no cluster behind it). |
| [Veyron](veyron.md) | **Not run.** Registration only. Veyron accepts RS256 only, Haven signs ES256. |
| [FluxVM Studio](fluxvm.md) | **Not run.** Registration only; callers would be read-only (no role claim). |

## Facts every integration relies on

- Issuer: `https://HAVEN/realms/REALM`; discovery at `/.well-known/openid-configuration`.
- Haven signs **ES256 only** (Veyron accepts RS256 only; Kryton, Kairon and FluxVM verified or expected to accept ES256).
- The ID token carries `groups` only for clients listed in `HAVEN_IDP_GROUPS_CLAIM_CLIENTS=realm/client[,...]` and when the `groups` scope is requested. Group values have no leading slash.
- Access tokens carry `realm_access.roles` and the client id as `aud`.
- Redirect URIs are exact (no wildcards); `post_logout_redirect_uri` must be one of them.
- Logout without `id_token_hint` shows a confirmation page.
