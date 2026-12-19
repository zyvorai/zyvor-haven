# Cloud federation: Haven as the identity provider for AWS, GCP and Azure

!!! warning "Status: built, tested without a cloud account"
    The Haven side (audience allow-list, `azp` option, subject template) is covered by unit and token tests with
    software-signed tokens. **No real AWS, GCP or Azure account was used.** Every cloud-side snippet on this page is
    an **unreviewed example**: check it against the vendor's current documentation (marked **[verify]**) before you
    rely on it. Vendor behaviour changes.

A workload that is **not** already inside a cloud (a CI job, an on-premises host, a pod on another cluster) can
trade a Haven-issued JWT for temporary credentials at that cloud's security token service. The cloud trusts
Haven as an OpenID Connect issuer: it fetches Haven's discovery document and public keys from the internet,
checks the token's `iss`, `aud` and `sub` against a trust policy you wrote, and hands back short-lived credentials.
Nothing secret is stored on the workload.

![The workload exchanges its platform token at Haven for a Haven JWT, presents it to the cloud security token service, which validates it against Haven's public discovery document and keys, and returns temporary cloud credentials.](assets/diagrams/flow-cloud-federation.svg){ loading=lazy }

Where the caller already runs inside the target cloud, use that cloud's native identity (instance profile,
attached service account, managed identity) instead. Federation earns its place when the caller is outside.

## The token Haven issues for a cloud

Cloud tokens come from a [workload identity](workload-identity.md): the workload shows Haven a token from the
platform it runs on and receives a short-lived Haven access token. Three per-identity options shape that token for
a cloud trust policy. All three default to the previous behaviour, so existing identities are unchanged.

| Option (Admin API) | Default | Effect |
|---|---|---|
| `audiences` | empty (no audience may be requested) | Allow-list of values the workload may ask for with `audience` ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) or `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)). The granted value becomes `aud`. Exactly one value per request, exact match, at most 16 entries, no wildcards |
| `omitAzp` | `false` | Leave `azp` out of the issued token |
| `subjectTemplate` | empty (`workload-<clientId>`) | The `sub` of issued tokens: static text plus `{client_id}` and `{realm}` |

Create one identity per workload and cloud role:

```
POST /admin/v1/realms/acme/workload-identities
{
  "name": "ci",
  "issuer": "https://oidc.cluster.example",
  "jwksUri": "https://oidc.cluster.example/openid/v1/jwks",
  "audience": "haven",
  "subject": "system:serviceaccount:ci:deployer",
  "scopes": ["cloud"],
  "audiences": ["sts.amazonaws.com"],
  "omitAzp": true,
  "subjectTemplate": "zyvor:{realm}:ci:deploy"
}
```

The identity cannot be edited after creation (see [Workload identity](workload-identity.md#not-yet)): delete and
recreate it to change an option. The response shows the rendered `tokenSubject` so you can paste it into the trust
policy. Then the workload asks for the cloud audience:

```
POST /realms/acme/protocol/openid-connect/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&client_id=wl-ci
&subject_token=<platform token>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
&audience=sts.amazonaws.com
```

Resulting claims, for `omitAzp` false and true:

| Claim | `omitAzp: false` | `omitAzp: true` |
|---|---|---|
| `iss` | `https://<haven-host>/realms/acme` | same |
| `aud` | `sts.amazonaws.com` | `sts.amazonaws.com` |
| `azp` | `wl-ci` | **absent** |
| `client_id` | `wl-ci` | `wl-ci` |
| `sub` | `zyvor:acme:ci:deploy` | `zyvor:acme:ci:deploy` |

### `azp`: the trade-off

AWS IAM OIDC uses `azp` as the audience **when the token has one** **[verify]**. With `azp` present, AWS matches
the client id (`wl-ci`) against the provider's registered audiences and ignores `aud`, so a trust policy written
for `sts.amazonaws.com` fails. Two ways out:

* **`omitAzp: true`** (recommended for cloud tokens): the audience is the value you chose. `client_id` still names the
  client.
* Keep `azp` and register the **client id** as the audience in the AWS provider.

What you give up with `omitAzp: true`: Haven's own `/userinfo` and `/token/introspect` endpoints identify the calling
client by `azp`, so they report such a token as inactive. A token with a custom `aud` is already outside what those
endpoints accept (they require `aud` to contain `azp`). Cloud tokens are meant for the cloud's STS, not for Haven's own
endpoints. Do not point a resource server that relies on `azp` at these tokens. GCP and Azure do not read `azp`
**[verify]**, so the option makes no difference there.

### `subjectTemplate`: exact subjects

Cloud trust policies should name one workload exactly. `{client_id}` and `{realm}` are the only variables; the
rest is static text from `A-Z a-z 0-9 : . _ / @ -` (at most 255 characters). There is no expression language, no
user-supplied value and no wildcard. A template that renders to a UUID is refused, so a workload token can never
look like a person's user id. The template is checked at creation and again every time a token is issued; a stored
template that fails the check fails closed (`server_error`, no token).

Suggested convention: `zyvor:<tenant>:<component>:<purpose>`, one identity per component and purpose, never a
wildcard. Azure requires an exact subject; AWS and GCP can match exactly too.

### Agents and cloud trust

An **agent** token's `sub` is the owning user and the agent is in `act.sub`. That is deliberate and unchanged. A
cloud trust policy that matched such a `sub` would name a person, and would grant cloud access to everything that
person's agents do. Do not use agent tokens for cloud trust. Give the component its own **workload identity**
(and its own platform token) instead, so the trust policy names the component. `azp` in agent tokens is also
unchanged.

## What the cloud needs from Haven's issuer

Summary of [Workload identity and OIDC federation](https://github.com/zyvorai/zyvor-fluxvm/blob/main/docs/cloud/identity-federation.md),
from vendor documents recalled from memory. **[verify]** every row.

| Requirement | AWS IAM OIDC provider | GCP Workload Identity Federation | Azure federated identity credential |
|---|---|---|---|
| Issuer URL | public `https://`, no port, no query | public discovery document over `https://` | OIDC discovery URL reachable by Entra |
| Public CA certificate | yes | yes (no self-signed) | yes |
| Signing algorithm | RS256 and ES256 families listed **[verify]** | RS256 or ES256 **[verify]** | not confirmed **[verify]** |
| Audience | provider audience list; `azp` wins over `aud` | provider allowed audience | credential `audiences`, usually `api://AzureADTokenExchange` |
| Subject | `sub` condition in the role trust policy | mapped (`google.subject = assertion.sub`) | exact `subject`, no wildcards |

### Issuer hostname: decide once

Every trust relationship stores Haven's **issuer string exactly** (`https://<host>/realms/<realm>`). Changing the host
name, the path prefix or the realm name invalidates every cloud trust that uses it, in every account, until each one
is recreated. Before the first cloud trust:

1. Pick a stable, public DNS name you control for the long term (for example `id.example.com`), not a name tied to
   a cluster, region or vendor load balancer.
2. Set `HAVEN_IDP_BASE_URL` to it. The issuer is that value plus `/realms/<realm>`. Use `https`, the default port
   and a certificate from a public CA.
3. Use a dedicated realm for federation if you may later move or split tenants: the realm name is part of the issuer.
4. Make `/.well-known/openid-configuration` and the JWKS endpoint reachable from the internet (the clouds fetch
   them; they do not need to reach any other Haven path).

`haven-idp` logs a startup warning when `HAVEN_IDP_BASE_URL` cannot work as a cloud issuer: not `https`, a port, a
query, `localhost`, a private or bare IP address, a single-label name, or a name ending in `.local`, `.internal`,
`.svc` and similar. It is advice only and not shown in dev mode: a Haven that does not federate to a cloud works with
any base URL. A `haven-idp` that is only reachable inside a private network **cannot** federate to AWS or Azure;
GCP can take an uploaded key set instead of fetching one, at the price of rotating it by hand **[verify]**.

## Signing algorithm: ES256 only

Haven signs every token with **ES256** and advertises only `ES256` in `id_token_signing_alg_values_supported`. This
release does **not** change that, and adds no RSA key.

* AWS and GCP list ES256 among accepted algorithms in their documents **[verify]**.
* For Azure the page this was written from did not state the accepted algorithms. If Entra refuses an ES256 token
  **[verify]**, federation to Azure needs an RS256 option.
* Per-realm RS256 was assessed and deliberately left out. The signer assumes one EC key type end to end (key
  generation, the active key, verification pinned to ES256, the JWKS document), and `Sign` has no algorithm argument,
  so every issuing path (ID tokens, access tokens, logout tokens, signals) would have to learn which key to use.
  Adding RSA touches every token path and verification of tokens Haven itself accepts, so it needs its own change
  with its own tests. Design note: a realm setting `signingAlgs` (default `["ES256"]`); a second active key per
  realm with its `alg`; `Sign` picks by the identity's configured algorithm (a per-workload `alg` option, default
  ES256); discovery lists exactly the algorithms in use; `Verify` accepts the algorithms the realm publishes;
  JWKS publishes both while both are active. The default set never changes without an explicit setting.

## Cloud-side examples (unreviewed)

Replace `<HAVEN-HOST>`, `<REALM>`, `<ACCOUNT>`. The subject is the rendered `tokenSubject` from the workload
identity (here `zyvor:acme:ci:deploy`, from the template `zyvor:{realm}:ci:deploy` in realm `acme`).

### AWS

Create the IAM OIDC provider for `https://<HAVEN-HOST>/realms/<REALM>` with audience `sts.amazonaws.com`, then a
role. The workload identity has `audiences: ["sts.amazonaws.com"]` and `omitAzp: true`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::<ACCOUNT>:oidc-provider/<HAVEN-HOST>/realms/<REALM>" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": { "StringEquals": {
      "<HAVEN-HOST>/realms/<REALM>:aud": "sts.amazonaws.com",
      "<HAVEN-HOST>/realms/<REALM>:sub": "zyvor:acme:ci:deploy"
    } }
  }]
}
```

The provider URL contains a path, so the path appears in the provider ARN and in the condition keys **[verify]**.
Exchange: `aws sts assume-role-with-web-identity --role-arn ... --web-identity-token <Haven JWT>`.

### GCP

A workload identity pool and an OIDC provider. The workload identity has `audiences: ["https://iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/<POOL>/providers/<PROVIDER>"]`
(or any value you set as the provider's allowed audience). `azp` makes no difference here, so `omitAzp` may stay false.

```
gcloud iam workload-identity-pools providers create-oidc <PROVIDER> \
  --location=global --workload-identity-pool=<POOL> \
  --issuer-uri="https://<HAVEN-HOST>/realms/<REALM>" \
  --allowed-audiences="<AUDIENCE>" \
  --attribute-mapping="google.subject=assertion.sub" \
  --attribute-condition="assertion.sub == 'zyvor:acme:ci:deploy'"
```

Grant `roles/iam.workloadIdentityUser` on a service account to
`principal://iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/<POOL>/subject/zyvor:acme:ci:deploy`
**[verify]** flag names, principal format and the exact STS flow.

### Azure

An app registration or user-assigned managed identity with a federated identity credential. The workload identity has
`audiences: ["api://AzureADTokenExchange"]`.

```json
{ "name": "haven-acme-ci",
  "issuer": "https://<HAVEN-HOST>/realms/<REALM>",
  "subject": "zyvor:acme:ci:deploy",
  "audiences": ["api://AzureADTokenExchange"] }
```

Then assign an Azure role on the target scope. Entra allows 20 federated credentials per app or managed identity
**[verify]**: plan one app per tenant and cloud rather than one shared app. The credential's subject must equal
`sub` exactly (no wildcards), which is why the subject template exists.

## Operating notes

* **Haven is on the critical path.** If Haven is down, no new cloud credentials are issued; existing ones last until
  their own expiry.
* **A compromised Haven signing key is cloud access** wherever the issuer is trusted. Use exact trust policies,
  small roles and alerts on the cloud's assume-role events.
* **Tokens cannot be revoked once issued.** Disable the workload identity to stop new ones, keep `ttlSeconds` low,
  and revoke the cloud role session on the cloud side.
* **Key rotation.** Clouds cache the key set. Rotate with the default overlap and check each cloud's refresh
  behaviour **[verify]**.
* **Not done here:** a KMS-backed signer, an RSA key option, multi-site issuers, a conformance checker, and any test
  against a real cloud account.
