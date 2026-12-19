# Claim mapping (a role claim for a product)

Some products decide what a person may do from one claim in the token they get from Haven, for example
FluxVM reads `fluxvm_role`. Haven does not know your product's roles, so it lets each client declare a short
list of **rules** that turn the user's groups and roles into a string claim.

There is no expression language and nothing runs: a rule compares a group or role name with a fixed string and
gives a fixed string back.

![Claim mapper: groups and roles of the user are matched by rules on the client and become string claims such as fluxvm_role and veyron_group in the ID token and userinfo.](assets/diagrams/claim-mapper.svg){ loading=lazy }

## A rule

| Field | Meaning |
|-------|---------|
| `claim` | Name of the claim to emit. Lower-case letters, digits and `_`, starting with a letter, at most 64 characters. A reserved claim is refused (below). |
| `from` | `group` or `role`. |
| `match` | A group path **without the leading slash** (`fluxvm-admins`, `eng/dev`) or a role name. 1 to 128 characters. No wildcards. |
| `prefix` | Optional, default `false`. `true` matches names that start with `match` instead of equal to it. |
| `value` | The claim value, a string of 1 to 128 printable characters. |
| `priority` | Optional integer, 0 to 10000, default 0. Higher wins. |

Next to the rules, `claimDefaults` maps a claim name to the value used when no rule for that claim matches.

For one claim, the matching rule with the **highest priority** wins; equal priorities go to the rule listed first.
Different claims are decided independently. A client has at most **20** rules and **20** defaults.
Groups are compared by their path (`/eng/dev` is `eng/dev`); groups in the reserved `system:` namespace never match.

Reserved claims can never be mapped: `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `nonce`, `azp`, `acr`, `amr`,
`auth_time`, `sid`, `act`, `cnf`, `at_hash`, `c_hash`, `s_hash`, `typ`, `scope`, `client_id`, and every claim
Haven or OIDC Core already defines (`email`, `name`, `groups`, `roles`, `realm_access`, `preferred_username` ...).
A write that names one is a 400 and changes nothing.

## Where the claim appears

The claim is emitted only when **all** hold:

- the client has rules or defaults;
- the grant carries the **`profile`** scope;
- the token is the **ID token** issued to that client, or the **userinfo** response for a token issued to that client.

It is never put in an access token, so a resource server or any other audience does not see it. The values are
derived from the user's groups and roles at every issue (and at every userinfo call), so a refresh reflects a
change in membership. The claim is only a string; Haven does not use it for any decision of its own.

## Setting it

Admin API (`PUT`/`POST /realms/{realm}/clients`, a full replace like `redirectUris`):

```json
{
  "clientId": "fluxvm-studio",
  "enabled": true,
  "publicClient": true,
  "standardFlowEnabled": true,
  "redirectUris": ["https://studio.example.com/callback"],
  "claimMappings": [
    {"claim": "fluxvm_role", "from": "group", "match": "fluxvm-admins",    "value": "admin",    "priority": 100},
    {"claim": "fluxvm_role", "from": "group", "match": "fluxvm-operators", "value": "operator", "priority": 50}
  ],
  "claimDefaults": {"fluxvm_role": "viewer"}
}
```

`OIDCClient` resource:

```yaml
spec:
  claimMappings:
    - {claim: fluxvm_role, from: group, match: fluxvm-admins,    value: admin,    priority: 100}
    - {claim: fluxvm_role, from: group, match: fluxvm-operators, value: operator, priority: 50}
  claimDefaults:
    fluxvm_role: viewer
```

Config as code (`haven-idp config`): the same two keys on a client. See [config-as-code.md](config-as-code.md).
`haven-idp client create` sets these for you in two presets: `--product fluxvm --user-login` (`fluxvm_role`, see
[integrations/fluxvm.md](integrations/fluxvm.md)) and `--product veyron` (`veyron_group`, see
[integrations/veyron.md](integrations/veyron.md)).

!!! warning "Include `\"enabled\": true`"
    A client created through the Admin API without `"enabled": true` is **disabled**, and sign-in then shows only
    "Invalid client." The reason is in the haven-idp log (`oidc: authorize refused ... client is disabled`).

Every change to a client's mappings is written to the admin event log as its own event
(`client-claim-mappings <clientId> rules=2 defaults=1 [fluxvm_role="admin" when group="fluxvm-admins" prio=100] ...`),
besides the normal client update event.

## Guard

[Haven Guard](security-posture.md) rule **HAVEN031** (high) flags a mapping that gives an administrative value
(a value containing `admin`, `root`, `owner`, `superuser` or `operator`) from a **prefix** match, from an
everyone-style group or role (`everyone`, `all`, `users`, `staff` ...), or as the **default** every user gets.
Map the administrative value from one exactly named group.

## FluxVM

FluxVM validates a bearer JWT (`auth.oidc_issuer`, `auth.oidc_audience`) and reads `fluxvm_role`, then `role`:
`admin` (or `administrator`) is admin, anything else, or no claim, is `read-only`
(see FluxVM's `auth-oidc-mtls.md`). So with the example above:

| User is in | `fluxvm_role` | FluxVM role |
|------------|---------------|-------------|
| `fluxvm-admins` | `admin` | admin |
| `fluxvm-operators` | `operator` | read-only (FluxVM has no operator role yet) |
| neither | `viewer` | read-only |

Set `auth.oidc_audience` to the client's `clientId` (the ID token's `aud`). Because the claim is **only in the ID
token and userinfo**, the bearer that FluxVM receives must be the ID token (or a token FluxVM obtains from
userinfo), not the access token.

## Limits to know

- Strings only; no arrays, numbers or booleans.
- `profile` is required on the grant; a client that asks for only `openid` gets no mapped claim.
- Rules read the user's own groups and roles (including active time-boxed role grants); group inheritance
  through parent groups is not applied, because Haven does not apply it to the `groups` claim either.
