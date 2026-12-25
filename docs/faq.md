---
hero:
  eyebrow: FAQ
  title: FAQ
---

Questions people evaluating Haven actually ask, before they've decided to
adopt it. Already decided? [Getting started](getting-started.md) is a
better next stop.

## Licensing & cost

**Is it really free?** No. Under the [Free Use Addendum](https://github.com/zyvorai/zyvor-haven/blob/main/FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed. See the README's [License](https://github.com/zyvorai/zyvor-haven#license)
section. Note Haven builds on third-party projects (CloudNativePG, cert-manager and
Go libraries) that retain their own licenses — see [`NOTICE`](https://github.com/zyvorai/zyvor-haven/blob/main/NOTICE).

**What does "Enterprise" mean here?** Production support, SLAs, and
Zyvor's other commercial products are licensed separately. Contact
sales@zyvor.dev. Nothing in this repository requires it.

## Support

**What if I find a bug?** Open a GitHub issue.

**What if I find a security vulnerability?** See [`SECURITY.md`](https://github.com/zyvorai/zyvor-haven/blob/main/SECURITY.md)
— report to info@zyvor.dev or via GitHub Security Advisories. Security
fixes apply to the latest release on `main`; older tagged releases may not
be backported unless noted.

## Production readiness

**Is this production-ready?** Be precise about what exists today. Haven is
young: the identity server, controller and console are implemented and covered
by unit, handler and store-conformance tests (the store suite runs against real
PostgreSQL), and the core stack has been deployed and exercised on a k3s
cluster. Newer features (SCIM, Shared Signals, CIBA, PAR/JAR/RAR, consent,
agent and workload identities) have been run against the dev binary but not
against third-party production systems, and FAPI 2.0 is a set of building
blocks, not a certified profile. The current release is `0.2.2`; images, chart and Git tag are on the [Releases page](https://github.com/zyvorai/zyvor-haven/releases).
[`docs/production-overlay.md`](production-overlay.md) describes itself as "a
shape, not a one-command install" — read it in full before a production
deployment, don't assume defaults are production-safe. Per-feature status and
"not yet" lists: [`docs/own-idp-roadmap.md`](own-idp-roadmap.md).

**What problem does Haven actually solve?** Running identity yourself is easy to
start and hard to keep safe: a database nobody owns, hand-managed secrets, two
UIs for day 2, and no way to tell whether realms are configured safely. Haven
ships its own OIDC identity server (`haven-idp`) with a CloudNativePG cluster
owned by the same lifecycle, generated secrets, one console, and Haven Guard
posture checks.

**I run another identity server today. Can I move?** See
[Migrate from Keycloak](migrate-from-keycloak.md) and
[Import a Keycloak realm](import-from-keycloak.md).

## Architecture

**Does Haven fork anything?** No. The identity server is Haven's own Go code,
and the database and certificates come from the official CloudNativePG and
cert-manager operators, unmodified.

**What are the design principles?** See [What you get](what-you-get.md): the
database and identity server share a lifecycle; operators stay official (not
forked); secrets never leave the cluster; Git is optional, not mandatory;
private-cloud defaults (NetworkPolicies/TLS/metrics on in `production`);
identity is a platform service that can mint OIDC clients for other platform
components.

## Security

**What's the security posture?** See [`docs/security-posture.md`](security-posture.md)
for Haven Guard's scoring/drift detection, and [`SECURITY.md`](https://github.com/zyvorai/zyvor-haven/blob/main/SECURITY.md)
for the reporting process and supported-version policy.

**An account has failed 40 sign-ins and the login page still answers `200`. Is
there no lockout?** There is, and it is on. The page is meant to look the same.
Three layers apply to the password form of `haven-idp` (the bootstrap
administrator is a normal account of a realm with brute-force protection on, so
it is covered too):

| Layer | Trigger | What the visitor sees | Audit (`LOGIN_ERROR` `detail`) |
|---|---|---|---|
| Account lock | 5 failed passwords for one user name (realm setting `bruteForceProtection`, on by default) | `200` and the usual "Invalid username or password" page, for 15 minutes, **even with the right password** | `account_locked` on the fifth failure, then `user_temporarily_disabled` for each attempt while locked |
| Per-address ceiling | 40 attempts from one client address per realm in 10 minutes | `429`, a `Retry-After` header and "Too many sign-in attempts from this network" | `rate_limited` |

A locked account deliberately returns the same `200` page as a wrong password or
an unknown user, so the response cannot be used to find out which accounts exist
or are locked. The lock shows up in the audit stream (`HAVEN_IDP_AUDIT`), in the
realm's events and in the lockout metric. So 40 attempts from one address
produce `200` for attempts 1 to 40 and `429` from the 41st, and the account has
been locked since attempt 5. The client address is only the real one behind a
proxy if you set the trust-proxy variables, see [console](console.md).
