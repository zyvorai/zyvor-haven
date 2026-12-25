<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Haven: your own OpenID Connect identity server, with HA PostgreSQL, on Kubernetes.">

[![CI](https://github.com/zyvorai/zyvor-haven/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-haven/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/version-0.2.2-0071e3)](https://github.com/zyvorai/zyvor-haven/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-haven/) &nbsp;·&nbsp; [Proof levels](docs/proof-levels.md) &nbsp;·&nbsp; [Changelog](CHANGELOG.md)

<img src="docs/assets/screenshots/login-after.jpg" width="560" alt="The Haven sign-in page for a demo app: sign in with a passkey, or with a username and password.">

</div>

Haven is an OpenID Connect identity server, with a Kubernetes controller and an admin console, for teams that want to run sign-in for their apps on their own infrastructure. It is young: see [maturity](#maturity).

<a id="quick-start"></a>

## Quickstart

To try the identity server, no cluster is needed. From a clone, with Go 1.27.1 or newer ([Ubuntu install steps](docs/quick-start.md#no-cluster)):

```bash
git clone https://github.com/zyvorai/zyvor-haven.git
cd zyvor-haven
go build -o haven-idp ./cmd/haven-idp
# loopback only: prints the issuer http://127.0.0.1:8081/realms/demo, a test user and an admin client secret
./haven-idp dev
# or keep the data between restarts
./haven-idp dev --persist ~/.haven-dev
```

On Kubernetes, with a cluster you can install operators into:

```bash
# 1. Operators (once per cluster): CloudNativePG and cert-manager
./deploy/operators/install.sh

# 2. Postgres + haven-idp: builds the haven-idp image from your clone (needs Docker),
#    loads it into kind, k3d, k3s (asks for sudo) or minikube, and applies the dev overlay
make dev
make wait
make doctor
make admin
```

| | |
|---|---|
| Issuer | `http://auth.127.0.0.1.nip.io/realms/platform` |
| Admin password | `make admin` prints the `kubectl` command to read secret `platform-idp` (key `admin-password`) |

<a id="install-with-helm"></a>

**Helm:** with the CloudNativePG and cert-manager operators installed, run the command below. The console needs two more steps: its [admin client secret](docs/install-helm.md#the-console-needs-the-admin-client-secret) and [who may sign in](docs/install-helm.md#the-console-admin-gate-is-closed-by-default).

```bash
helm install haven oci://ghcr.io/zyvorai/charts/haven --version 0.2.2 \
  --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

<a id="production-overlay"></a>

**Production:** `deploy/overlays/prod` is a shape, not a one-liner. Read [the production overlay checklist](docs/production-overlay.md) before you apply it.

<a id="features"></a>

## What you get

| Feature | What it does |
|---|---|
| **Sign-in and MFA** | Passkeys, TOTP with recovery codes, risk-based step-up, email verification and password reset. [Passkeys](docs/passkeys.md) |
| **OpenID Connect** | Code with PKCE (S256 only), refresh rotation with reuse detection, rotating keys, introspection and revocation. DPoP, pushed and signed requests are FAPI building blocks, not a certified profile. [Every standard](docs/own-idp-roadmap.md) |
| **Kubernetes native** | One `IdentityPlane` becomes the server, a CloudNativePG database, certificates and ingress. An `OIDCClient` resource or an Ingress annotation gives an app its client and Secret. [OIDCClient](docs/oidcclient-crd.md) |
| **Agents and CLIs** | Device flow, CIBA approval, delegated agent tokens, workload identity and resource indicators for MCP. `haven mcp serve` is read-only by default; writes need a reason and are audited. [Agents](docs/agents.md) · [MCP server](docs/mcp.md) |
| **Haven Guard** | 31 deterministic security rules, drift detection, policy as code and SARIF output for CI. [Security posture](docs/security-posture.md) |
| **Console and Time Machine** | Plane health, realms, users, clients, sign-in activity and access review. Recovery points per realm, a drift diff, restore into a new realm and a previewable undo. [Console](docs/console.md) · [Undo](docs/time-machine-undo.md) |
| **Federation and SCIM** | Upstream OpenID providers, SCIM 2.0 provisioning, Shared Signals and a Keycloak import. [Federation](docs/federation.md) |

What backs each feature (CI, unit tests or a manual run) is listed in [proof levels](docs/proof-levels.md). <a id="why-haven"></a>Why run identity this way: [Why Haven](docs/why-haven.md).

## How it works

![How it works: declare an IdentityPlane, the controller reconciles it, people and agents sign in, you operate it from the console.](docs/assets/marketing/how-it-works.svg)

![Haven architecture: users, apps and agents reach haven-idp, the console uses the Admin API, the controller manages the plane and a CloudNativePG cluster.](docs/assets/diagrams/architecture.svg)

Haven deploys and operates its identity server and the PostgreSQL cluster behind it (CloudNativePG). The Postgres cluster is the identity store, not your app database. Pinned versions: [`versions.env`](versions.env).

<a id="documentation"></a>

## Documentation

| Topic | Pages |
|---|---|
| Start | [Product docs](https://zyvorai.github.io/zyvor-haven/) · [Getting started](docs/getting-started.md) · [Install with Helm](docs/install-helm.md) · [macOS](docs/macos.md) · [FAQ](docs/faq.md) |
| Operate | [Production overlay](docs/production-overlay.md) · [Backups](docs/backups.md) · [Runbook](docs/runbook.md) · [Troubleshooting](docs/troubleshooting.md) |
| Design | [Architecture](docs/architecture.md) · [What you get](docs/what-you-get.md) · [Roadmap](docs/roadmap.md) · [Stack and integrations](docs/why-haven.md#part-of-the-zyvor-stack) |
| All pages | [Documentation map](docs/documentation-map.md) |

## Maturity

Haven is young. The identity server, controller and console are implemented and tested, and the native stack has been deployed by hand on a k3s cluster. Several newer features have not been run against third-party products, and the production overlay is a shape, not a one-command install. Details per feature: [proof levels](docs/proof-levels.md), [status and not-yet lists](docs/own-idp-roadmap.md), [roadmap](docs/roadmap.md).

| | Status |
|---|---|
| Identity server (`haven-idp`), Admin API, OIDC core, MFA, sessions, federation, SCIM | On `main`, tested; core deployed on k3s |
| Controller, `IdentityPlane`, `OIDCClient`, database NetworkPolicy | On `main`; deployed on k3s |
| Console (Command Deck, Planes, Atlas, Realm Studio, Clients, Settings), console OIDC | On `main`; the December 2026 usability pass has unit tests |
| Guard, Time Machine, Credential Center, Federation Hub, Access Review | On `main`; first released in 0.2.0 |
| macOS service and Keychain support | On `main`; unsigned, user LaunchAgent run for real |
| SAML, LDAP, organizations, i18n, mTLS client authentication | Not started |
| Multi-site status, backup restore wizard, Zyrion Identity Center embed | v2 roadmap |

## Support

Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed. If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Support contracts are separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

## License

**Free, with no order** ([Haven Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Haven is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)).

- **Evaluation:** Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed.
- **Use beyond the free grants of the [Free Use Addendum](FREE-USE-ADDENDUM.md) needs a paid Order** under the Zyvor Production Licence v2.0. Buy / get a quote: [zyvor.dev/buy](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).
- **Price:** INR 118,999 per deployment per year incl. 18% GST in India; US$1,201 per deployment per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.

**Zyvor Enterprise** adds what production teams ask for: supported releases, deployment and upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake. Production support, SLAs, and Zyvor Enterprise products are licensed separately. Plans and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=haven&utm_campaign=readme_license) · [Buy / get a quote](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
