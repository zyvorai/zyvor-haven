<div align="center">

<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/wordmark-dark.svg"><img src="docs/assets/brand/wordmark.svg" alt="Haven" height="72"></picture></h1>

[![CI](https://github.com/zyvorai/zyvor-haven/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-haven/actions/workflows/ci.yml)
[![License: Zyvor Production](https://img.shields.io/badge/license-Zyvor%20Production%20Licence%20v2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-identity%20server%20%C2%B7%20controller%20%C2%B7%20console-00ADD8?style=flat-square&labelColor=1d1d1f&logo=go&logoColor=white)](go.mod)
[![Docs](https://img.shields.io/badge/docs-live-0071e3?style=flat-square&labelColor=1d1d1f)](https://zyvorai.github.io/zyvor-haven/)
[![CloudNativePG](https://img.shields.io/badge/CloudNativePG-1.30.2-0071e3?style=flat-square&labelColor=1d1d1f)](versions.env)
[![Version](https://img.shields.io/badge/version-0.2.2-0071e3?style=flat-square&labelColor=1d1d1f)](CHANGELOG.md)

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/marketing/hero-dark.svg"><img src="docs/assets/marketing/hero-light.svg" alt="Haven: one intent, one console, your own OpenID Connect identity server." width="100%"></picture>

## Identity, on your own cloud.

Your own OpenID Connect identity server with HA PostgreSQL, run as one product on Kubernetes.<br>
One intent object. One console.

[**Get started ›**](#quickstart) &nbsp;&nbsp; [**Documentation ›**](https://zyvorai.github.io/zyvor-haven/) &nbsp;&nbsp; [**Book a demo ›**](https://zyvor.dev/schedule?utm_source=github&utm_medium=haven&utm_campaign=readme_hero)

</div>

<br>

<div align="center">

## Features

Everything sign-in needs, for people, apps, command lines and agents.

</div>

<table>
<tr>
<td width="33%" valign="top"><h3>Passkeys and MFA</h3>Passkeys, TOTP with recovery codes, risk-based step-up, email verification and password reset.<br><a href="docs/passkeys.md">Passkeys ›</a></td>
<td width="33%" valign="top"><h3>OpenID Connect</h3>Code with PKCE (S256 only), refresh rotation with reuse detection, rotating keys, introspection and revocation.<br><a href="docs/own-idp-roadmap.md">Every standard ›</a></td>
<td width="33%" valign="top"><h3>Kubernetes native</h3>One <code>IdentityPlane</code> becomes the server, a CloudNativePG database, certificates and ingress.<br><a href="docs/architecture.md">Architecture ›</a></td>
</tr>
<tr>
<td valign="top"><h3>Apps from a manifest</h3>An <code>OIDCClient</code> resource or an Ingress annotation gives an app its client and Secret.<br><a href="docs/oidcclient-crd.md">OIDCClient ›</a></td>
<td valign="top"><h3>Agents and CLIs</h3>Device flow, CIBA approval, delegated agent tokens, workload identity and resource indicators for MCP.<br><a href="docs/agents.md">Agents ›</a></td>
<td valign="top"><h3>Sender-constrained tokens</h3>DPoP, pushed and signed requests, rich authorization. FAPI building blocks, not a certified profile.<br><a href="docs/dpop.md">DPoP ›</a></td>
</tr>
<tr>
<td valign="top"><h3>Haven Guard</h3>31 deterministic security rules, drift detection, policy as code and SARIF output for CI.<br><a href="docs/security-posture.md">Security posture ›</a></td>
<td valign="top"><h3>Time Machine</h3>Recovery points per realm, a drift diff, restore into a new realm and a previewable undo.<br><a href="docs/time-machine-undo.md">Undo ›</a></td>
<td valign="top"><h3>Federation and SCIM</h3>Upstream OpenID providers, SCIM 2.0 provisioning, Shared Signals and a Keycloak import.<br><a href="docs/federation.md">Federation ›</a></td>
</tr>
<tr>
<td valign="top"><h3>One console</h3>Plane health, realms, users, clients, sign-in activity, secret rotation and access review.<br><a href="docs/console.md">Console ›</a></td>
<td valign="top"><h3>Administer by agent</h3><code>haven mcp serve</code> is read-only by default. Writes need a reason and are audited.<br><a href="docs/mcp.md">MCP server ›</a></td>
<td valign="top"><h3>Runs where you do</h3>Kubernetes with Helm and Pod Security <code>restricted</code>, a single Linux binary, or macOS.<br><a href="docs/macos.md">macOS ›</a></td>
</tr>
</table>

<p align="center"><sub>Haven is young. What backs each feature (CI, unit tests or a manual run) is listed in <a href="docs/proof-levels.md">proof levels</a>.</sub></p>

<a id="why-haven"></a>

## Why Haven

Running identity yourself is easy to start and hard to keep safe. Haven makes the safe path the default one.

| When this happens… | Haven gives you… |
|---|---|
| The database is "bring your own": a random StatefulSet, a forgotten RDS URL | A CloudNativePG cluster owned by the same plane |
| Secrets are tribal knowledge, `kubectl create secret` pasted in Slack | Secrets generated, rotated and referenced automatically |
| First boot is a scavenger hunt: find the admin password, guess the hostname, fight TLS | One command, a ready URL and a generated admin secret |
| Day 2 is two UIs and a prayer: kubectl plus an admin console, no backup story | One console: plane health, DB, realms, clients, backups |
| A multi-tenant private cloud runs many undocumented realms | Realms as first-class tenants, with config as code |
| Nobody can say whether the realms are configured safely | Haven Guard posture scoring, drift detection and SARIF for CI |
| An app team wants a client, a CLI wants a login, an AI agent wants delegated access | A CRD, a device flow, agent identities and consent: no tickets |

More: [docs/why-haven.md](docs/why-haven.md).

---

## How it works

![How it works: declare an IdentityPlane, the controller reconciles it, people and agents sign in, you operate it from the console.](docs/assets/marketing/how-it-works.svg)

![Haven architecture: users, apps and agents reach haven-idp, the console uses the Admin API, the controller manages the plane and a CloudNativePG cluster.](docs/assets/diagrams/architecture.svg)

**Scope:** Haven deploys and operates its identity server and the PostgreSQL cluster behind it (CloudNativePG). It is **not** an AI agent or app-data tool: the Postgres cluster is the identity store, not your app OLTP. Pinned versions: [`versions.env`](versions.env). Design principles: [docs/what-you-get.md](docs/what-you-get.md).

---

<a id="quick-start"></a>

## Quickstart

Just want to try the identity server? No cluster needed:

From a clone (needs Go 1.27.1 or newer; Ubuntu install steps are below the code block):

```bash
go build -o haven-idp ./cmd/haven-idp
./haven-idp dev            # loopback only: issuer http://127.0.0.1:8081/realms/demo, a test user and an admin client secret
./haven-idp dev --persist ~/.haven-dev   # keep the data between restarts
```

<details><summary>Install Go on Ubuntu 24.04</summary>

Haven needs **Go 1.27.1 or newer** to build from source. Ubuntu 24.04's `golang-go` package is far older (it will not build this module), so use the official tarball (any 1.27.x at or above 1.27.1; pick the current one from <https://go.dev/dl/>):

```bash
GOVER=1.27.5
curl -fsSLO "https://go.dev/dl/go${GOVER}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "go${GOVER}.linux-amd64.tar.gz"
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile && . ~/.profile
go version            # go version go1.27.5 linux/amd64
```

Use `linux-arm64` on ARM hosts; on macOS install Go from <https://go.dev/dl/> or with Homebrew.

</details>

On Kubernetes:

```bash
git clone https://github.com/zyvorai/zyvor-haven.git
cd zyvor-haven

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

Requirements: a Kubernetes cluster you can install operators into. Pinned versions of CloudNativePG and cert-manager are in [`versions.env`](versions.env). Remote lab console and the local UI: [docs/quick-start.md](docs/quick-start.md). First deploy in depth: [docs/getting-started.md](docs/getting-started.md). Native engine on your own cluster: [docs/deploy-native.md](docs/deploy-native.md). On a Mac: [docs/macos.md](docs/macos.md).

<a id="install-with-helm"></a>

## Install with Helm

**Releases:** the current release is 0.2.2 (see the [Releases page](https://github.com/zyvorai/zyvor-haven/releases) and the [changelog](CHANGELOG.md)); 0.2.0 was the first release of the current code. There is no `0.1.0` artifact on GHCR, and the `0.1.1` to `0.1.4` charts and images predate the removal of the Keycloak engine, so do not use them with these docs.

With the CloudNativePG and cert-manager operators installed:

```bash
helm install haven oci://ghcr.io/zyvorai/charts/haven --version 0.2.2 \
  --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

From a clone:

```bash
make images                # haven-console, haven-controller and haven-idp, tagged with HAVEN_VERSION; needs Docker
# make the three images available to your cluster (import or push them), then:
helm install haven ./charts/haven --namespace haven-system --create-namespace \
  --set controller.enabled=true \
  --set console.enabled=true
```

Controller and console default to `enabled: false`; the chart installs RBAC by default. The console starts only once the plane's admin client secret has been [copied into the release namespace](docs/install-helm.md#the-console-needs-the-admin-client-secret). Details: [docs/install-helm.md](docs/install-helm.md).

<a id="production-overlay"></a>

## Production overlay

`deploy/overlays/prod` is a shape, not a one-liner. Read [docs/production-overlay.md](docs/production-overlay.md) before apply:

1. `./hack/gen-prod-secrets.sh`: do not use the placeholder password (it also generates the key that seals TOTP seeds and federation secrets)
2. Issue `platform-tls` from your ClusterIssuer
3. Configure backups separately ([docs/backups.md](docs/backups.md))

<a id="documentation"></a>

## Documentation

| Doc | When to read |
|---|---|
| [zyvorai.github.io/zyvor-haven](https://zyvorai.github.io/zyvor-haven/) | Product docs |
| [docs/proof-levels.md](docs/proof-levels.md) | Per feature: CI-tested, unit-tested, run live by hand, or documented only |
| [docs/own-idp-roadmap.md](docs/own-idp-roadmap.md) | Every identity-server feature, how far it is tested, and what is not done |
| [docs/faq.md](docs/faq.md) | Deciding whether to adopt |
| [docs/getting-started.md](docs/getting-started.md) | First deploy |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Real operational issues |
| [docs/architecture.md](docs/architecture.md) | CRDs, reconcile order |
| [docs/roadmap.md](docs/roadmap.md) | Scope by version |

Every page, with the design principles: [docs/documentation-map.md](docs/documentation-map.md). Social assets: [docs/social/](docs/social/).

---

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
| Multi-site status, backup restore wizard, Zeus OS Identity Center embed | v2 roadmap |

---

## Part of the Zyvor stack

![Integrations map with proof levels.](docs/assets/diagrams/integrations-map.svg)

| Product | Role next to Haven |
|---|---|
| **Haven** | Private-cloud identity: its own identity server + HA Postgres as one plane |
| **[Zorvia](https://github.com/zyvorai/zyvor-zorvia)** | Pairs with Haven on the same private-cloud Kubernetes: KubeVirt VMs next to the identity plane |
| **[Kairo](https://github.com/zyvorai/kairo)** | Pairs with Haven on the same clusters: previews the blast radius of Kubernetes manifest changes before deploy |
| **[Zeus OS](https://zyvor.dev/zeus-os?utm_source=github&utm_medium=haven&utm_campaign=readme_suite)** | An Identity Center embed (shared OIDC session) is on Haven's v2 roadmap |

→ [zyvor.dev](https://zyvor.dev)

---

## Support

A 30-day trial is available on request from sales@zyvor.dev (a paid evaluation Order at no charge); production and any other use needs a paid Order under the Zyvor Production Licence v2.0. If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Support contracts are separate: [sales@zyvor.dev](mailto:sales@zyvor.dev).

## License

**Free, with no order** ([Haven Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Haven is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`, also in [LICENSES/](LICENSES/LicenseRef-Zyvor-Production-2.0.txt); see [NOTICE](NOTICE)).

- **Trial:** a 30-day trial is available on request from [sales@zyvor.dev](mailto:sales@zyvor.dev) (a paid evaluation Order at no charge).
- **Production and any other use needs a paid Order** under the Zyvor Production Licence v2.0. Buy / get a quote: [zyvor.dev/buy](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).
- **Price:** INR 118,999 per deployment per year incl. 18% GST in India; US$1,201 per deployment per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.

**Zyvor Enterprise** adds what production teams ask for: supported releases, deployment and upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake. Production support, SLAs, and Zyvor Enterprise products are licensed separately. Plans and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=haven&utm_campaign=readme_license) · [Buy / get a quote](https://zyvor.dev/buy) · [sales@zyvor.dev](mailto:sales@zyvor.dev).

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

---

<div align="center">

### Run identity your private cloud can depend on

[![Book a demo](https://img.shields.io/badge/Book_a_demo-0071e3?style=for-the-badge)](https://zyvor.dev/schedule?utm_source=github&utm_medium=haven&utm_campaign=readme_footer)
[![30-day PoC](https://img.shields.io/badge/Start_a_30--day_PoC-000000?style=for-the-badge)](https://zyvor.dev/poc?utm_source=github&utm_medium=haven&utm_campaign=readme_footer)
[![Pricing](https://img.shields.io/badge/Pricing-1d1d1f?style=for-the-badge)](https://zyvor.dev/pricing?utm_source=github&utm_medium=haven&utm_campaign=readme_footer)
[![Contact sales](https://img.shields.io/badge/Contact_sales-a78bfa?style=for-the-badge)](mailto:sales@zyvor.dev?subject=Haven)
[![Star on GitHub](https://img.shields.io/github/stars/zyvorai/zyvor-haven?style=for-the-badge&logo=github&label=Star&color=2997ff)](https://github.com/zyvorai/zyvor-haven)

</div>
