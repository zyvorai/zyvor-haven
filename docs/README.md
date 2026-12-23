---
title: Haven
hide: [navigation, toc]
hero:
  eyebrow: IDENTITY PLANE
  title: Identity, on your own cloud.
  lead: >-
    Haven is your own OpenID Connect identity server with HA PostgreSQL, run
    as one product on Kubernetes. One intent object. One console.
  actions:
    - {label: "Get started", href: "getting-started/"}
    - {label: "View on GitHub", href: "https://github.com/zyvorai/zyvor-haven", variant: secondary}
  swatches:
    - {label: "haven-idp (Go OIDC server)"}
    - {label: "CloudNativePG 1.30.2"}
    - {label: "Zyvor Production Licence"}
  highlights:
    - {value: "0.2.2", label: "Source version. Features are tested but young", footnote: "1"}
    - {value: "2", label: "Active custom resources: IdentityPlane and OIDCClient", footnote: "2"}
    - {value: "31", label: "Deterministic security rules Haven Guard checks (HAVEN001–031)", footnote: "3"}
    - {value: "6", label: "cli/haven commands: deploy, status, open, doctor, admin, backup", footnote: "4"}
features:
  title: "Everything sign-in needs."
  lead: "One identity server for people, apps, command lines and agents."
  items:
    - {kicker: "Sign-in", title: "Passkeys and MFA.", text: "Passkeys, TOTP with recovery codes, risk-based step-up, email verification and self-service password reset.", href: "passkeys/", wide: true, dark: true}
    - {kicker: "Standards", title: "OpenID Connect.", text: "Code with PKCE, refresh rotation with reuse detection, rotating signing keys, device flow and DPoP.", href: "own-idp-roadmap/", link: "See every standard"}
    - {kicker: "Kubernetes", title: "Declare it once.", text: "One IdentityPlane resource becomes the server, a CloudNativePG database, certificates and ingress.", href: "architecture/"}
    - {kicker: "Apps", title: "Clients from a manifest.", text: "An OIDCClient resource or an Ingress annotation gives an app its client and Secret.", href: "oidcclient-crd/"}
    - {kicker: "Haven Guard", title: "Catch risky settings.", text: "31 deterministic rules, drift detection and SARIF output for CI.", href: "security-posture/"}
    - {kicker: "Agents and CLIs", title: "Built for automation.", text: "Device flow, delegated agent tokens, workload identity and an MCP server that is read-only by default.", href: "agents/", wide: true}
    - {kicker: "Time Machine", title: "Undo a bad change.", text: "Recovery points per realm, a drift diff and a previewable undo.", href: "time-machine-undo/"}
    - {kicker: "Federation", title: "Bring your directory.", text: "Upstream OpenID providers, SCIM 2.0 provisioning and a Keycloak import.", href: "federation/"}
    - {kicker: "Operations", title: "One console.", text: "Realms, users, clients, sign-in activity, access review, Prometheus metrics and an audit stream.", href: "console/", wide: true}
  note: "Haven is young. Some features are covered by unit tests only, not against third-party products."
  note_href: "proof-levels/"
  note_link: "See what backs each one."
steps:
  title: "Three steps."
  items:
    - {title: "Declare", text: "Write one IdentityPlane: hostname, database, replicas and the first realm."}
    - {title: "Reconcile", text: "The controller builds PostgreSQL, the identity server, certificates and ingress."}
    - {title: "Sign in", text: "Point apps at your issuer and run it day to day from the console."}
cta:
  title: "Try it without a cluster."
  lead: "haven-idp dev runs on your machine with a test user and no database."
  actions:
    - {label: "Quick start", href: "quick-start/"}
    - {label: "Read the FAQ", href: "faq/", variant: secondary}
footnotes:
  - {marker: "1", text: "Published images and charts exist only for versions listed on the GitHub Releases page; otherwise build from source. Per-feature status and the honest not-yet lists are in the identity-server status table.", href: "own-idp-roadmap.md", href_label: "See the status table."}
  - {marker: "2", text: "IdentityPlane and OIDCClient are the two custom resources the controller reconciles; the controller builds the database, identity server, certificates and ingress from one IdentityPlane.", href: "architecture.md", href_label: "See Architecture."}
  - {marker: "3", text: "Haven Guard's rule table lists HAVEN001 through HAVEN031 across critical/high/medium/low severity.", href: "security-posture.md", href_label: "See Security posture."}
  - {marker: "4", text: "The CLI (./cli/haven) covers deploy, status, open, doctor, admin and backup; Makefile targets wrap the common ones.", href: "cli.md", href_label: "See CLI."}
---

Haven is a private-cloud identity product: its own Go OIDC identity server, `haven-idp`, with an HA PostgreSQL database managed by CloudNativePG, deployed and operated as one plane. These docs cover how to deploy it, operate it day-to-day, and how the pieces fit together. Coming from another identity server? See [Migrate from Keycloak](migrate-from-keycloak.md).

**Published site:** [zyvorai.github.io/zyvor-haven](https://zyvorai.github.io/zyvor-haven/) · **Preview locally:** `make docs-serve`

> **Convention:** run every command from the Haven repo root (the directory that contains `Makefile`, `cli/haven`, and `scripts/`).

## The custom resources

<div class="compare-cards" markdown="1">

- **IdentityPlane**
  The root object. One plane is one `haven-idp` Deployment + one PostgreSQL cluster + how the world reaches them: profile, database, identity-server replicas and resources, exposure, and the bootstrap realm all live here.
- **OIDCClient**
  An app registration that belongs to a realm. The controller creates the client in `haven-idp` and writes a Secret the workload can mount (`client-id`, `client-secret`, `issuer`). See [OIDCClient CRD](oidcclient-crd.md).
- **Realms as code**
  Realm settings, roles and groups are declared in a YAML file and applied with `haven-idp plan` / `apply`, with Guard in the loop. See [Config as code](config-as-code.md).

</div>

---

## Documentation map

### Operations

| Doc | Contents |
|---|---|
| [Getting started](getting-started.md) | Choose a deployment path (no cluster, dev, production) |
| [Runbook](runbook.md) | Install operators, deployment paths, day-2 ops, failure cheatsheet |
| [Lab host](lab-host.md) | Notes on the shared lab machine and OIDC wiring |
| [Console](console.md) | Routes, auth modes, local UI dev |
| [Tutorials](tutorials.md) | Console recipes: realms, clients, passwords |
| [CLI](cli.md) | `./cli/haven` commands and Makefile targets |

### Design

| Doc | Contents |
|---|---|
| [Architecture](architecture.md) | CRDs, reconcile order, profiles, trust model |
| [UX](ux.md) | Command Deck, deploy wizard, visual language |
| [Private cloud](private-cloud.md) | Zeus OS mapping, platform SSO catalog, tenancy |
| [Roadmap](roadmap.md) | What is built, what is next |

### Deploy overlays (in-tree)

| Path | Contents |
|---|---|
| [production-overlay.md](production-overlay.md) | Production prerequisites: secrets, TLS, backups |
| [backups.md](backups.md) | Backup object store setup |

---

## Deployment paths at a glance

```mermaid
flowchart LR
  subgraph nocluster["No cluster"]
    D["haven-idp dev"] --> E["Issuer URL + test user"]
  end

  subgraph overlays["Kustomize overlays"]
    A[install operators] --> B[make dev]
    B --> C[make wait / doctor / admin]
  end

  subgraph controller["Controller"]
    F[IdentityPlane CR] --> G[haven-controller reconciles]
    G --> H[CNPG + haven-idp + certs + ingress]
  end
```

| Path | Status | Entry point |
|---|---|---|
| **Try it, no cluster** | Supported | `go build -o haven-idp ./cmd/haven-idp && ./haven-idp dev` |
| **Dev overlay** | Supported | `make dev`: see [runbook Path B](runbook.md#path-b) |
| **IdentityPlane CR + controller** | Deployed on k3s | [deploy-native.md](deploy-native.md) |
| **Production overlay** | Shape only | [production-overlay.md](production-overlay.md) |

---

## External references

- [Haven manual](https://zyvor.dev/docs/haven-manual) — user-facing docs on zyvor.dev
- [Common workflows](https://zyvor.dev/docs/haven-manual/workflows)
- [Page-by-page guides](https://zyvor.dev/docs/haven-manual/pages)
- [Contributing](contributing.md) — dev setup, doc conventions, PRs
