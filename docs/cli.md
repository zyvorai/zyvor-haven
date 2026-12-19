---
hero:
  eyebrow: CLI
  title: Haven CLI
---

The `./cli/haven` script is a thin operator over IdentityPlane CRs and the compose path. Use it for status checks, admin credentials, backups, and preflight diagnostics.

All commands default to plane **`platform`** in namespace **`identity`**.

---

## Audit CLI

`go run ./cmd/haven-audit` runs offline against realm exports and needs no cluster:

```bash
go run ./cmd/haven-audit --input realm.json [--policy policy.json] [--waivers waivers.json] [--known known.json | --write-known known.json] [--format text|json|sarif|markdown|junit] [--fail-on high]
go run ./cmd/haven-audit diff before.json after.json [--format text|json|markdown] [--ignore GLOB]...
go run ./cmd/haven-audit rules [--format text|json|markdown]
go run ./cmd/haven-audit explain HAVEN029
go run ./cmd/haven-audit access-review --input snapshot.json [--break-glass RE2] [--fail-on high|none]
```

See [Security posture](security-posture.md), [Policy as code](policy-as-code.md) and [Access review](access-review.md). Inputs are capped at 64 MiB.

## Commands

```bash
./cli/haven deploy -f plane.yaml
./cli/haven status  [name] [-n namespace]
./cli/haven open    [name] [-n namespace]
./cli/haven doctor  [name] [-n namespace]
./cli/haven backup  [name] [-n namespace] [--now]
./cli/haven admin   [name] [-n namespace]
```

### `deploy`

Apply an IdentityPlane (or other) manifest:

```bash
./cli/haven deploy -f config/samples/identityplane-dev.yaml
```

### `status`

Print IdentityPlane status (if present), the `haven-idp` Deployment, Service and PodDisruptionBudget, the CNPG cluster, the issuer URL and the command that reads the admin secret:

```bash
./cli/haven status
./cli/haven status my-plane -n tenant-a
```

### `open`

Print the issuer, account and console URLs from the CR or ingress, and the CNPG phase:

```bash
./cli/haven open
```

### `doctor`

Preflight: CRDs, operator deployments, objects and pods in the namespace, the `IdentityProviderReady` condition, CNPG phase. Exits non-zero if required CRDs are missing.

```bash
./cli/haven doctor
```

Run this first during any incident — see [Runbook → Failure cheatsheet](runbook.md#failure-cheatsheet).

### `admin`

Print the bootstrap admin user (`admin`) and the `kubectl` command that reads its password from secret `<name>-idp` (key `admin-password`). Pass `--show-secret` to print the password itself:

```bash
./cli/haven admin
```

Equivalent to `make admin`.

### `backup`

List backups, or request an on-demand volume snapshot:

```bash
./cli/haven backup platform -n identity          # list
./cli/haven backup platform -n identity --now    # snapshot now
```

Volume snapshots require a StorageClass with a snapshotter. For object-store backups, configure CNPG separately — see [backups.md](backups.md).

---

## Makefile targets

| Target | Action |
|---|---|
| `make crds` | Apply Haven CRDs |
| `make operators` | Run `deploy/operators/install.sh` |
| `make dev` | Apply dev overlay (includes CRDs) |
| `make prod` | Apply prod overlay (read prod README first) |
| `make wait` | Wait for plane readiness |
| `make doctor` | `./cli/haven doctor platform -n identity` |
| `make admin` | Print how to read the bootstrap admin password |
| `make samples-dev` | Apply the dev IdentityPlane sample (needs the controller) |
| `make secrets-prod` | Generate production secrets |
| `make ui-install` | `npm install` in `ui/web` |
| `make ui-dev` | Vite dev server |
| `make ui-build` | Build SPA into `cmd/haven-console/dist` |
| `make console-build` | Build `bin/haven-console` |
| `make console-run` | Run local console binary |
| `make controller-build` | Build `bin/haven-controller` |

---

## Remote deploy script

`./scripts/deploy-remote.sh <host> [user] [--quick] [--uninstall]` deploys the console to a remote k3s host over NodePort (`HAVEN_NODE_PORT` default `30742`, `HAVEN_IMAGE_TAG` default `dev`). It predates `haven-idp`: it is not wired to the identity server's Admin API settings and has not been verified against a haven-idp plane. For a plane with the console, use the Helm path in [deploy-native.md](deploy-native.md).

See [lab-host.md](lab-host.md).

## `haven-idp client`

`haven-idp client products` lists the supported products and `haven-idp client create --product NAME --base-url URL` registers one as an OIDC client and prints its settings. The generated secret is written to a 0600 file. See [Zyvor product integrations](integrations/README.md).

Each product preset also sets a small built-in logo on the client (the sign-in, consent, device and sign-out pages show it instead of a generated initial). `--logo-file PATH` uses your own PNG, JPEG, WebP or SVG instead (at most 64 KB; it is uploaded to Haven, never loaded from a URL, and checked before anything is created); `--no-logo` skips the built-in one. With `--update` the built-in logo is set only when the client has none, while `--logo-file` replaces the current one. See [Per-client logo](branding-and-i18n.md#per-client-logo).
