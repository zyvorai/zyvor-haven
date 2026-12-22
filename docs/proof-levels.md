# Proof levels

What each claim in the README and docs is backed by, established from the tests and the CI workflow in this repository (`.github/workflows/ci.yml`), not from what the feature pages say about themselves. Where the evidence is unclear the row says `documented only`.

## The levels

| Level | Meaning |
|---|---|
| `CI-tested` | A job in CI runs the real thing (a real binary, browser or tool) on every pull request and fails the build when it breaks. |
| `unit-tested` | Go tests run by CI (`go test -race ./...`) cover it with `httptest`, fakes, software-generated tokens or an in-memory store. No real counterpart (provider, authenticator, cluster, third-party product) is involved. |
| `run live by hand (date)` | A person ran it against the real thing once. Not repeated in CI, so it can rot. The date is given when the repository records one; `date not recorded` means the page says "live-tested" or "deployed" without a date. |
| `documented only` | Described in the docs. No test or recorded run backs it. |

A row names its **strongest** level first, then what is not covered. Most rows have `unit-tested` underneath a manual run.

Things CI does **not** do, which matter when reading the table:

- The PostgreSQL store tests (`internal/idp/store/pgstore`) skip unless `HAVEN_TEST_PG_DSN` is set, and CI does not set it. CI runs the shared store tests against the in-memory store only. The README line "the store suite runs against real PostgreSQL" describes a manual run.
- The controller integration test (`internal/controller/oidcclient_integration_test.go`) skips unless `HAVEN_IDP_INTEGRATION=1`. CI does not set it.
- `hack/k3s-e2e` (a full deploy on k3s) is manual. No workflow runs it.
- The UI unit tests (`npm test`, vitest) are not run by CI. The `UI` job runs `tsc --noEmit` and `vite build`. The `Console smoke (Playwright)` job is the browser test.
- The macOS job is not a required check and is flaky; see [contributing.md](contributing.md).

## Identity server

| Feature | Proof level | Evidence and gaps |
|---|---|---|
| Authorization code with PKCE, tokens, discovery, JWKS, refresh rotation, introspection, revocation, `client_credentials` | `CI-tested` | The Playwright smoke job signs in to `haven-idp dev` through the console. The protocol itself is covered by handler tests in `internal/idp/oidc`. No third-party conformance suite was run. |
| Native identity server on Kubernetes (Postgres, HA signing keys, two replicas, login/logout, upgrade over live data) | `run live by hand (date not recorded)` | `hack/k3s-e2e` on a k3s host ([own-idp-roadmap.md](own-idp-roadmap.md): "deployed (k3s)"). Not in CI. |
| PostgreSQL store | `run live by hand (date not recorded)` | Store suite run against PostgreSQL by hand; CI runs it against the memory store only (see above). |
| Passwords (Argon2id), lockout, sessions, SSO session limits, logout (RP-initiated, back-channel, front-channel) | `unit-tested` | Handler tests. [own-idp-roadmap.md](own-idp-roadmap.md) records live runs against the dev binary, undated. |
| Email verification, password reset, email change | `unit-tested` | Tests use a fake mail sender. No real mail server or client. |
| TOTP with recovery codes | `unit-tested` | |
| Passkeys (WebAuthn), fallback, step-up | `unit-tested` | Software authenticators. A headless-Chrome virtual authenticator was run by hand (date not recorded). No real platform authenticator, phone or hybrid flow. |
| Account console (self-service) | `unit-tested` | Run by hand against the dev binary (date not recorded). |
| Branding, email templates, English/German/Hindi | `unit-tested` | Translations are machine-generated and unreviewed. |

## Protocol extensions

| Feature | Proof level | Evidence and gaps |
|---|---|---|
| Device flow (RFC 8628) and the `haven` CLI | `unit-tested` | CLI tests run against a fake RFC 8628 server; also run end to end against `haven-idp` by hand (date not recorded). |
| CIBA | `unit-tested` | Handler tests. [ciba.md](ciba.md) states it was not run against a CIBA conformance suite. |
| DPoP (RFC 9449) | `unit-tested` | Proofs produced by this repository's own code; no independent DPoP client library ([dpop.md](dpop.md)). |
| FAPI building blocks: PAR, JAR, RAR | `unit-tested` | Not conformance-tested and not certified ([fapi-par-jar-rar.md](fapi-par-jar-rar.md)). |
| Client authentication: `private_key_jwt`, mutual TLS, certificate-bound tokens | `unit-tested` | Software keys; no real reverse proxy or client library. |
| Dynamic client registration, client ID metadata documents, consent | `unit-tested` | Not run against a real MCP client ([mcp-clients-and-consent.md](mcp-clients-and-consent.md)). |
| Resource indicators (RFC 8707), step-up `acr` (RFC 9470) | `unit-tested` | No third-party resource server. |
| Workload identity (RFC 8693 / 7523) | `unit-tested` | Software-signed tokens. |
| Cloud federation (AWS, GCP, Azure) | `unit-tested` | Haven side only. No cloud account was used; the cloud-side snippets are unreviewed examples ([cloud-federation.md](cloud-federation.md)). |
| Agent identities (delegated `act` tokens) | `unit-tested` | Software tokens, no real MCP client or server ([agent-identities.md](agent-identities.md)). |
| Kubernetes API server login (`kube-config`, `groups` claim) | `run live by hand (date not recorded)` | Real kube-apiserver and etcd 1.34.1 on one machine. The kubeadm and k3s snippets were only parsed as YAML ([kubernetes-login.md](kubernetes-login.md)). |
| Shared Signals (CAEP/RISC) | `unit-tested` | Own test receiver and `curl`; no commercial receiver ([shared-signals.md](shared-signals.md)). |

## Federation, provisioning and migration

| Feature | Proof level | Evidence and gaps |
|---|---|---|
| Federation connectors (OIDC upstreams, Google, Microsoft Entra ID) | `unit-tested` | `internal/idp/upstream` tests run against a fake upstream provider. No real Google or Entra tenant is recorded. Treat the Google and Entra specifics as `documented only`. |
| SCIM 2.0 users and groups | `unit-tested` | `scim_test.go`, `scim_filter_test.go`. No real Okta or Entra provisioning client ([own-idp-roadmap.md](own-idp-roadmap.md)). |
| Keycloak import (`haven-idp import-keycloak`) | `unit-tested` | `internal/idp/kcimport` tests on converter inputs. No recorded run against an export from a real Keycloak server. [migrate-from-keycloak.md](migrate-from-keycloak.md) still says no converter is verified end to end for partial exports. |
| Config as code, Time Machine, undo, Guard gate, time-boxed access | `unit-tested` | Tests under `internal/idp/configcode`, `internal/idp/admin`, `internal/api`. |

## Deployment and operations

| Feature | Proof level | Evidence and gaps |
|---|---|---|
| Helm chart: lint, package, render | `CI-tested` | The `Release consistency` job runs `helm lint --strict`, `helm package` and `helm template`; `internal/deploytest` renders the chart with `helm template` and checks the objects. |
| Helm install on a real cluster | `run live by hand (date not recorded)` | The k3s deploy script is not the Helm chart. Treat a `helm install` of the published chart on a real cluster as unproven in this repository; see [install-helm.md](install-helm.md). |
| `IdentityPlane` / `OIDCClient` controller | `run live by hand (date not recorded)` | Deployed on k3s ([oidcclient-crd.md](oidcclient-crd.md)). In CI only against the fake client. |
| Ingress-annotation registration | `unit-tested` | Fake client only ([ingress-registration.md](ingress-registration.md)). |
| NetworkPolicies, Pod Security `restricted`, RBAC | `unit-tested` | `internal/deploytest` and controller tests inspect the rendered objects; the k3s run exercised them once. |
| macOS: launchd service, Keychain, installer package | `CI-tested` (not required, flaky) | The `macOS` job runs the Darwin tests, builds both architectures and an unsigned `.pkg`. The user LaunchAgent was run for real on one Mac (date not recorded); the system LaunchDaemon `sudo` path and Intel were not run ([macos.md](macos.md)). |
| Metrics, audit stream, Prometheus rules | `unit-tested` | Metrics tests in `cmd/haven-idp` and `internal/idp/obs`. No Prometheus server in CI. |

## Console, CLIs and agents

| Feature | Proof level | Evidence and gaps |
|---|---|---|
| Console (sign in, every top-level page, sign out) | `CI-tested` | `Console smoke (Playwright)`: real `haven-idp dev` and console, headless Chromium. It is read-only; it does not create or delete anything. |
| Console UI components | `unit-tested` | vitest in `ui/web/src/test`, run by hand: CI does not run it. |
| Haven Guard (`haven-audit`, posture scoring, SARIF), policy as code, realm diff, Access Review | `unit-tested` | `internal/posture`, `internal/policy`, `internal/realmdiff`, `internal/accessreview`, `cmd/haven-audit`. |
| `haven mcp serve` (MCP server for agents) | `unit-tested` | `internal/mcp`. Not recorded against Claude Code, Claude Desktop or Cursor ([mcp.md](mcp.md)). |

## Zyvor product integrations

Haven as the OIDC provider for the other Zyvor products. Dates come from the product repositories' own notes. See [sso-for-zyvor-products.md](sso-for-zyvor-products.md).

| Product | Proof level | Evidence and gaps |
|---|---|---|
| Veyron | `run live by hand (2026-12-19, 2026-12-20)` | Browser sign-in with Haven's ES256 ID token, roles through a claim mapping; the v0.7.1 release binary signed in on 2026-12-20 against a stub Kubernetes API. Not the published container image, not a production Haven. |
| Kairon (kairon-ui) | `run live by hand (2026-12-19)` | Local run against `haven-idp dev`; session issued with `isAdmin=true`. No real cluster behind it. The sign-out-at-Haven option (RP-initiated logout) was not run against a Kairon build that has it ([integrations/kairon.md](integrations/kairon.md)). |
| FluxVM Studio | `run live by hand (date not recorded)` | FluxVM 0.4.36: Haven's ES256 tokens accepted, an ID token with `fluxvm_role=admin` gives admin. Studio itself has no OIDC login. |
| FluxVM fleet console (`fluxvm-agent central` SSO) | `documented only` | FluxVM implements OIDC sign-in there, but no run with Haven is recorded. |
| Kryton | `run live by hand (date not recorded)` | [integrations/kryton.md](integrations/kryton.md). |
| Grafana, Argo CD | `documented only` | Client presets exist; nobody ran a sign-in ([integrations/README.md](integrations/README.md)). |

## Keeping this page honest

When you add a test, a CI job or a manual run, change the row in the same pull request. Moving a row up needs a test or a dated run you can point to; moving it down needs a reason.
