# Graphics gallery

Every picture in the Haven docs, README, hosted pages and console is original, hand-written SVG: no stock art, no external fonts, no scripts, no images loaded from elsewhere. Files are small (most under 9 KB), stay sharp at any size and carry a `<title>` and `<desc>`. Diagrams and cards follow the system light or dark setting through `prefers-color-scheme` and draw their own background, so they are readable on either page theme.

!!! note "Light and dark in the docs"
    An SVG shown through `<img>` reads the operating system setting, not the docs site toggle. Each diagram therefore has its own background panel and stays legible when the two disagree.

## Diagrams

| Diagram | File | Used in |
|---|---|---|
| Architecture: users, clients, token service, hosted pages, Admin API, console, controller, PostgreSQL | [architecture.svg](assets/diagrams/architecture.svg) | [Architecture](architecture.md), README |
| Authorization code with PKCE | [flow-auth-code-pkce.svg](assets/diagrams/flow-auth-code-pkce.svg) | [Add an app](add-an-app.md) |
| Device flow | [flow-device.svg](assets/diagrams/flow-device.svg) | [Device login](device-flow.md) |
| Passkey sign-in | [flow-passkey.svg](assets/diagrams/flow-passkey.svg) | [Passkeys](passkeys.md) |
| Token exchange and the `act` claim | [flow-token-exchange.svg](assets/diagrams/flow-token-exchange.svg) | [Agent and MCP identities](agent-identities.md) |
| Cloud federation (Haven as OIDC issuer for a cloud STS) | [flow-cloud-federation.svg](assets/diagrams/flow-cloud-federation.svg) | [Cloud federation](cloud-federation.md) |
| Claim mapper | [claim-mapper.svg](assets/diagrams/claim-mapper.svg) | [Claim mapping](claim-mapping.md) |
| Integrations map with proof levels | [integrations-map.svg](assets/diagrams/integrations-map.svg) | [Integrations](integrations/README.md), README |
| Session and logout | [flow-session-logout.svg](assets/diagrams/flow-session-logout.svg) | [SSO sessions and single logout](sso-and-logout.md) |
| Deployment topologies | [deployment-topologies.svg](assets/diagrams/deployment-topologies.svg) | [Architecture](architecture.md) |

![Haven architecture](assets/diagrams/architecture.svg)

The proof levels in the integrations map come from the pages under [integrations](integrations/README.md): green means checked end to end against the real product, blue means checked in part, grey means Haven can mint the client but nobody has verified the product against it yet.

## Icon set

45 icons on a 24px grid, 1.75 stroke, round caps and joins, one colour from `currentColor`. Each file is its own SVG in [`docs/assets/icons/`](assets/icons/user.svg); `sprite.svg` holds them all as `<symbol>`s. The console draws the same icons from `ui/web/src/components/graphics/iconPaths.ts` (a test keeps the two in step).

![The Haven icon set](assets/icons/icon-set.svg)

## README and marketing

| Asset | File | Use |
|---|---|---|
| Hero banner, light and dark | [hero-light.svg](assets/marketing/hero-light.svg), [hero-dark.svg](assets/marketing/hero-dark.svg) | README (`<picture>`) |
| Feature grid | [feature-grid.svg](assets/marketing/feature-grid.svg) | README |
| How it works strip | [how-it-works.svg](assets/marketing/how-it-works.svg) | README |
| Social card 1200x630, light and dark | [og-light.svg](assets/marketing/og-light.svg), [og-dark.svg](assets/marketing/og-dark.svg) | Link previews. PNG copies (`og-light.png`, `og-dark.png`) are for GitHub's social preview, which does not take SVG |
| Square avatar 512x512, light and dark | [avatar-light.svg](assets/marketing/avatar-light.svg), [avatar-dark.svg](assets/marketing/avatar-dark.svg) | Organisation and app avatars, with PNG copies |

![Hero banner](assets/marketing/hero-light.svg)

![Feature grid](assets/marketing/feature-grid.svg)

![How it works](assets/marketing/how-it-works.svg)

![Social card](assets/marketing/og-light.svg)

The older brand kit (mark, wordmark, favicon) stays in `docs/assets/brand/`.

## Hosted page scenes

The sign-in, consent, device, passkey, two-step, sign-out, error and account pages carry a small scene illustration. They are inline SVG written into the page by `internal/idp/oidc/spot.go`, styled by the page stylesheet with the theme colours, `aria-hidden`, and add nothing to the page policy (`default-src 'none'`, nonce'd style only: no image, no inline style attribute).

| Scene | Where it shows |
|---|---|
| `lock` | Sign-in steps and password reset |
| `check` | Approved sign-in, password updated, email confirmed |
| `shield-check` | Consent |
| `shield-code` | Two-step verification set-up and verify |
| `fingerprint` | Passkey sign-in and the passkey list |
| `envelope` | Check your email, email change |
| `door` | Sign out and signed out |
| `devices` | Device approval |
| `bell` | Out-of-band (CIBA) approval |
| `denied` | A denied sign-in |
| `compass` | Neutral notices |
| `alert` | Generic error |
| `invalid-client` | Unknown client or redirect URI |
| `expired` | Expired link or session |
| `locked` | Too many attempts |
| `no-devices`, `no-apps`, `no-agents`, `no-passkeys` | Empty lists in the account console |
| `checkup-ok`, `checkup-warn` | Security checkup score ring on the account overview |

A realm or client logo still takes the place of the step, notice and error scenes, as before; the list and checkup scenes are page content and are always shown.

## Console

The console (`ui/web`) uses the icon set (`Glyph`) in realm tabs and tables, distinct severity shapes on Guard findings (`SeverityGlyph`), illustrated empty states (`Art`, `EmptyState`), a health trend and tick strip on the Command Deck, and an illustrated 404 page. Everything is inline SVG and CSS with the design tokens: no dependency and no image file.

## Adding a graphic

Keep to the house style: system fonts only, 1.5 to 3 px strokes with round ends, the Apple blue gradient (light to deep blue, no purple or indigo) for the one accent object, theme colours rather than literals in hosted pages, a `<title>` and `<desc>` (or `aria-hidden` for decoration), and under 12 KB where you can. Check it in light and dark, and at 320 px wide.
