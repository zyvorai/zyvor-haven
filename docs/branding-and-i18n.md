# Branding, email templates and languages

Each realm of haven-idp can have its own name, accent colour, logo and footer links on the sign-in pages, its own
wording for the emails it sends, and a default language. The pages and emails exist in **English, German and
Hindi**. Everything here is optional: a realm that sets nothing looks and reads exactly as before.

!!! warning "Translation quality"
    The German and Hindi texts are **machine-generated** (written by an AI model) and have **not been reviewed by a
    native speaker**. Treat them as a draft: have someone who reads the language check them before real users do,
    especially the security warnings on the approval pages. English is the source text. Corrections go in
    `internal/idp/i18n/catalog_de.go` and `catalog_hi.go`.

## Branding

Set with the Admin API; the whole record is replaced on each `PUT`.

```bash
curl -X PUT "$IDP/admin/v1/realms/acme/branding" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "displayName": "Acme Cloud",
    "accentColor": "#0a6644",
    "accentColorDark": "#66ddaa",
    "logoLight": "<svg viewBox=\"0 0 120 32\"><rect width=\"32\" height=\"32\" rx=\"8\" fill=\"#0a6644\"/></svg>",
    "supportUrl": "https://help.acme.example/",
    "privacyUrl": "https://acme.example/privacy",
    "termsUrl": "https://acme.example/terms",
    "defaultLocale": "de"
  }'
```

| Field | Rule |
|---|---|
| `displayName` | replaces the realm's display name on pages and in emails; at most 64 characters, one line, no invisible formatting characters, no `://`, `@`, `<` or `>` |
| `accentColor` | `#rrggbb`; links and button fills in light mode. Must reach a contrast of **4.5:1 against the white card**, otherwise `400` |
| `accentColorDark` | optional, `#rrggbb`, 4.5:1 against the dark card (`#1d1d1f`). Left empty, a lighter shade of the accent is derived (`effectiveAccentColorDark` in the response) |
| `logoLight`, `logoDark` | inline SVG source, see below; `logoDark` is optional and needs `logoLight` |
| `supportUrl`, `privacyUrl`, `termsUrl` | absolute `https` URLs, printable ASCII, no user name or password |
| `defaultLocale` | `en`, `de`, `hi` or empty |

One colour cannot be readable on both a white and a near-black background (it would need to be darker than one
limit and lighter than another), which is why dark mode has its own value. Button labels are white or black,
whichever reads better, and hover and pressed shades move away from the label colour, so they are never less
readable than the accent.

The logo takes the place of the page's illustration. The links appear at the foot of the card.

### Logos: why a strict SVG subset

Logos are **SVG only, a small subset, rebuilt by the server**. PNG is not accepted.

* The pages are served with `Content-Security-Policy: default-src 'none'; style-src 'nonce-…'`. Showing an image
  file, from this server or as a `data:` URI, would need a new `img-src` permission. An `<svg>` element that is part
  of the document needs **none**, so branding does not change the policy at all.
* Sanitising SVG is risky when the idea is to delete the bad parts of somebody's file. haven-idp does not do that.
  It parses the upload and **writes a new document** from a closed vocabulary. Anything outside it rejects the
  whole upload.

| Allowed | |
|---|---|
| elements | `svg` (root, `viewBox` required), `g`, `path`, `rect`, `circle`, `ellipse`, `line`, `polyline`, `polygon` |
| geometry | `d`, `points`, `x`, `y`, `width`, `height`, `rx`, `ry`, `cx`, `cy`, `r`, `x1`, `y1`, `x2`, `y2` |
| presentation | `fill`, `stroke` (`none`, `currentColor`, `#rgb`, `#rrggbb`), `stroke-width`, `stroke-linecap`, `stroke-linejoin`, `stroke-miterlimit`, `fill-rule`, `clip-rule`, `opacity`, `fill-opacity`, `stroke-opacity`, `transform` |
| limits | 16 KiB, 200 elements, 8 levels |

Refused, among others: scripts, event handlers, `style` and `class`, `id`, gradients and anything else that uses
`url(#…)`, links, `use`, `image`, `foreignObject`, animation, text, other namespaces, DOCTYPE, entities and
processing instructions. Comments are dropped. If your drawing program writes `style="fill:…"`, export with
presentation attributes (for example "SVG 1.1, styling: presentation attributes") and convert text to outlines.

The server stores the rebuilt form and **validates it again** each time a page is rendered.

## The Haven mark and the "Secured by Haven" footer

Haven has its own logomark: a shield with a keyhole, in the blue to violet of the page glow. The files live in [`docs/assets/brand/`](assets/brand/mark.svg): `mark.svg` (full colour), `mark-mono.svg` (one colour, for print and stamps), `wordmark.svg` and `wordmark-dark.svg` (mark plus hand-drawn lettering, for light and dark backgrounds), `favicon.svg` and `social-card.svg` (1200 x 630). Everything is plain SVG paths: no fonts, no images, no scripts.

| Where | What it shows |
|---|---|
| Account pages (`/account`) | the Haven mark on its gradient tile, in place of a realm logo |
| Sign-in, consent, device, logout and step pages | the application's tile (or the realm logo) as before, and a small "Secured by Haven" line with the mark at the bottom of the card |
| Playground (`/dev/`), console, docs site, README | mark or wordmark, plus the SVG favicon |

The footer is inline SVG and text, so the pages' Content-Security-Policy is unchanged (still no images, no scripts). The text is translated through the catalogue key `Secured by Haven`. The hosted pages carry no `<link rel="icon">`, because that would need `img-src` in their policy; browsers show the default icon there.

Before (left) and after (right), light theme, and the account overview:

| Before | After |
|---|---|
| ![Sign-in page before](assets/screenshots/login-before.jpg) | ![Sign-in page after](assets/screenshots/login-after.jpg) |

![Account overview](assets/screenshots/account-after.jpg)

### What is per realm and what is per application

Branding (accent colours, logo, name, support links) belongs to the **realm** and applies to every application that signs in through it. An **application** (OIDC client) can additionally have its own **logo**, see [Per-client logo](#per-client-logo). Without one, an application gets a tile with the first letter of its name on a gradient picked from its client id, so it always looks the same, and a realm logo replaces that tile. On the sign-in page the order is: the client's logo, else the realm logo, else the tile.

### Per-client logo

A client can carry a logo that the hosted pages show for it: the sign-in page (in place of the tile), the consent page, the device approval page and the sign-out confirmation. The account sign-in and pages that are not about one application keep their illustration.

**It is an uploaded image, never a URL.** A logo is a PNG, JPEG, WebP or SVG of at most **64 KB** that you give to Haven; Haven stores it and serves it itself from the page's own origin. The browser is never told to load an image from another site, because that would let whoever owns a client make your sign-in page contact a third party (a privacy leak for every user) and would need an open `img-src` in the page policy.

| | |
|---|---|
| Set it | Admin API: `"logo": "data:image/png;base64,..."` on `POST`/`PUT .../clients`; CLI: `haven-idp client create --logo-file PATH`; Kubernetes: `OIDCClient.spec.logo` (same data URI); console: the logo field of the client form, with a live preview |
| Update semantics | on `PUT`, an omitted `logo` keeps the current one, `"logo": ""` removes it; `GET` returns the read-only `logoUri` (`/realms/{realm}/clients/{clientId}/logo?v=HASH`), never the image |
| Served from | `GET /realms/{realm}/clients/{clientId}/logo` (no credentials needed: it is shown to people who are not signed in yet); `404` when the client or the logo does not exist |
| Formats | PNG, JPEG, WebP: recognised by their first bytes, not by the declared type or a file name; at most 1024 x 1024 pixels; PNG and JPEG are decoded once to prove they are real images. SVG: see below |
| Size | 64 KB for the stored image (an SVG is measured after it was rebuilt); the Admin API takes it as a base64 data URI of about 87 KB |
| Fallback | no logo, a store without logo support, or a stored value that no longer validates: the generated initial tile |
| Audit | `ADMIN_UPDATE client-logo <clientId> <type> <n> bytes` and `... removed`; the image is never logged |

**SVG is rebuilt, not cleaned.** Like the realm logo, an uploaded SVG is parsed and a new document is written from a closed vocabulary; anything else rejects the upload with a message naming it. Allowed: `svg`, `g`, `defs`, `path`, `rect`, `circle`, `ellipse`, `line`, `polyline`, `polygon`, `linearGradient`, `radialGradient`, `stop` (and `title`/`desc`, whose text is dropped), with presentation attributes, numeric geometry, `#rgb`/`#rrggbb` colours and `url(#id)` references to a gradient **in the same file**. Rejected: `script`, event handlers (`onload`, `onclick`, ...), `style` and `class`, `image`, `use`, `foreignObject`, text, `href`/`xlink:href`, any reference to another file or URL, other namespaces, DOCTYPE and entities, processing instructions. Unlike the realm logo it may use gradients, so a product's own mark can be used unchanged.

**Serving.** The response is `Content-Type` of the stored type, `X-Content-Type-Options: nosniff`, `Cache-Control: public, max-age=31536000, immutable` with a content-hash `ETag` (and `?v=HASH` in the URL, so a changed logo is fetched at once; `If-None-Match` gets `304`), `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer` and its own strict policy: `default-src 'none'; sandbox; frame-ancestors 'none'` (an SVG additionally `style-src 'unsafe-inline'`). The stored bytes are validated again before they are sent, so a tampered database row answers `404`.

**Page policy.** The hosted pages' `Content-Security-Policy` is `default-src 'none'` plus a nonce'd `style-src`. A page that shows a client logo (and only that page) gets `img-src 'self'` added: images from the same origin, nothing else (no `data:`, no hosts). Pages without a client logo keep the policy they had. The `<img>` has `alt=""` because the application's name is in the heading.

**Dynamic registration and CIMD.** A `logo_uri` in a dynamic client registration (RFC 7591) is kept as metadata and returned as before, but Haven does **not** fetch it and no hosted page shows it. Only an administrator can give a client a logo. (The same holds for the `logo_uri` of a client ID metadata document.)

**Products.** `haven-idp client create --product kryton|kairon|veyron|fluxvm` sets a small built-in logo for the product (Kryton: its orange hexagon mark; the other three are simple original marks of about 0.5 KB each), when the client is created and with `--update` when the client has none. See [integrations](integrations/README.md).

## Email templates

A realm can replace the wording of any email, per language. Where it has none for a language, the built-in wording
in **that language** is used (a custom English template is not shown to a German reader).

| `kind` | Variables | Link |
|---|---|---|
| `verify_email` | `realm`, `username`, `link`, `hours` | required |
| `reset_password` | `realm`, `username`, `link`, `hours` | required |
| `change_email` (to the new address) | `realm`, `username`, `link`, `hours` | required |
| `password_changed` | `realm`, `username`, `when`, `via` | never |
| `email_change_requested` (to the old address) | `realm`, `username`, `new_email` (masked), `when` | never |
| `email_changed` (to the old address) | `realm`, `username`, `new_email` (masked), `when` | never |
| `ciba_approval` | `realm`, `username`, `link`, `client`, `binding`, `scope`, `resources`, `minutes` | required |

A template has a `subject`, a `text` body and an optional `html` body. SMTP stays **one per deployment**
([email-and-password-reset.md](email-and-password-reset.md)).

```json
{
  "subject": "{{realm}}: Passwort zurücksetzen",
  "text": "Hallo {{username}},\n\nöffnen Sie diesen Link (gültig {{hours}} Std.):\n\n{{link}}\n",
  "html": "<p>Hallo {{username}},</p><p><a href=\"{{link}}\">Neues Passwort wählen</a></p>"
}
```

### What is checked at upload (and again before sending)

* **No template execution.** The only syntax is `{{name}}`. It is replaced once; a value that looks like a
  placeholder stays as typed. There are no conditionals, loops, functions or fields, and a template can only name
  the variables of its kind, so nothing else (settings, secrets, tokens, other users) is reachable.
* **Links only to our own URLs.** The only link is `{{link}}`, which the server fills. The literal text may not
  contain anything a mail program would turn into a link or address: `://`, `//host`, `www.`, `name.tld`,
  IP addresses, `mailto:`, `tel:`, `@`. Variables count as words, so `evil.{{realm}}` is refused. Entities,
  full-width letters, ideographic full stops and zero-width joiners are folded before the check. `{{link}}` must
  stand alone, separated by white space or a tag.
* **HTML is formatting only:** `html`, `head`, `body`, `title`, `meta charset`, headings, paragraphs, lists,
  tables, `a`, `span`, `div`, `strong`, `em`, `b`, `i`, `u`, `s`, `small`, `code`, `pre`, `blockquote`, `br`, `hr`.
  No images, scripts, `style` elements, forms, frames, comments or event handlers. `href` must be exactly
  `{{link}}`. `style` attributes take plain colours, sizes, spacing and fonts (no functions such as `url()`).
* Values are HTML-escaped in the HTML body. Control and bidirectional-override characters are refused.
* Limits: subject 200 characters, text 16 KiB, HTML 64 KiB.

The address check is deliberately blunt. "z. B." is fine; a sentence with a missing space after a full stop
("Hello.Bye") is refused. If a stored template ever fails validation, or cannot be loaded, the built-in wording is
sent instead and a warning is logged: a broken template never stops a password reset.

Limits of the check: values such as `{{username}}`, `{{client}}` and `{{binding}}` are filled in as they are, and a
user or application could choose a value that a mail program shows as a link (the built-in wording has the same
property). `{{binding}}` is always quoted.

### Preview and test send

* `POST …/email-templates/{kind}/{locale}/preview` returns `{source, subject, text, html}` filled with made-up data.
  With a `{subject, text, html}` body it previews that draft; without one, the stored template, else the built-in
  wording (`source` is `draft`, `custom` or `builtin`). The sample link points at this server and is not a token.
* `POST …/email-templates/{kind}/{locale}/test-send` (same optional body) mails that sample, subject prefixed
  `[Test]`, **to the address of the administrator making the call**. The request cannot name a recipient. It needs
  an administrator *user* token (a user holding `haven-admin`) whose account has an email address; service accounts
  get `409`. Limit: 10 per administrator per hour. `409` when SMTP is not configured.

## Languages

For each page the first of these that names a language we have wins:

1. `ui_locales` (OIDC, space separated, in order of preference), also from a pushed or signed authorization request;
2. the browser's `Accept-Language`, by quality value;
3. the realm's `defaultLocale`;
4. English.

Only the primary subtag matters (`de-AT` is `de`). The page carries `<html lang="…">`; discovery lists
`ui_locales_supported`. `ui_locales` is carried on the links, form targets and sign-in redirects between pages. It
is not carried in emailed links, in the redirect that returns from the sign-in step of the device and approval
flows, or into "Continue with …" beyond the authorization request itself; there the browser's language applies.

Emails sent because of what someone just did in a browser (sign-in, forgot password, reset, email change) use the
language chosen for that request; emails sent from the Admin API and CIBA approval emails use the realm's default.
There is no stored per-user language.

Layout is ready for right-to-left languages (logical CSS properties, `dir="rtl"` for `ar`, `fa`, `he`, `ur`, isolated
user-chosen names, codes and keys kept left-to-right). No right-to-left catalogue ships.

Not translated: OAuth/OIDC protocol errors (`error_description`), Admin API messages, logs, dates (ISO format, UTC),
scope names, and text that comes from configuration (realm, client and provider names).

## Adding or changing a page

The English text is the key. Missing translations show English.

```go
type myView struct {
    Nonce string
    Name  string
    L     Loc // 1. a field L
}

var myTmpl = template.Must(template.New("my").Parse(withTheme(`<!doctype html>
<html<!--loc-->><head>...<title>{{.L.T "My page"}}</title>
<!--theme--></head><body><main>
<!--hero:lock-->
<h1>{{.L.T "Hello %s" .Name}}</h1>
<p>{{.L.H "Signed in as %s." (.L.B .Name)}}</p>
</main></body></html>`)))

// in the handler, before WriteHeader:
l := p.loc(w)
```

1. Start the template with `<html<!--loc-->>` and pass it through `withTheme`. That adds `lang`/`dir`, the accent
   colours inside the one nonce'd stylesheet, the logo in place of the illustration, and the footer.
2. Give the data a field `L Loc` and set it with `p.loc(w)`.
3. Write every fixed text as `{{$.L.T "…"}}` (or `{{$.L.H "… %s …" ($.L.B x)}}` when part is bold or code).
   Messages passed from Go to `simplePage`, `errorPage`, `stepPage` and `mfaPage` are translated automatically;
   compose ones with parameters yourself: `p.loc(w).T("… %s …", name)`.
4. Add the German and Hindi lines to the catalogues.
5. Add the template to `localizedPages()` and the file to `localizedFiles` in
   `internal/idp/oidc/i18n_complete_test.go`. The tests then fail on any text left outside the catalogue.

A step page rendered through `stepPage` or `mfaPage` is already branded; only steps 3 to 5 apply. A page that skips
all of this still works: English, unbranded.

## Security properties

* The Content-Security-Policy is unchanged by branding. No `img-src`, no external resources. A client logo is the only
  thing that adds `img-src 'self'`, on the page that shows it (see [Per-client logo](#per-client-logo)).
* Colours are parsed to numbers and the CSS is formatted from those numbers; typed text never enters a stylesheet.
* Logos are rebuilt from a closed vocabulary; links must be `https`; all stored values are validated again at render
  time, so a tampered database row is ignored rather than shown.
* Languages come from a fixed list; request values are never echoed into the page.
* Email templates cannot execute anything or link elsewhere; test sends go only to the caller.
* Changes need the Admin API's authentication and are audited (`ADMIN_UPDATE|DELETE "branding …"`,
  `"email-template <kind>/<locale>"`, `ADMIN_ACTION "email-template-test …"`; content is never logged).
* A store without `core.BrandingStore` answers `501` on these routes and shows the built-in look. If branding cannot
  be loaded, pages are shown unbranded.

## Storage

PostgreSQL migration `0026_branding.sql` (`realm_branding`, `realm_email_templates`, removed with the realm).
Included in `haven-idp dev --persist` snapshots. Client logos: migration `0028_client_logo.sql` (`logo_type`,
`logo_version`, `logo` on `clients`; the bytes are kept out of the columns every client read selects, and go with the
client). A store without `core.ClientLogoStore` has no client logos.

## Not yet

* Review of the German and Hindi text by native speakers; further languages; a per-user language.
* The [account console](account-console.md) is branded but not translated (the links to it are).
* A dark-mode variant of a client logo, SVG text, a favicon, background images, custom fonts or CSS.
* The authenticator-app (TOTP) issuer name and the passkey relying-party name still use the realm's own names.
* Only the accent colour is configurable; the hero gradient and background are not.
* Branding and templates are not part of config as code (`plan`/`apply`), the realm export or the console UI, and are
  not gated by Haven Guard.
* No plural rules beyond the two fixed sentences about link lifetime; minutes use "minute(s)".

## Sign-in page

The sign-in page is headed "Sign in to {application}" with the client's logo (or a tile showing its initial, or the realm logo, if set) and "Use your {realm} account". The account sign-in is headed "Your Haven account". Headings are balanced (`text-wrap: balance`) and a long one is set slightly smaller, so a title such as "Allow access to Acme Corp" stays tidy from 320 px up. It is self-contained (no external requests), follows the light or dark preference, works down to 320 px and honours reduced motion. Passkeys come first when the browser supports them, with the password form as fallback.
