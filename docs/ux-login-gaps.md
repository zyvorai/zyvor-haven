# Sign-in and account gaps: findings and fixes

Ranked by user or security value. "Fixed" means this change; "Open" is left for a decision.

| # | Gap | Status |
|---|---|---|
| 1 | The console OIDC callback made **every** user of the realm an admin. | Fixed: `HAVEN_OIDC_ADMIN_GROUPS` / `HAVEN_OIDC_ADMIN_ROLES` gate access (`no_access` otherwise). **Default is closed**: with both unset, SSO sign-in is refused (`admin_not_configured`) unless the local-development opt-in `HAVEN_CONSOLE_ALLOW_ANY_USER=true` is set and the identity server is a loopback host; see [console.md](console.md#who-may-sign-in). |
| 2 | The console session token travelled in the callback **query string** (history, logs, Referer). | Fixed: it is handed over in the URL fragment (`/login#haven_token=...`) and removed from the address bar at once. |
| 3 | The console password login had no brute-force guard, no audit trail. | Fixed: 5 failures in 10 minutes pause that user and address for 10 minutes (429 + `Retry-After`); every sign-in event is logged with `audit=true`. |
| 4 | The hosted login had no per-address limit across usernames (spraying). | Fixed: 40 password attempts per address per 10 minutes (429); it fails open if the store errors. |
| 5 | Signing out of the console left the Haven session, so "Sign in with Haven" signed straight back in. | Fixed: `HAVEN_OIDC_IDP_LOGOUT=true` ends the Haven session too (RP-initiated logout). |
| 6 | SSO errors were plain text pages. | Fixed: the console shows a friendly message for each `sso_error` code; details only in the log. |
| 7 | Opening the account console (or the passkey / two-step pages) without a session gave a dead end "sign in to an application first". | Fixed: a GET redirects to a normal sign-in and returns to the page; a POST still gets 401. |
| 8 | A user did not know which product they were signing in to, or what a failed attempt costs. | Fixed: "Sign in to {product}" with a tile or the realm logo, realm name, and the lock-out hint after a bad password. |
| 9 | Passkey sign-in was an afterthought below the password form. | Fixed: passkey first (primary button, conditional UI autofill) with the password form as the clear fallback. |
| 10 | Error pages gave no next step. | Fixed: alert styling, `role=alert`, "close this page or go back to the application". |
| 11 | Veyron cannot verify Haven tokens (RS256 only; Haven signs ES256). | Open: see [integrations](integrations/README.md). |
| 12 | Haven cannot add custom claims (FluxVM role). | Open. |
| 13 | A per-client logo field does not exist; the tile uses the client's initial. | Open (needs a schema change). |
| 14 | German and Hindi strings are machine-generated. | Open: have a native speaker review. |
