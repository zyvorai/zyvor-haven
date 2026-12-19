---
hero:
  eyebrow: USER GUIDE
  title: Using the Dashboard
---

Haven’s console is the day-2 identity operator surface over `haven-idp` and the CloudNativePG database behind it.

## Shell chrome

| Element | Job |
|---------|-----|
| Top navbar | Overview (Command Deck · Planes · Deploy wizard) · Identity (Realm Studio · Clients · Federation · Credentials) · Security (Guard · Access Review · Time Machine) · More (Atlas · Settings), as hover/click dropdown panels |
| Realm chip | Realm name; its dot shows whether the identity server is connected (hover for version and realm count) |
| Command palette | `⌘K` / `Ctrl+K` |
| Phone menu | Under 834px the groups move into a full-screen accordion behind a hamburger button |

Backups and Approvals are not in the nav yet (roadmap v1.1) — use Settings, Realm Studio, and Clients for day-2 work.

## Operate tips

1. Always confirm **Connected** on Deck or Settings before realm work.
2. Create realms in **Realm Studio**; mint OIDC clients under **Clients** or realm detail.
3. Persist password changes in secrets before pod restart — see [Passwords](passwords.md).
4. Never paste lab IPs into runbooks — use `<host>`.

## Related

- [Getting Started](getting-started.md)
- [Page index](PAGE_INDEX.md)
- [Command Deck](pages/console/deck.md)
