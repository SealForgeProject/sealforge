# Web UI Localization (English + Turkish)

Scope: the Blazor Admin UI and login pages only. API responses, audit
records, logs, operator docs, e-mail text and the TUI stay English. This is a
future feature; the decisions below fix the shape so page work does not need a
second rewrite.

## Decisions

- Languages: `en` (default/fallback) and `tr`.
- Resource format: `.resx` embedded in `SealForge.Web`, consumed through
  `IStringLocalizer<SharedResource>`. No JSON catalog, no database string
  table.
- Locale selection, in order: explicit user choice cookie
  (`SealForge.Language`, 1 year, `HttpOnly`, `SameSite=Lax`) → browser
  `Accept-Language` → `en`.
- No per-user database column in the first phase. A durable per-user
  preference needs a User column and is a later schema change; the cookie is
  enough for a browser session and keeps this release migration-free.
- No admin-configurable default language in the first phase; English is the
  fallback. Add a runtime-configuration key only if operators ask for it.
- Culture affects formatting only where the existing `DisplayTimeZoneFormatter`
  already formats values. Numbers, dates and file sizes keep invariant
  formatting unless a page explicitly opts in.
- Turkish text is stored as UTF-8 in `.resx`; no runtime translation service,
  no machine translation, no per-request culture switching beyond the cookie
  and `RequestLocalization` middleware.
- Validation and error text shown in the UI is localized at the display layer.
  Stable API error codes (`NUPKG_*`, `SIGNING_*`) and audit metadata remain
  English and unchanged.
- UI culture and data culture are separate. `CurrentUICulture` selects
  resources only; `CurrentCulture` stays invariant unless a page explicitly
  opts into localized formatting. Search and filter inputs must not depend on
  the UI culture: Turkish `I`/`ı` casing differs from PostgreSQL `lower()` and
  from ordinal comparisons. Normalize filter values with
  `ToLowerInvariant()` (or an explicitly documented mapping) and keep the
  database expression fixed, independent of the request culture.

The culture middleware sets `CurrentUICulture` only. If
`RequestLocalizationMiddleware` is used, configure it so `CurrentCulture`
remains invariant (or restore it after the middleware runs); otherwise
`tr-TR` would also change number and date parsing in services.

## Structure

```
src/SealForge.Web/
  Resources/
    SharedResource.resx        (en, neutral)
    SharedResource.tr.resx     (tr)
  Localization/
    UiCultureMiddleware.cs     (cookie + Accept-Language resolution)
    UiCultureState.cs          (circuit-scoped UI culture)
    CultureAwareSharedResourceLocalizer.cs
    ServiceMessageCatalog.cs   (canonical service message -> resource key)
```

Web services return stable canonical English messages; API responses, audit
records and service tests depend on them. The UI renders those messages through
`Localizer.LocalizeServiceMessage(message)`. `ServiceMessageCatalog` maps each
known service message — and its dynamic shapes (rate-limit countdowns, token
migration warnings, worker HTTP diagnostics, NUPKG limit ranges) — to a
resource key; unknown text passes through unchanged. When a service message is
added or reworded, add or update its catalog entry: `LocalizationResourceTests`
asserts every catalog entry's English value equals the canonical message and
that a Turkish value exists.

Keys use `Area.Page.Element`, for example:

- `Login.Title`
- `Tokens.Details.Security.Remove`
- `Jobs.Download.NotReady`
- `Common.Cancel`

Do not reuse one key for different meanings. Do not put HTML into resources.

## Phases

1. **Inventory** — list every user-visible literal in Razor pages and Web
   services, grouped by page. Skip API/audit/log strings.
2. **Infrastructure** — `RequestLocalization`, cookie middleware, resource
   files, `IStringLocalizer` injection, language switch in the app bar and
   login footer. Acceptance: switching EN/TR changes the layout and survives a
   reload; missing keys fall back to English.
3. **Pages** — convert one area at a time (Login/Setup, Dashboard, Jobs,
   Tokens, Users, Clients, Realms, Health, Settings). Acceptance per area:
   bUnit render in both cultures, no hardcoded user-visible literal left in
   that area.
4. **Validation and user-facing errors** — localize Razor validation messages
   and Web service messages that are displayed. Acceptance: TR smoke test of
   the main failure paths (invalid login, duplicate name, revoked permission,
   NUPKG limit).
5. **QA** — pseudo-locale run for truncation/overflow, missing-key scan,
   TR screenshot review (human acceptance).

## Testing

- bUnit: render each converted page with `CultureInfo("tr-TR")` and assert the
  Turkish key text plus layout-critical labels.
- A unit test scans `.resx` files for duplicate keys and for `tr` keys missing
  from `en`.
- A test asserts API/audit strings are unaffected by the UI culture.
- Manual: language switch, cookie persistence, reload, logout/login, and a
  narrow viewport in Turkish (longer labels).
