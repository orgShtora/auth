# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-15

### Added

- Restored D1-backed rate limiters removed by the 0.2.0 rewrite: `createD1RateLimiter` (fixed-window, identifier + IP dimensions) and `createD1RequestRateLimiter` (IP-only, for the OIDC/OAuth2/Steam/WebAuthn handlers), plus `cleanupD1RateLimits` for scheduled reclamation, all exported from `@shtora/auth/d1`. Backed by a new `auth_rate_limits` table — apply `migrations/d1/0002_auth_rate_limits.sql` (or `migrations/postgres/0002_auth_rate_limits.sql`).
- `AuthOptions.requireOriginForBearer` (default `false`): requires a same-origin `Origin` header even for valid Bearer-authenticated requests.
- `AuthOptions.extraRoutes`: additional routes (`METHOD /path` keyed) handled by `auth.handle(request)` after the built-in routes, with the same origin validation.
- Subpath export `@shtora/auth/totp` for the TOTP primitives.
- Shared protocol helpers extracted from the OIDC/OAuth2/Steam handlers into an internal `src/protocol-helpers.ts` (no public API change).
- CI: per-file coverage floors so module coverage cannot regress silently.

### Changed

- OIDC, OAuth2, and Steam handlers now reject `%` in `successPath`, preventing percent-encoded path traversal on redirects.
- Duplicate-registration timing is equalized when email verification is enabled (a dummy hash replaces the verification work).
- `AuthenticatedUser` is now an alias of `AuthUser` (previously a duplicate, structurally identical type).

### Fixed

- `examples/cloudflare-worker` no longer ships a permissive pass-through rate limiter; it wires the D1-backed limiters and their migration.
- The example's demo password hash is renamed `insecureDemoHash` with an explicit warning that it is not a password KDF.

## [0.2.0] - 2026-12

### Changed

- Rewrote the D1 and PostgreSQL store adapters behind `@shtora/auth/d1` and `@shtora/auth/postgres` with the `auth_*` table prefix, atomic consume/rotate/CAS operations, and bounded expiry cleanup.
- Removed the 0.1.x `createD1RateLimiter`/`createD1RequestRateLimiter` factories and the `shtora_rate_limits` table (restored in Unreleased with the `auth_rate_limits` table).

### Added

- TOTP two-factor authentication, magic-link login, OAuth2, Steam OpenID 2.0, WebAuthn/passkeys, and bearer-token session authentication.
- OIDC provider presets (Google, Microsoft Entra ID, Apple, GitLab, Twitch, Slack) and OAuth2 presets (GitHub, Discord, Spotify).

## [0.1.2]

### Fixed

- Session handling and hardening fixes carried by the pre-rewrite release line.

## [0.1.1]

### Added

- Initial published adapter surface, including the first D1 rate-limiter factories.
