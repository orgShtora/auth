# @shtora/auth

[Repository](https://github.com/orgShtora/auth) · [Issues](https://github.com/orgShtora/auth/issues)

Framework-neutral authentication and session handlers for Fetch runtimes, including Next.js and Cloudflare Workers. The core uses standard `Request`/`Response` APIs and Web Crypto; optional entry points add OIDC, OAuth2, Steam, WebAuthn, D1, and PostgreSQL support.

Your application owns its user records, credential verification, password hashing, email delivery, and user schema. The D1 and PostgreSQL entry points implement the package's persistent stores; they do not create application user tables or hash passwords.

Local workerd tests cover the D1 store adapter and shared store contracts. At the declared minimum optional peer versions, they also exercise OIDC state/PKCE generation and WebAuthn authentication-options generation. This is not end-to-end coverage of an external OIDC issuer or WebAuthn credential registration/authentication; those complete flows remain unverified on Workers.

## Install

Install the published package from npm:

```sh
bun add @shtora/auth@latest
```

Install optional protocol dependencies only when you use those entry points, and the database client/type packages for the adapters you use:

```sh
bun add openid-client              # @shtora/auth/oidc
bun add @simplewebauthn/server     # @shtora/auth/webauthn
bun add @cloudflare/workers-types  # D1 adapter types
bun add pg                         # PostgreSQL client for the Postgres adapter
bun add -d @types/pg               # TypeScript types for pg
```

With npm, use `npm install @shtora/auth@latest` and the same optional packages. Peer ranges from `package.json`: `openid-client >=6 <7`, `@simplewebauthn/server >=14.0.3 <15`, `@cloudflare/workers-types >=5.20261209.1 <6`, `pg >=8.23.1 <9`.

## Next.js App Router

Create the handler with application-owned adapters. `users`, `credentials`, `sessions`, `rateLimiter`, and `resolveClientIp` below are implementations in your application, not exports from this package.

```ts
// src/server/auth.ts
import { createAuth } from "@shtora/auth";
import {
  blockedEmails,
  blockedIps,
  credentials,
  rateLimiter,
  resolveClientIp,
  sessions,
  users,
} from "./auth-adapters";

export const auth = createAuth({
  users,
  credentials,
  sessions,
  rateLimiter,
  resolveClientIp,
  allowedHosts: ["app.example.com"],
  emailPolicy: {
    async allow({ value }) {
      return !blockedEmails.has(value);
    },
  },
  ipPolicy: {
    async allow({ value }) {
      return !blockedIps.has(value);
    },
  },
});
```

Forward the supported methods from a Route Handler:

```ts
// app/api/auth/[...auth]/route.ts
import { auth } from "@/server/auth";

export const GET = (request: Request) => auth.handle(request);
export const POST = (request: Request) => auth.handle(request);
export const DELETE = (request: Request) => auth.handle(request);
```

Use the real hostname in `allowedHosts`. Resolve client IPs only from a trusted hosting-platform or proxy value; do not parse arbitrary `X-Forwarded-For` input. Configure a shared, persistent rate limiter for public authentication endpoints.


## Database adapters

The adapters implement the persistence contracts already used by `createAuth` and the optional protocol handlers. They do not create application user tables, hash passwords, or apply migrations automatically.

#### Rate limiting with D1

`@shtora/auth/d1` also exports fixed-window rate limiters backed by a shared `auth_rate_limits` table, restored after 0.2.0 dropped them:

```ts
import {
  createD1RateLimiter,
  createD1RequestRateLimiter,
  cleanupD1RateLimits,
  createD1Stores,
} from "@shtora/auth/d1";

const rateLimiter = createD1RateLimiter(env.DB, {
  identifier: { limit: 5, windowSeconds: 300 },   // per account identifier
  ip: { limit: 20, windowSeconds: 300 },          // per client IP
});
const requestRateLimiter = createD1RequestRateLimiter(env.DB, {
  limit: 30,
  windowSeconds: 300,
});
```

`createD1RateLimiter` implements `AuthRateLimiter` for the core routes (register, login, verification, reset, magic link, TOTP) and counts both an identifier dimension and an IP dimension; the request is denied when either exceeds its limit, with `retryAfterSeconds` from the longest exhausted window. `createD1RequestRateLimiter` implements `AuthRequestRateLimiter` for the OIDC/OAuth2/Steam/WebAuthn handlers. Keys are SHA-256 hashed before storage. `cleanupD1RateLimits(db, { nowMs, maxWindowSeconds })` reclaims finished windows; call it from your scheduled task with the largest configured window.

The PostgreSQL adapter does not ship rate limiter factories; implement `AuthRateLimiter`/`AuthRequestRateLimiter` in your application against the same contract.

### Cloudflare D1

`@shtora/auth/d1` uses the D1 binding provided by the Worker environment:

```ts
import { createAuth } from "@shtora/auth";
import { createD1Stores } from "@shtora/auth/d1";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const stores = createD1Stores(env.DB);
    const auth = createAuth({
      users,                 // application-owned UserStore
      credentials,           // application-owned CredentialVerifier
      sessions: stores.sessions,
      rateLimiter,
      resolveClientIp,
    });
    return auth.handle(request);
  },
};
```

`createD1Stores()` returns session, action-token, TOTP, OIDC/OAuth2/Steam transaction, WebAuthn challenge, and WebAuthn credential stores. Use only the stores required by configured features. Wire the rest where a feature is enabled: `stores.actionTokens` as `tokens` for email verification, password reset, and magic link, and as `challengeTokens` for TOTP; `stores.totp` as the TOTP `store`; `stores.oidcTransactions`, `stores.oauth2Transactions`, and `stores.steamTransactions` as `transactions` for the OIDC, OAuth2, and Steam handlers; `stores.webauthnChallenges` and `stores.webauthnCredentials` for WebAuthn. `examples/cloudflare-worker/` is a complete Worker using this wiring. The SQL migration is `migrations/d1/0001_auth_store_tables.sql`. Copy it into the consuming Worker project's migrations directory and apply it through Wrangler; do not run DDL from a request handler:

```sh
wrangler d1 migrations apply <database-name> --local
wrangler d1 migrations apply <database-name>
```

The adapters store TOTP secrets and short-lived OIDC/OAuth2 transaction values as supplied. They do not add application-layer encryption. Restrict database access, use the provider's configured at-rest protections, and do not log these values.

D1 `batch()` is transactional, but a conditional `UPDATE` that matches zero rows is still a successful statement. The adapter checks conditional-write results before reporting consume/rotation success. Authorization reads stay on the primary path; no read-replica configuration is required.

For Worker cleanup, call `auth.cleanupExpired()` from a Cron Trigger's `scheduled()` handler and call `cleanupExpired()` on enabled OIDC/OAuth2/Steam/WebAuthn handlers. Cleanup reclaims storage; each authentication flow still rejects expired state itself.

### PostgreSQL and Hyperdrive

`@shtora/auth/postgres` accepts a dedicated PostgreSQL query connection. The Worker example below shows the Hyperdrive/`pg` integration pattern; support for the exact driver version and Worker compatibility settings must be verified against a test database before production use:

```ts
import { createAuth } from "@shtora/auth";
import { createPostgresStores } from "@shtora/auth/postgres";
import { Client } from "pg";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const client = new Client({ connectionString: env.HYPERDRIVE.connectionString });
    await client.connect();
    const stores = createPostgresStores(client);
    const auth = createAuth({
      users,                 // application-owned UserStore
      credentials,           // application-owned CredentialVerifier
      sessions: stores.sessions,
      rateLimiter,
      resolveClientIp,
    });
    return auth.handle(request);
  },
};
```

Create the Worker client inside the handler; do not cache it globally. Follow Hyperdrive's connection lifecycle rather than calling `client.end()` per request. Configure the Hyperdrive binding and current Node.js compatibility settings required by Cloudflare for the `pg` version you support. For Node/Bun servers, pass a checked-out client from the application's pool and release it according to the driver's lifecycle.

The PostgreSQL migration is `migrations/postgres/0001_auth_store_tables.sql`. Apply it through the consuming application's PostgreSQL migration tooling. The adapter does not run migrations. The package's `pg` peer is optional; install it only when using this adapter. The rate-limit migration is `0002_auth_rate_limits.sql` in both directories; apply it alongside `0001` when using the D1 rate limiters.

After release, treat each `0001` migration as immutable. For schema corrections, write a new forward migration, test it against both a fresh database and a copy of the prior schema/data, and take an appropriate backup before applying it. The consuming application owns PostgreSQL migration history; Wrangler owns the D1 migration history. `auth_totp_records.last_accepted_step` was added before the first release; consumers who applied an earlier copy of `0001` need a forward `ALTER TABLE` adding it as a nullable column rather than a re-run of the original migration.

Both adapters implement the same declared store contracts. D1 has local workerd integration coverage; PostgreSQL behavior and the exact Hyperdrive/client combination must be verified against isolated test databases before production use. Rotation is atomic when enabled. Setting `sessionRotationSeconds` requires the store's `rotate()` method. Expiry is checked on each authentication request; scheduled cleanup only reclaims expired rows.

### Adapter coverage

| Store | D1 | PostgreSQL |
| --- | --- | --- |
| `SessionStore` | ✓ | ✓ |
| `AuthActionTokenStore` | ✓ | ✓ |
| `TotpStore` | ✓ | ✓ |
| OIDC/OAuth2/Steam transaction stores | ✓ | ✓ |
| WebAuthn challenge and credential stores | ✓ | ✓ |

The adapters do not provide `UserStore` or `CredentialVerifier`. The D1 adapter ships fixed-window rate limiter factories (see [Rate limiting with D1](#rate-limiting-with-d1)); the PostgreSQL adapter expects an application-owned shared rate limiter for public endpoints. Cloudflare's Rate Limiting binding is approximate and regional; it is not a strict global account lockout. Do not use KV as the authoritative store for one-time token consumption or immediate revocation.

## Routes

The default base path is `/api/auth`; set `basePath` to change it.

| Method | Path | Behavior |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Creates an account. Duplicate and policy-blocked registrations share the same `202` response. |
| `POST` | `/api/auth/login` | Verifies credentials and sets a session cookie. |
| `POST` | `/api/auth/logout` | Revokes the current session and clears the cookie after successful revocation. |
| `GET` | `/api/auth/session` | Returns the authenticated user or `401`. |
| `GET` | `/api/auth/sessions` | Lists the user's active sessions without token hashes. |
| `DELETE` | `/api/auth/sessions/:id` | Revokes a session owned by the current user. |
| `DELETE` | `/api/auth/sessions` | Revokes all sessions for the current user. |
| `POST` | `/api/auth/email-verification/request` | Optional; sends a verification message with an enumeration-resistant response. |
| `POST` | `/api/auth/email-verification/confirm` | Optional; consumes a one-time token and marks the account verified. |
| `POST` | `/api/auth/password-reset/request` | Optional; sends a reset message with an enumeration-resistant response. |
| `POST` | `/api/auth/password-reset/confirm` | Optional; installs the new password, then revokes sessions. |
| `POST` | `/api/auth/totp/enroll` | Optional; authenticated. Creates an unconfirmed enrollment and returns the otpauth URI, Base32 secret, and recovery codes. |
| `POST` | `/api/auth/totp/confirm` | Optional; authenticated. Activates the enrollment with a valid current code. |
| `POST` | `/api/auth/totp/verify` | Optional. Consumes a one-time login challenge and a valid code or recovery code, then sets a session. |
| `POST` | `/api/auth/totp/disable` | Optional; authenticated. Removes the enrollment with a valid current code or recovery code. |
| `POST` | `/api/auth/magic-link/request` | Optional; sends a magic link with an enumeration-resistant response. |
| `POST` | `/api/auth/magic-link/confirm` | Optional; consumes a one-time magic link token and sets a session. |

POST and DELETE requests require a same-origin `Origin` header by default. Requests with a well-formed Bearer token may omit `Origin`; a supplied `Origin` must still match. Set `requireOriginForBearer: true` to require a same-origin `Origin` even for Bearer-authenticated requests (for APIs served from the same origin that still want CSRF protection). `GET /api/auth/session` allows a missing `Origin`, but can refresh idle expiry or rotate the session token when those options are enabled. Keep this check enabled for browser cookie authentication unless equivalent CSRF protection is in place.

`AuthOptions.extraRoutes` registers additional handlers keyed by `"METHOD /path"` (path relative to `basePath`). They run after the built-in route match and receive the same origin and host validation:

```ts
createAuth({
  // ...
  extraRoutes: {
    "GET /api/auth/me/preferences": async (request) => {
      const session = await auth.getSession(request);
      // ...
    },
  },
});
```

### Error codes

JSON error responses use a single `error` field:

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid_request` | 400 | Malformed body, invalid identifiers, or policy-blocked password. |
| `invalid_credentials` | 400 | Login password did not verify. |
| `invalid_token` | 400 | Expired, used, or unknown one-time token (email verification, reset, magic link, TOTP challenge). |
| `invalid_origin` | 403 | Missing or cross-origin `Origin` header on a state-changing request. |
| `invalid_host` | 403 | `Host` not in `allowedHosts`. |
| `unauthenticated` | 401 | No valid session for a protected route. |
| `rate_limited` | 429 | Core-route rate limit exhausted; `Retry-After` is set. |
| `unsupported_media_type` | 415 | Body `Content-Type` is not JSON. |
| `request_too_large` | 413 | Body exceeds `maxRequestBytes`. |
| `method_not_allowed` | 405 | Method not supported on the route. |
| `not_found` | 404 | Unknown route. |
| `internal_error` | 500 | Unexpected failure; details go to `onError`, not the response. |

Protocol handlers (OIDC/OAuth2/Steam) return plain-text `Sign-in failed` responses instead, and WebAuthn uses its own JSON codes. Pass `onError(event)` to observe unexpected adapter, policy, and delivery errors; `event.operation` is a string such as `"login"` or `"extra POST /boom"`, and HTTP responses stay generic:

```ts
createAuth({
  // ...
  onError({ operation, error }) {
    logger.error({ operation, error });
  },
});

## Registration and login identifiers

Email-only behavior is the default. `identity.registration` accepts `"email"`, `"username"`, `"both"`, or `"either"`; `"either"` requires exactly one identifier. `identity.login` accepts `"email"`, `"username"`, or `"either"`, also requiring exactly one login identifier. Compatible pairs are email/email, username/username, either/either, and both with any login mode; other pairs fail during `createAuth`.

```ts
createAuth({
  users,
  credentials,
  sessions,
  identity: { registration: "either", login: "either" },
  passwordPolicy: {
    minLength: 15,
    maxLength: 4096,
  },
});
```

Registration accepts `{ email, password }`, `{ username, password }`, both identifiers with `registration: "both"`, or exactly one identifier with `"either"`. Login accepts the configured identifier field and a password; `"either"` rejects requests containing both. Unknown JSON keys are ignored, but supplying a disabled email/username field is invalid. Password is always required.

Usernames are 3–32 ASCII letters, digits, `.`, `_`, or `-`; they are canonicalized to lowercase without trimming. The application’s `UserStore.findByIdentifier` must use the same canonical form, and `create` must enforce email/username uniqueness atomically with database constraints. Email input is lowercased; whitespace is rejected. Username syntax excludes `@`, so valid email and username values cannot collide across namespaces. Lookup and rate limiting carry an explicit `"email"`/`"username"` discriminator.

### Duplicate accounts and device risk

Atomic uniqueness of canonical email and username values is the reliable duplicate-account invariant. The package cannot determine whether different email addresses belong to the same person because it does not own user storage. Federated identities should be unique by `(issuer, subject)` in the application’s identity records.

Do not treat a browser fingerprint as proof of identity or use a match as the sole reason to deny registration. Browser and device characteristics can change, be shared, or be manipulated. If a product has a measured promotion-abuse problem, first observe a limited, first-party risk signal and its false-positive rate; then use it to request an additional verification or manual review. Prefer a random, expiring first-party device marker over collecting canvas, WebGL, font, audio, or other hardware characteristics. Disclose the purpose, retain signals only for the measured abuse window, and avoid logging raw values.

`onAuthEvent` can count password registrations and logins as `created`, `duplicate`, `policy_blocked`, `blocked`, `succeeded`, `rejected`, or `mfa_required`. Events contain the identifier type and timestamp, but no email, username, password, token, IP address, or user-agent. Keep the observer fast and avoid adding those values to logs.

`AuthUser` contains an opaque `id` and optional `email`/`username`. The package returns only `id` and present email/username fields; it never spreads adapter fields into a public response. OIDC and WebAuthn continue to map identities through the application’s opaque user ID.

`UserStore` results must contain exactly the configured identity shape before a session is created: email mode requires only email, username mode only username, both requires both, and either requires exactly one. Missing or invalid canonical identifiers fail closed and are reported through `onError`; no partial identity response is issued.

The default password policy requires 15–4096 Unicode code points and applies no character-composition rules. Policy checks run during registration and password-reset confirmation, not login. Passwords are neither trimmed nor normalized. The 4096-code-point hard cap is independent of the request-body byte limit. Invalid shape or policy returns the generic `400 { "error": "invalid_request" }`. Applications that require passwords only as one factor of MFA may configure a lower minimum.

Email verification requires registration mode `"email"` or `"both"` and rejects incompatible configurations at `createAuth`. Password-reset request remains email-address-only; username-only accounts and `"either"` accounts created without an email cannot request an email reset. `emailPolicy` denies email-less users, including session creation through OIDC.

## Two-factor authentication (TOTP)

TOTP is opt-in. Configure the `totp` option with a `TotpStore`, the action-token store to reuse as `challengeTokens`, and an `issuer` label for authenticator apps. Defaults are six digits, a 30-second period, a skew of 1, and 10 recovery codes; `digits` accepts 6 or 8, `periodSeconds` is a positive safe integer, `skew` is 0–10, and `recoveryCodeCount` is 1–100.

Enrollment is session-scoped: `POST /api/auth/totp/enroll` returns `200` with `otpauthUri`, the Base32 `secret`, and single-use `recoveryCodes`, and stores an unconfirmed `TotpRecord` keyed by user ID. `POST /api/auth/totp/confirm` activates the record with a valid current code (`204`). Once confirmed, `POST /api/auth/login` with valid credentials returns `200 { totpRequired: true, challengeToken }` instead of a session cookie; the challenge is one-use and expires after five minutes. `POST /api/auth/totp/verify` accepts `{ challengeToken, code }`, where `code` is the current code or an unused recovery code, and then sets a session. Numeric codes may include spaces or hyphens; the handler normalizes them before verification. `POST /api/auth/totp/disable` removes the record with a valid current code or recovery code. Recovery codes are returned once, in plaintext, at enrollment; the store persists only SHA-256 hashes, and `consumeRecoveryCode` must be atomic so each code works once.

Each accepted code claims its RFC 6238 time step through `TotpStore.consumeAcceptedStep`, which must apply atomically and reject a step that is not newer than the stored `lastAcceptedStep`. That makes a numeric code usable once even across two challenges while it stays inside the skew window; `createAuth` rejects a `TotpStore` without the method. Confirming or disabling an enrollment is not a sign-in and does not claim a step. Re-enrolling over an unconfirmed record replaces the pending secret and its recovery codes. Set `totp.requireFreshSessionSeconds` to also require enroll, confirm, and disable to use a session created within that many seconds; it is disabled by default.

The core entry point exports the TOTP primitives - `verifyTotp`, `createTotpSecret`, `createRecoveryCodes`, `createOtpauthUri`, `base32Encode`, `base32Decode`, and `normalizeRecoveryCode` - for building authenticator integrations. `verifyTotp` returns `{ step } | null`, where `step` is the matched RFC 6238 time step, so callers can persist which step a code consumed.

## Magic link login

Magic link login is opt-in. Configure the `magicLink` option with an `AuthActionTokenStore` and a delivery callback of the same shape as email verification; the token TTL is 900 seconds unless `tokenTtlSeconds` is set on the delivery.

`POST /api/auth/magic-link/request` returns `202 { status: "accepted" }` for known and unknown addresses; for an existing address that passes the configured policies it delivers a raw token. `POST /api/auth/magic-link/confirm` consumes the token once, applies the same host, email, IP, and verification checks as login, and sets a session; an unknown, expired, or already-used token returns `400 { "error": "invalid_token" }`. With email verification enabled, unverified accounts are rejected at confirm, so verification must complete first.


## Email verification and password reset

These flows are opt-in. Configure the matching options with an `AuthActionTokenStore` and a delivery callback. The store persists only a SHA-256 token hash, atomically replaces an earlier token for the same user and purpose, consumes the current unexpired token once, and implements bounded expiration cleanup. The callback receives the raw bearer token: enqueue it promptly and never log it. Submit tokens to the POST confirmation routes rather than consuming them in GET requests, which link scanners may follow.

Email verification also requires `isVerified` and `markVerified`. When enabled, unverified users cannot log in or use existing sessions. The configured package `passwordPolicy` applies to registration and password-reset confirmation. Reset confirmation installs the new password through `setPassword` before revoking sessions, so a login already in flight cannot finish issuing a session against the superseded password. If persistence fails, no session is revoked and the old password still works. The application owns hashing, persistence, and any policy checks for password flows outside these package handlers.

When a credential change can happen during a login, implement `CredentialVerifier.credentialGeneration` to return a stable marker of the stored credential, such as its password-hash version. Login captures it before verifying and re-reads it afterwards, rejecting the session when it moved. The value is transient, is never persisted by this package, and needs no schema change.

Known and unknown addresses receive the same request response, though delivery timing can differ. Use asynchronous delivery and configure rate limiting for public auth endpoints.

## External identity handlers

`auth.createSessionResponse(request, userId)` creates a package session after a custom external identity handler verifies its protocol response. It reloads the application user and applies configured host, email, IP, and verification policies. Custom handlers remain responsible for protocol state, CSRF protection, and rate limiting; built-in protocol handlers enforce their own checks and require a request rate limiter.

### Stable identity keys and account linking

The protocol handler proves control of an external identity; the application decides which local user owns it. Resolve identities by the provider's stable subject and enforce a unique constraint atomically:

| Protocol | Stable identity key | Email use |
| --- | --- | --- |
| OIDC | Exact verified `(issuer, subject)` pair | Use only as contact data; trust it as verified only when the verified token says `email_verified: true`. |
| OAuth 2.0 | Configured provider name plus its stable account ID | Treat as profile/contact data unless the provider explicitly supplies a verified-email signal. |
| Steam OpenID 2.0 | Steam ID | Use the Steam ID as the identity key; profile names and avatars are display data. |

Look up the stable identity key first, then create or link the local account in one atomic operation. Do not merge accounts solely because their email strings match, even when an email is verified; require proof of control of the existing local account and an explicit linking action. For an already signed-in user, compare `getSessionDetails().createdAtMs` with an application-defined freshness window before linking or unlinking. This measures local session age; it does not by itself prove a fresh password/MFA challenge or a new IdP authentication, because an SSO callback can reuse an existing provider session. Use an explicit step-up flow or verified provider authentication-time claims when the action requires that assurance. Do not allow unlinking the last usable sign-in method. The package creates sessions for resolved local user IDs; it does not create, merge, or link account records.

## Security and storage contracts

`auth.getSessionDetails(request)` returns the authenticated user with `createdAtMs` and `expiresAtMs` after the same session and policy checks as `getSession()`. Compare `createdAtMs` with an application-defined freshness window before sensitive actions. The package does not enforce step-up authentication on application routes.

- The default `__Host-shtora.session` cookie is `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and has no `Domain`. Cookie names must use the `__Host-` prefix.
- Session cookies contain a random 256-bit token. `SessionStore` persists only its SHA-256 hash. Use storage with reliable revocation consistency; `deleteByIdForUser` must match both session and user IDs.
- The default session lifetime is seven days (maximum one year). Request bodies are limited to 8 KiB by default; oversized cookie headers are treated as unauthenticated.
- The application must hash passwords before storing them. `CredentialVerifier.verify` should do equivalent work for missing users to reduce account-enumeration timing differences. Never return password material through `AuthUser`.
- Core rate limiting is optional in the API but required for public deployments. Configure a shared, persistent limiter for registration, login, verification, and reset routes. OIDC, OAuth2, Steam, and WebAuthn handlers require a trusted client-IP resolver and a request rate limiter; they fail closed when the IP is unavailable.
- `resolveClientIp` must use a trusted proxy or platform header. Never trust arbitrary forwarded headers.
- `allowedHosts` is an optional exact-authority allowlist. If omitted, reject unexpected hosts at the platform or proxy.
- `onError({ operation, error })` observes unexpected adapter, policy, and delivery errors. HTTP responses remain generic. Avoid logging unreviewed adapter errors; they may contain sensitive values. Direct `getSession()` and `createSessionResponse()` calls reject adapter errors after notifying the observer.
- `sessionIdleSeconds` extends the session expiry while the user is active, capped at the absolute `sessionTtlSeconds` lifetime; it requires `sessions.refreshExpiry`, which the package calls only with a later expiry.
- `sessionRotationSeconds` requires `SessionStore.rotate()`. Automatic rotation currently runs only on `GET /api/auth/session`; `getSession()`, `getSessionDetails()`, and other protected routes do not return replacement credentials. Rotation preserves the original `createdAtMs` and absolute lifetime; `tokenIssuedAtMs` tracks the newest token.
- `passwordBlocklist({ password, request })` runs during registration and password-reset confirmation; returning `true` rejects the password with the generic `400 { "error": "invalid_request" }`.
- `allowBearer` (defaults to `true`) enables session authentication via the `Authorization: Bearer <token>` header for mobile apps and APIs. Bearer-authenticated requests without browser ambient credentials do not require a same-origin `Origin` header.
- `exposeSessionToken` (defaults to `false`) includes `{ user, sessionToken }` in successful JSON responses returned directly by session-creation flows, including password login, magic-link/TOTP verification, WebAuthn authentication, and direct `auth.createSessionResponse()` calls. Built-in OIDC, OAuth2, and Steam callbacks return redirects, so their callback responses do not include the intermediate JSON body. A request can also ask for a bearer token with `X-Auth-Mode: bearer`.


## Optional protocols

### OIDC

Import `createOidc` or provider presets (`createGoogleOidc`, `createMicrosoftOidc`, `createAppleOidc`, `createGitLabOidc`, `createTwitchOidc`, `createSlackOidc`) from `@shtora/auth/oidc`.

Required options are `clientId`, an absolute HTTPS `callbackUrl` registered with the provider, a fixed same-origin `successPath`, a persistent `transactions` store, `resolveUser`, `auth`, a trusted `resolveClientIp`, and a `rateLimiter`. When using generic `createOidc`, also provide an HTTPS `issuer`.

`resolveUser` receives `{ issuer, subject, claims }` with typed claims from the verified ID token.

Provider presets preconfigure discovery endpoints, standard scopes, and typed claims:

```ts
import { createGoogleOidc } from "@shtora/auth/oidc";

export const googleAuth = createGoogleOidc({
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackUrl: "https://app.example.com/api/auth/google/callback",
  successPath: "/dashboard",
  transactions,
  auth,
  rateLimiter,
  resolveClientIp,
  async resolveUser({ issuer, subject, claims }) {
    // claims has GoogleIdTokenClaims: email, email_verified, name, picture, hd, etc.
    // Resolve by (issuer, subject); use email only as contact data when verified.
    return users.findOrCreateByOidc({
      issuer,
      subject,
      email: claims?.email_verified === true ? claims.email : undefined,
    });
  },
});
```

Available presets and configurations:
- **Google**: `createGoogleOidc` / `googleOidcConfig` (issuer `https://accounts.google.com`, scope `openid email profile`, claims `GoogleIdTokenClaims`).
- **Microsoft Entra ID**: `createMicrosoftOidc` / `microsoftOidcConfig` (supports `tenant: "common" | "organizations" | "consumers" | "<tenant-id>"`, issuer `https://login.microsoftonline.com/${tenant}/v2.0`, claims `MicrosoftIdTokenClaims`).
- **Apple**: `createAppleOidc` / `appleOidcConfig` (issuer `https://appleid.apple.com`, scope `openid email name`, claims `AppleIdTokenClaims`).
- **GitLab**: `createGitLabOidc` / `gitlabOidcConfig` (defaults to `https://gitlab.com` or custom `instanceUrl`, scope `openid read_user profile email`, claims `GitLabIdTokenClaims`).
- **Twitch**: `createTwitchOidc` / `twitchOidcConfig` (issuer `https://id.twitch.tv/oauth2`, scope `openid user:read:email`, claims `TwitchIdTokenClaims`).
- **Slack**: `createSlackOidc` / `slackOidcConfig` (issuer `https://slack.com`, scope `openid profile email`, claims `SlackIdTokenClaims`).

The returned handler is callable: `export const GET = (request: Request) => googleAuth(request)`. It answers GET `/start` at the origin root (for example `https://app.example.com/start`, not under the callback path) and GET `/callback` at the `callbackUrl` path; route both to it and register the exact callback URL with the identity provider. It uses state, nonce, PKCE, and one-use transaction consumption. Schedule its `cleanupExpired()` method.

### OAuth 2.0 (GitHub, Discord, Spotify)

Import `createOAuth2` or provider presets (`createGitHubOAuth2`, `createDiscordOAuth2`, `createSpotifyOAuth2`) from `@shtora/auth/oauth2`. This module has **zero runtime dependencies** and uses standard Web Crypto with PKCE (S256), state cookie verification, and atomic transaction stores. Configured remote endpoints must use HTTPS. Built-in token and profile requests reject redirects so credentials are not forwarded to another host; a custom `fetchProfile` callback owns its own fetch behavior.

```ts
import { createGitHubOAuth2 } from "@shtora/auth/oauth2";

export const githubAuth = createGitHubOAuth2({
  clientId: process.env.GITHUB_CLIENT_ID!,
  clientSecret: process.env.GITHUB_CLIENT_SECRET!,
  callbackUrl: "https://app.example.com/api/auth/github/callback",
  successPath: "/dashboard",
  transactions,
  auth,
  rateLimiter,
  resolveClientIp,
  async resolveUser({ profile, tokens }) {
    // profile contains typed GitHubProfile (id, login, name, email, avatar_url, etc.)
    // Note: private primary emails are automatically resolved via /user/emails when permitted.
    // Resolve by the stable GitHub id; do not merge an existing account by email alone.
    return users.findOrCreateByOAuth({ provider: "github", id: String(profile.id), email: profile.email });
  },
});
```

Available presets and configurations:
- **GitHub**: `createGitHubOAuth2` / `githubOAuth2Config` (scope `read:user user:email`, profile `GitHubProfile`).
- **Discord**: `createDiscordOAuth2` / `discordOAuth2Config` (scope `identify email`, profile `DiscordProfile`).
- **Spotify**: `createSpotifyOAuth2` / `spotifyOAuth2Config` (scope `user-read-private user-read-email`, profile `SpotifyProfile`).

The returned handler is callable: `export const GET = (request: Request) => githubAuth(request)`. It answers GET `/start` at the origin root (for example `https://app.example.com/start`, not under the callback path) and GET `/callback` at the `callbackUrl` path. Schedule its `cleanupExpired()` method.

### Steam (OpenID 2.0)

Import `createSteamAuth` from `@shtora/auth/steam`. This module has **zero runtime dependencies** and handles Steam Community OpenID 2.0 authentication, cryptographic verification against Steam's `check_authentication` endpoint, binding of the signed `return_to` URL to the initiating browser's state, and optional player summary retrieval via Steam Web API. The callback requires `openid.signed` to cover `claimed_id`, `return_to`, and `response_nonce`, and requires `openid.identity` to equal `openid.claimed_id`; an assertion missing either check is rejected before Steam is contacted. The `transactions` store is required: start records the single-use state there, and the callback consumes it before Steam verification, so a captured callback URL cannot be replayed. The signed `response_nonce` timestamp must also be within `stateTtlSeconds` of the callback. This is not a claim of full OpenID 2.0 conformance for fields the flow does not depend on.

```ts
import { createSteamAuth } from "@shtora/auth/steam";

export const steamAuth = createSteamAuth({
  callbackUrl: "https://app.example.com/api/auth/steam/callback",
  successPath: "/profile",
  apiKey: process.env.STEAM_WEB_API_KEY, // optional Steam Web API key
  auth,
  transactions, // stores.steamTransactions from createD1Stores() / createPostgresStores()
  rateLimiter,
  resolveClientIp,
  async resolveUser({ steamId, profile }) {
    // Resolve by steamId; treat player name and avatar as display data only.
    return users.findOrCreateBySteam({ steamId, name: profile.player?.personaname });
  },
});
```

The returned handler is callable: `export const GET = (request: Request) => steamAuth(request)`. It answers GET `/start` at the origin root (for example `https://app.example.com/start`, not under the callback path) and GET `/callback` at the `callbackUrl` path. Schedule its `cleanupExpired()` method.

### WebAuthn and passkeys

Import `createWebAuthn` and its types from `@shtora/auth/webauthn`. Required options are the exact `expectedOrigin` (HTTPS, or localhost HTTP for development), matching `rpID`, `rpName`, persistent one-use `challenges` and `credentials` stores, `resolveRegistrationUser`, `auth`, a trusted `resolveClientIp`, and a `rateLimiter`. `auth` is the `createAuth` result. Registration requires an authenticated application user with a stable, non-PII ID of at most 64 UTF-8 bytes. An optional `resolvePendingRegistrationUser` resolver supports passkey-first signup for users without an existing session; it must resolve the pending user from server-side state, never raw client input.

Forward POST `/webauthn/registration/options`, `/webauthn/registration/verify`, `/webauthn/authentication/options`, and `/webauthn/authentication/verify` to the returned handler's `handle(request)` method (unlike the callable OIDC/OAuth2/Steam handlers, WebAuthn returns `{ handle, cleanupExpired }`), passing the full `/webauthn/*` path unstripped. It verifies the configured origin and RP ID, requires user verification, and uses one-use challenges. Credential IDs must be unique and counter updates atomic compare-and-set operations. Schedule the returned `cleanupExpired()` method.

## Public entry points

- `@shtora/auth`: `createAuth`, `isSessionFresh`, `readBearerToken`, `extractSessionToken`, `readSessionToken`, the core types for users, credentials, sessions, rate limiting, policies, email verification, password reset, TOTP, and magic link login, and the TOTP primitives `verifyTotp`, `createTotpSecret`, `createRecoveryCodes`, `createOtpauthUri`, `base32Encode`, `base32Decode`, `constantTimeEqual`, and `normalizeRecoveryCode`.
- `@shtora/auth/oidc`: `createOidc`, provider presets (`createGoogleOidc`, `createMicrosoftOidc`, `createAppleOidc`, `createGitLabOidc`, `createTwitchOidc`, `createSlackOidc`), configuration helpers (`googleOidcConfig`, `microsoftOidcConfig`, `appleOidcConfig`, `gitlabOidcConfig`, `twitchOidcConfig`, `slackOidcConfig`), typed claims (`GoogleIdTokenClaims`, `MicrosoftIdTokenClaims`, `AppleIdTokenClaims`, `GitLabIdTokenClaims`, `TwitchIdTokenClaims`, `SlackIdTokenClaims`), and OIDC transaction-store, configuration, and handler types.
- `@shtora/auth/oauth2`: `createOAuth2`, provider presets (`createGitHubOAuth2`, `createDiscordOAuth2`, `createSpotifyOAuth2`), configuration helpers (`githubOAuth2Config`, `discordOAuth2Config`, `spotifyOAuth2Config`), typed profiles (`GitHubProfile`, `DiscordProfile`, `SpotifyProfile`), and OAuth2 transaction-store, tokens, configuration, and handler types.
- `@shtora/auth/steam`: `createSteamAuth` and Steam configuration, profile, player summary, and handler types.
- `@shtora/auth/webauthn`: `createWebAuthn` and WebAuthn challenge-store, credential-store, options, and user types.
- `@shtora/auth/totp`: the TOTP primitives (`verifyTotp`, `createTotpSecret`, `createRecoveryCodes`, `createOtpauthUri`, `base32Encode`, `base32Decode`, `constantTimeEqual`, `normalizeRecoveryCode`) as a dedicated subpath import (the root entry point also re-exports them).
- `@shtora/auth/d1`: `createD1Stores`, the D1-backed implementations of the persistent store contracts, and the D1 rate-limiter factories (`createD1RateLimiter`, `createD1RequestRateLimiter`, `cleanupD1RateLimits`).
- `@shtora/auth/postgres`: `createPostgresStores`, `PostgresConnection`, and PostgreSQL-backed implementations of the persistent store contracts.

Install `openid-client` for `@shtora/auth/oidc`, `@simplewebauthn/server` for `@shtora/auth/webauthn`, `@cloudflare/workers-types` for D1 adapter types, and `pg` for the Hyperdrive/PostgreSQL example. The core entry point and the OAuth2/Steam modules do not load database clients.

The package declares `engines.node >= 24`, which CI tests. The `pg` peer floor is the version this package's own PostgreSQL tests run against, not a claim about every 8.x release.



