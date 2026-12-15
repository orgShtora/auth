# Cloudflare Worker example

Minimal Worker wiring `createAuth` to the D1 stores (`@shtora/auth/d1`), with
password reset (email accounts), magic link, TOTP, Steam, and WebAuthn
handlers sharing the same stores, and D1-backed rate limiters
(`createD1RateLimiter`, `createD1RequestRateLimiter`). Uncomment the
`hyperdrive` binding in `wrangler.jsonc` to use PostgreSQL via Hyperdrive
instead (per-request `pg` client, created inside the handler).

## Run locally

```sh
# from the repository root, create the database and apply the migrations once
npx wrangler d1 create shtora-auth-example
npx wrangler d1 migrations apply shtora-auth-example --local
npx wrangler dev --config examples/cloudflare-worker/wrangler.jsonc
```

Both migrations (`0001_auth_store_tables.sql`, `0002_auth_rate_limits.sql`)
are required: the rate limiters store their counters in `auth_rate_limits`.

The demo user store is in-memory and its `insecureDemoHash` is a bare SHA-256
digest for brevity only — it is not a password KDF. Replace both with your
database and a real KDF (argon2id/bcrypt/scrypt) before use. The Cron trigger
runs bounded cleanup for sessions, action tokens, Steam transactions, and
rate-limit windows.
