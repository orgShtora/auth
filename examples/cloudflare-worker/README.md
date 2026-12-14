# Cloudflare Worker example

Minimal Worker wiring `createAuth` to the D1 stores (`@shtora/auth/d1`), with
password reset (email accounts), magic link, TOTP, Steam, and WebAuthn
handlers sharing the same stores. Uncomment the `hyperdrive` binding in
`wrangler.jsonc` to use PostgreSQL via Hyperdrive instead (per-request `pg`
client, created inside the handler).

## Run locally

```sh
# from the repository root, create the database and apply the migration once
npx wrangler d1 create shtora-auth-example
npx wrangler d1 migrations apply shtora-auth-example --local
npx wrangler dev --config examples/cloudflare-worker/wrangler.jsonc
```

The demo user store is in-memory and password hashing is SHA-256 for brevity
only. Replace both with your database and a suitable password KDF before use.
The Cron trigger runs bounded cleanup for sessions, action tokens, and Steam
transactions.
