# Contributing

## Scope

Keep the core runtime-neutral and focused on auth handlers and sessions. Database schemas, password hashing, credential verification, and user records belong to the consuming application. Put runtime-specific adapters behind optional package entry points.

## Local checks

Use Bun and run from the repository root:

```sh
bun install
bun run test
bun run typecheck
bun run build
bun run typecheck:workers
bun run typecheck:consumer
bun run test:workers
```

Adapter integration checks are separate from the default suite. `bun run test:postgres` requires `AUTH_POSTGRES_TEST_URL` to point to a disposable local PostgreSQL database; CI also runs it in a dedicated `postgres` job against a disposable service. The Workers checks require Node.js 24 or later, matching `engines` in `package.json`, and run the local Workers/D1 suite.
Adapter gates that are not yet verified: PostgreSQL contracts have no live run (memory and D1/workerd coverage only), the Hyperdrive/client combination has no isolated test run, and workerd coverage does not extend to full OIDC or WebAuthn protocol flows. Do not claim production readiness for those paths until they are closed; run `bun run test:postgres` and read the CI `postgres` job result.

The `totp` rate limiter is keyed by client IP with an empty identifier, mirroring magic-link confirm, rather than per account; confirm that trade-off fits your deployment.

The test suite must not depend on external services or production credentials. If a change needs an integration environment, document the exact setup and keep its test data isolated.

## Changes

- Add tests for externally observable behavior, security boundaries, and state transitions.
- Update the README when changing a public API, contract, or supported integration.
- Keep all repository text in English, including documentation, comments, examples, tests, templates, and public error messages. Use concrete examples.
- Avoid generated boilerplate, unused abstractions, and new dependencies without a clear need.
- Do not commit build output, credentials, real user data, or environment files.
- Keep DDL changes in the versioned migration files and note in the pull request whether an already-applied migration needs a separate forward `ALTER TABLE`. Migrations in the published tarball are immutable after a release.
- For authentication changes, describe the threat or invariant the change addresses and any consumer migration required. State the invariant rather than only the symptom: one-time codes and time steps are claimed atomically before any state change that depends on them, and a rejected sign-in must not consume a credential, a challenge, or a time step.

## Pull requests

Explain the user-visible change, its security implications, and the checks you ran. Complete the checklist in the pull request template; mark a check not applicable only with a short reason.

For a suspected vulnerability, do not publish exploit details, tokens, or personal data in a public issue. Use the repository's private vulnerability-reporting channel when available, or contact a maintainer privately.
