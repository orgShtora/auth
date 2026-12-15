/// <reference types="@cloudflare/workers-types" />

import type {
  AuthActionTokenStore,
  AuthIdentifier,
  AuthRateLimiter,
  AuthRateLimitAction,
  AuthRequestRateLimitAction,
  AuthRequestRateLimiter,
  ExpiredRecordStore,
  SessionStore,
  StoredSession,
  TotpRecord,
  TotpStore,
} from "./types.js";

export interface D1OidcTransaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
}

export interface D1OAuth2Transaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly expiresAtMs: number;
}

export interface D1SteamTransaction {
  readonly state: string;
  readonly expiresAtMs: number;
}

export interface D1WebAuthnChallenge {
  readonly id: string;
  readonly purpose: "registration" | "authentication";
  readonly userId: string | null;
  readonly value: string;
  readonly expiresAtMs: number;
}

export interface D1WebAuthnCredential {
  id: string;
  publicKey: ReturnType<Uint8Array["slice"]>;
  counter: number;
  transports?: string[];
}

/** Consume only matching, unexpired protocol state atomically; expiry cleanup is bounded by its limit. */
export interface D1TransactionStore<Transaction extends { readonly state: string; readonly expiresAtMs: number }>
  extends ExpiredRecordStore {
  create(transaction: Transaction): Promise<void>;
  consume(input: { state: string; nowMs: number }): Promise<Transaction | null>;
}

/** Consume challenges atomically only when ID, purpose, owner, and expiry match. */
export interface D1WebAuthnChallengeStore extends ExpiredRecordStore {
  create(challenge: D1WebAuthnChallenge): Promise<void>;
  consume(input: {
    id: string;
    purpose: D1WebAuthnChallenge["purpose"];
    userId: string | null;
    nowMs: number;
  }): Promise<{ value: string } | null>;
}

/** Enforce credential-ID uniqueness and compare-and-set counter updates. */
export interface D1WebAuthnCredentialStore {
  listByUserId(userId: string): Promise<readonly D1WebAuthnCredential[]>;
  findById(id: string): Promise<{ userId: string; credential: D1WebAuthnCredential } | null>;
  create(input: { userId: string; credential: D1WebAuthnCredential }): Promise<boolean>;
  updateCounter(input: { id: string; expectedCounter: number; newCounter: number }): Promise<boolean>;
}

export interface D1AuthStores {
  sessions: SessionStore;
  actionTokens: AuthActionTokenStore;
  totp: TotpStore;
  oidcTransactions: D1TransactionStore<D1OidcTransaction>;
  oauth2Transactions: D1TransactionStore<D1OAuth2Transaction>;
  steamTransactions: D1TransactionStore<D1SteamTransaction>;
  webauthnChallenges: D1WebAuthnChallengeStore;
  webauthnCredentials: D1WebAuthnCredentialStore;
}

interface SessionRow {
  id: string;
  token_hash: string;
  user_id: string;
  created_at_ms: number;
  expires_at_ms: number;
  token_issued_at_ms: number | null;
}

interface TotpRow {
  user_id: string;
  secret: string;
  confirmed: number;
  recovery_code_hashes_json: string;
  last_accepted_step: number | null;
}

interface OidcRow {
  state: string;
  code_verifier: string;
  nonce: string;
  expires_at_ms: number;
}

interface OAuth2Row {
  state: string;
  code_verifier: string;
  expires_at_ms: number;
}

interface WebAuthnCredentialRow {
  credential_id: string;
  user_id: string;
  public_key: ArrayBuffer | Uint8Array;
  counter: number;
  transports_json: string;
}

function assertCleanupLimit(limit: number): void {
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new RangeError("deleteExpired limit must be a positive safe integer");
  }
}

function toStoredSession(row: SessionRow): StoredSession {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    userId: row.user_id,
    createdAtMs: row.created_at_ms,
    expiresAtMs: row.expires_at_ms,
    ...(row.token_issued_at_ms === null ? {} : { tokenIssuedAtMs: row.token_issued_at_ms }),
  };
}

function parseStringArray(value: string): string[] {
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed) || parsed.some((entry) => typeof entry !== "string")) {
    throw new TypeError("D1 returned an invalid stored string array");
  }
  return parsed;
}

function toTotpRecord(row: TotpRow): TotpRecord {
  return {
    secret: row.secret,
    confirmed: row.confirmed === 1,
    recoveryCodeHashes: parseStringArray(row.recovery_code_hashes_json),
    lastAcceptedStep: row.last_accepted_step ?? null,
  };
}

function toPublicKey(value: ArrayBuffer | Uint8Array): ReturnType<Uint8Array["slice"]> {
  if (value instanceof Uint8Array) return value.slice();
  return new Uint8Array(value);
}

function toWebAuthnCredential(row: WebAuthnCredentialRow): D1WebAuthnCredential {
  const transports = parseStringArray(row.transports_json);
  return {
    id: row.credential_id,
    publicKey: toPublicKey(row.public_key),
    counter: row.counter,
    ...(transports.length > 0 ? { transports } : {}),
  };
}

/** Create persistent stores backed by the caller-provided D1 database binding. */
export function createD1Stores(db: D1Database): D1AuthStores {
  const sessions: SessionStore = {
    async create(session) {
      await db.prepare(
        "INSERT INTO auth_sessions (id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
      ).bind(session.id, session.tokenHash, session.userId, session.createdAtMs, session.expiresAtMs, session.tokenIssuedAtMs ?? null).run();
    },
    async findByTokenHash(tokenHash) {
      const row = await db.prepare(
        "SELECT id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms FROM auth_sessions WHERE token_hash = ?",
      ).bind(tokenHash).first<SessionRow>();
      return row ? toStoredSession(row) : null;
    },
    async deleteByTokenHash(tokenHash) {
      await db.prepare("DELETE FROM auth_sessions WHERE token_hash = ?").bind(tokenHash).run();
    },
    async listByUserId(userId) {
      const result = await db.prepare(
        "SELECT id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms FROM auth_sessions WHERE user_id = ? ORDER BY created_at_ms DESC, id DESC",
      ).bind(userId).all<SessionRow>();
      return result.results.map(toStoredSession);
    },
    async deleteByIdForUser(id, userId) {
      await db.prepare("DELETE FROM auth_sessions WHERE id = ? AND user_id = ?").bind(id, userId).run();
    },
    async deleteByUserId(userId) {
      await db.prepare("DELETE FROM auth_sessions WHERE user_id = ?").bind(userId).run();
    },
    async rotate({ currentTokenHash, replacement, nowMs }) {
      if (replacement.expiresAtMs <= nowMs || replacement.tokenIssuedAtMs !== nowMs) return false;
      // The guarded update makes concurrent rotations a single-winner compare-and-swap.
      try {
        const result = await db.prepare(
          "UPDATE auth_sessions SET id = ?, token_hash = ?, expires_at_ms = ?, token_issued_at_ms = ? WHERE token_hash = ? AND user_id = ? AND created_at_ms = ? AND expires_at_ms > ? RETURNING id",
        ).bind(
          replacement.id,
          replacement.tokenHash,
          replacement.expiresAtMs,
          replacement.tokenIssuedAtMs ?? nowMs,
          currentTokenHash,
          replacement.userId,
          replacement.createdAtMs,
          nowMs,
        ).all<{ id: string }>();
        return result.results.length === 1;
      } catch (error) {
        if (error instanceof Error && /unique constraint|constraint failed/i.test(error.message)) return false;
        throw error;
      }
    },
    async refreshExpiry({ tokenHash, expiresAtMs }) {
      await db.prepare(
        "UPDATE auth_sessions SET expires_at_ms = MAX(expires_at_ms, ?) WHERE token_hash = ?",
      ).bind(expiresAtMs, tokenHash).run();
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_sessions WHERE id IN (SELECT id FROM auth_sessions WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const actionTokens: AuthActionTokenStore = {
    async create({ purpose, userId, tokenHash, expiresAtMs }) {
      await db.prepare(
        "INSERT INTO auth_action_tokens (token_hash, purpose, user_id, expires_at_ms) VALUES (?, ?, ?, ?) ON CONFLICT(purpose, user_id) DO UPDATE SET token_hash = excluded.token_hash, expires_at_ms = excluded.expires_at_ms",
      ).bind(tokenHash, purpose, userId, expiresAtMs).run();
    },
    async consume({ purpose, tokenHash, nowMs }) {
      const result = await db.prepare(
        "DELETE FROM auth_action_tokens WHERE purpose = ? AND token_hash = ? AND expires_at_ms > ? RETURNING user_id",
      ).bind(purpose, tokenHash, nowMs).all<{ user_id: string }>();
      const row = result.results[0];
      return row ? { userId: row.user_id } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_action_tokens WHERE token_hash IN (SELECT token_hash FROM auth_action_tokens WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const totp: TotpStore = {
    async get(userId) {
      const row = await db.prepare(
        "SELECT user_id, secret, confirmed, recovery_code_hashes_json, last_accepted_step FROM auth_totp_records WHERE user_id = ?",
      ).bind(userId).first<TotpRow>();
      return row ? toTotpRecord(row) : null;
    },
    async set(userId, record) {
      if (new Set(record.recoveryCodeHashes).size !== record.recoveryCodeHashes.length) {
        throw new TypeError("TOTP recovery code hashes must be unique");
      }
      await db.prepare(
        "INSERT INTO auth_totp_records (user_id, secret, confirmed, recovery_code_hashes_json, last_accepted_step) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed, recovery_code_hashes_json = excluded.recovery_code_hashes_json, last_accepted_step = excluded.last_accepted_step",
      ).bind(userId, record.secret, record.confirmed ? 1 : 0, JSON.stringify(record.recoveryCodeHashes), record.lastAcceptedStep ?? null).run();
    },
    async delete(userId) {
      await db.prepare("DELETE FROM auth_totp_records WHERE user_id = ?").bind(userId).run();
    },
    async consumeRecoveryCode(userId, codeHash) {
      // Check and remove the hash in one statement so a recovery code has one winner.
      const result = await db.prepare(
        "UPDATE auth_totp_records SET recovery_code_hashes_json = COALESCE((SELECT json_group_array(value) FROM json_each(auth_totp_records.recovery_code_hashes_json) WHERE value <> ?), '[]') WHERE user_id = ? AND EXISTS (SELECT 1 FROM json_each(auth_totp_records.recovery_code_hashes_json) WHERE value = ?) RETURNING user_id",
      ).bind(codeHash, userId, codeHash).all<{ user_id: string }>();
      return result.results.length === 1;
    },
    async consumeAcceptedStep(userId, step) {
      // One guarded update makes a replayed or concurrently accepted step lose.
      const result = await db.prepare(
        "UPDATE auth_totp_records SET last_accepted_step = ? WHERE user_id = ? AND confirmed = 1 AND (last_accepted_step IS NULL OR last_accepted_step < ?) RETURNING user_id",
      ).bind(step, userId, step).all<{ user_id: string }>();
      return result.results.length === 1;
    },
  };

  const oidcTransactions: D1TransactionStore<D1OidcTransaction> = {
    async create(transaction) {
      await db.prepare(
        "INSERT INTO auth_oidc_transactions (state, code_verifier, nonce, expires_at_ms) VALUES (?, ?, ?, ?)",
      ).bind(transaction.state, transaction.codeVerifier, transaction.nonce, transaction.expiresAtMs).run();
    },
    async consume({ state, nowMs }) {
      const result = await db.prepare(
        "DELETE FROM auth_oidc_transactions WHERE state = ? AND expires_at_ms > ? RETURNING state, code_verifier, nonce, expires_at_ms",
      ).bind(state, nowMs).all<OidcRow>();
      const row = result.results[0];
      return row ? {
        state: row.state,
        codeVerifier: row.code_verifier,
        nonce: row.nonce,
        expiresAtMs: row.expires_at_ms,
      } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_oidc_transactions WHERE state IN (SELECT state FROM auth_oidc_transactions WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const oauth2Transactions: D1TransactionStore<D1OAuth2Transaction> = {
    async create(transaction) {
      await db.prepare(
        "INSERT INTO auth_oauth2_transactions (state, code_verifier, expires_at_ms) VALUES (?, ?, ?)",
      ).bind(transaction.state, transaction.codeVerifier, transaction.expiresAtMs).run();
    },
    async consume({ state, nowMs }) {
      const result = await db.prepare(
        "DELETE FROM auth_oauth2_transactions WHERE state = ? AND expires_at_ms > ? RETURNING state, code_verifier, expires_at_ms",
      ).bind(state, nowMs).all<OAuth2Row>();
      const row = result.results[0];
      return row ? { state: row.state, codeVerifier: row.code_verifier, expiresAtMs: row.expires_at_ms } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_oauth2_transactions WHERE state IN (SELECT state FROM auth_oauth2_transactions WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const steamTransactions: D1TransactionStore<D1SteamTransaction> = {
    async create(transaction) {
      await db.prepare(
        "INSERT INTO auth_steam_transactions (state, expires_at_ms) VALUES (?, ?)",
      ).bind(transaction.state, transaction.expiresAtMs).run();
    },
    async consume({ state, nowMs }) {
      const result = await db.prepare(
        "DELETE FROM auth_steam_transactions WHERE state = ? AND expires_at_ms > ? RETURNING state, expires_at_ms",
      ).bind(state, nowMs).all<{ state: string; expires_at_ms: number }>();
      const row = result.results[0];
      return row ? { state: row.state, expiresAtMs: row.expires_at_ms } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_steam_transactions WHERE state IN (SELECT state FROM auth_steam_transactions WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const webauthnChallenges: D1WebAuthnChallengeStore = {
    async create(challenge) {
      await db.prepare(
        "INSERT INTO auth_webauthn_challenges (id, purpose, user_id, value, expires_at_ms) VALUES (?, ?, ?, ?, ?)",
      ).bind(challenge.id, challenge.purpose, challenge.userId, challenge.value, challenge.expiresAtMs).run();
    },
    async consume({ id, purpose, userId, nowMs }) {
      const result = await db.prepare(
        "DELETE FROM auth_webauthn_challenges WHERE id = ? AND purpose = ? AND ((user_id = ?) OR (user_id IS NULL AND ? IS NULL)) AND expires_at_ms > ? RETURNING value",
      ).bind(id, purpose, userId, userId, nowMs).all<{ value: string }>();
      const row = result.results[0];
      return row ? { value: row.value } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await db.prepare(
        "DELETE FROM auth_webauthn_challenges WHERE id IN (SELECT id FROM auth_webauthn_challenges WHERE expires_at_ms <= ? ORDER BY expires_at_ms LIMIT ?)",
      ).bind(nowMs, limit).run();
    },
  };

  const webauthnCredentials: D1WebAuthnCredentialStore = {
    async listByUserId(userId) {
      const result = await db.prepare(
        "SELECT credential_id, user_id, public_key, counter, transports_json FROM auth_webauthn_credentials WHERE user_id = ? ORDER BY credential_id",
      ).bind(userId).all<WebAuthnCredentialRow>();
      return result.results.map(toWebAuthnCredential);
    },
    async findById(id) {
      const row = await db.prepare(
        "SELECT credential_id, user_id, public_key, counter, transports_json FROM auth_webauthn_credentials WHERE credential_id = ?",
      ).bind(id).first<WebAuthnCredentialRow>();
      return row ? { userId: row.user_id, credential: toWebAuthnCredential(row) } : null;
    },
    async create({ userId, credential }) {
      const result = await db.prepare(
        "INSERT INTO auth_webauthn_credentials (credential_id, user_id, public_key, counter, transports_json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(credential_id) DO NOTHING RETURNING credential_id",
      ).bind(credential.id, userId, credential.publicKey, credential.counter, JSON.stringify(credential.transports ?? [])).all<{ credential_id: string }>();
      return result.results.length === 1;
    },
    async updateCounter({ id, expectedCounter, newCounter }) {
      const result = await db.prepare(
        "UPDATE auth_webauthn_credentials SET counter = ? WHERE credential_id = ? AND counter = ? RETURNING credential_id",
      ).bind(newCounter, id, expectedCounter).all<{ credential_id: string }>();
      return result.results.length === 1;
    },
  };

  return { sessions, actionTokens, totp, oidcTransactions, oauth2Transactions, steamTransactions, webauthnChallenges, webauthnCredentials };
}

export interface D1RateLimitWindow {
  readonly limit: number;
  readonly windowSeconds: number;
}

export interface D1RateLimiterOptions {
  identifier: D1RateLimitWindow;
  ip: D1RateLimitWindow;
  /** Epoch milliseconds; injectable to make window boundaries deterministic in tests. */
  now?: () => number;
}

interface D1CounterRow {
  count: number;
  window_start_ms: number;
}

function validateRateLimitWindow(name: string, value: D1RateLimitWindow): void {
  if (!Number.isSafeInteger(value.limit) || value.limit < 1) {
    throw new RangeError(`${name} rate limit must be a positive safe integer`);
  }
  if (!Number.isSafeInteger(value.windowSeconds) || value.windowSeconds < 1 ||
      value.windowSeconds > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) {
    throw new RangeError(`${name} rate limit windowSeconds must be a positive safe integer whose milliseconds are safe`);
  }
}

async function hashRateLimitKey(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const rateLimitUpsert =
  "INSERT INTO auth_rate_limits (key_hash, window_start_ms, count) VALUES (?, ?, 1) " +
  "ON CONFLICT(key_hash) DO UPDATE SET " +
  "count = CASE WHEN auth_rate_limits.window_start_ms < excluded.window_start_ms THEN 1 ELSE auth_rate_limits.count + 1 END, " +
  "window_start_ms = MAX(auth_rate_limits.window_start_ms, excluded.window_start_ms) RETURNING count, window_start_ms";

function retryAfter(row: D1CounterRow, windowSeconds: number, timestamp: number): number {
  const remainingMs = row.window_start_ms + windowSeconds * 1000 - timestamp;
  return Math.max(Math.ceil(remainingMs / 1000), 1);
}

/** Fixed-window rate limiter for the core auth routes, backed by the auth_rate_limits D1 table. */
export function createD1RateLimiter(db: D1Database, options: D1RateLimiterOptions): AuthRateLimiter {
  validateRateLimitWindow("identifier", options.identifier);
  validateRateLimitWindow("ip", options.ip);
  const now = options.now ?? Date.now;

  return {
    async check({ action, identifier, ip }: { action: AuthRateLimitAction; identifier: AuthIdentifier; ip: string }) {
      const dimensions = [
        { name: `identifier:${identifier.type}`, raw: identifier.value, config: options.identifier },
        { name: "ip", raw: ip, config: options.ip },
      ] as const;
      const digests = await Promise.all(dimensions.map(({ name, raw }) => hashRateLimitKey(`${action}\u0000${name}\u0000${raw}`)));
      const timestamp = now();
      const windows = dimensions.map(({ config }) => Math.floor(timestamp / (config.windowSeconds * 1000)) * config.windowSeconds * 1000);
      const statements = dimensions.map((_, index) => db.prepare(rateLimitUpsert).bind(digests[index]!, windows[index]!));
      const results = await db.batch<D1CounterRow>(statements);
      let retryAfterSeconds = 0;
      for (let index = 0; index < dimensions.length; index += 1) {
        const row = results[index]?.results?.[0];
        if (!row || typeof row.count !== "number" || typeof row.window_start_ms !== "number") {
          throw new Error("D1 rate limiter did not return a counter value");
        }
        const dimension = dimensions[index]!;
        if (row.count > dimension.config.limit) {
          retryAfterSeconds = Math.max(retryAfterSeconds, retryAfter(row, dimension.config.windowSeconds, timestamp));
        }
      }
      return retryAfterSeconds > 0
        ? { allowed: false, retryAfterSeconds }
        : { allowed: true };
    },
  };
}

export interface D1RequestRateLimiterOptions {
  limit: number;
  windowSeconds: number;
  /** Epoch milliseconds; injectable to make window boundaries deterministic in tests. */
  now?: () => number;
}

/** Fixed-window rate limiter for the OIDC, OAuth2, Steam, and WebAuthn request handlers. */
export function createD1RequestRateLimiter(
  db: D1Database,
  options: D1RequestRateLimiterOptions,
): AuthRequestRateLimiter {
  validateRateLimitWindow("request", { limit: options.limit, windowSeconds: options.windowSeconds });
  const now = options.now ?? Date.now;
  const durationMs = options.windowSeconds * 1000;

  return {
    async check({ action, ip }: { action: AuthRequestRateLimitAction; ip: string }) {
      const timestamp = now();
      const windowStart = Math.floor(timestamp / durationMs) * durationMs;
      const row = await db.prepare(rateLimitUpsert)
        .bind(await hashRateLimitKey(`${action}\u0000request\u0000${ip}`), windowStart)
        .first<D1CounterRow>();
      if (!row || typeof row.count !== "number" || typeof row.window_start_ms !== "number") {
        throw new Error("D1 request rate limiter did not return a counter value");
      }
      if (row.count <= options.limit) return { allowed: true };
      return { allowed: false, retryAfterSeconds: retryAfter(row, options.windowSeconds, timestamp) };
    },
  };
}

export interface D1RateLimitCleanupOptions {
  /** Epoch milliseconds; injectable to make cleanup deterministic in tests. */
  nowMs?: number;
  /** Longest configured rate-limit window, used to retain active counters. */
  maxWindowSeconds: number;
  /** Rows removed per call. Defaults to 500; capped at 1000. */
  batchSize?: number;
}

/** Reclaims finished rate-limit windows; call periodically from a scheduled task alongside auth.cleanupExpired(). */
export async function cleanupD1RateLimits(db: D1Database, options: D1RateLimitCleanupOptions): Promise<void> {
  const nowMs = options.nowMs ?? Date.now();
  const batchSize = options.batchSize ?? 500;
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw new RangeError("nowMs must be a non-negative safe integer");
  validateRateLimitWindow("rate-limit cleanup", { limit: 1, windowSeconds: options.maxWindowSeconds });
  if (!Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > 1000) {
    throw new RangeError("batchSize must be between 1 and 1000");
  }
  const cutoff = nowMs - options.maxWindowSeconds * 1000;
  await db.prepare(
    "DELETE FROM auth_rate_limits WHERE key_hash IN (SELECT key_hash FROM auth_rate_limits WHERE window_start_ms < ? ORDER BY window_start_ms LIMIT ?)",
  ).bind(cutoff, batchSize).run();
}
