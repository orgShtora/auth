import type {
  AuthActionTokenStore,
  ExpiredRecordStore,
  SessionStore,
  StoredSession,
  TotpRecord,
  TotpStore,
} from "./types.js";

export interface PostgresQueryResult {
  readonly rows: Record<string, unknown>[];
}

/** Pass a dedicated connected client, such as a checked-out PoolClient or a per-request Hyperdrive Client. */
export interface PostgresConnection {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
}

export interface PostgresOidcTransaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly nonce: string;
  readonly expiresAtMs: number;
}

export interface PostgresOAuth2Transaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly expiresAtMs: number;
}

export interface PostgresSteamTransaction {
  readonly state: string;
  readonly expiresAtMs: number;
}

export interface PostgresWebAuthnChallenge {
  readonly id: string;
  readonly purpose: "registration" | "authentication";
  readonly userId: string | null;
  readonly value: string;
  readonly expiresAtMs: number;
}

export interface PostgresWebAuthnCredential {
  id: string;
  publicKey: ReturnType<Uint8Array["slice"]>;
  counter: number;
  transports?: string[];
}

/** Consume only matching, unexpired protocol state atomically; expiry cleanup is bounded by its limit. */
export interface PostgresTransactionStore<Transaction extends { readonly state: string; readonly expiresAtMs: number }>
  extends ExpiredRecordStore {
  create(transaction: Transaction): Promise<void>;
  consume(input: { state: string; nowMs: number }): Promise<Transaction | null>;
}

/** Consume challenges atomically only when ID, purpose, owner, and expiry match. */
export interface PostgresWebAuthnChallengeStore extends ExpiredRecordStore {
  create(challenge: PostgresWebAuthnChallenge): Promise<void>;
  consume(input: {
    id: string;
    purpose: PostgresWebAuthnChallenge["purpose"];
    userId: string | null;
    nowMs: number;
  }): Promise<{ value: string } | null>;
}

/** Enforce credential-ID uniqueness and compare-and-set counter updates. */
export interface PostgresWebAuthnCredentialStore {
  listByUserId(userId: string): Promise<readonly PostgresWebAuthnCredential[]>;
  findById(id: string): Promise<{ userId: string; credential: PostgresWebAuthnCredential } | null>;
  create(input: { userId: string; credential: PostgresWebAuthnCredential }): Promise<boolean>;
  updateCounter(input: { id: string; expectedCounter: number; newCounter: number }): Promise<boolean>;
}

export interface PostgresAuthStores {
  sessions: SessionStore;
  actionTokens: AuthActionTokenStore;
  totp: TotpStore;
  oidcTransactions: PostgresTransactionStore<PostgresOidcTransaction>;
  oauth2Transactions: PostgresTransactionStore<PostgresOAuth2Transaction>;
  steamTransactions: PostgresTransactionStore<PostgresSteamTransaction>;
  webauthnChallenges: PostgresWebAuthnChallengeStore;
  webauthnCredentials: PostgresWebAuthnCredentialStore;
}

interface SessionRow extends Record<string, unknown> {
  id: string;
  token_hash: string;
  user_id: string;
  created_at_ms: string | number;
  expires_at_ms: string | number;
  token_issued_at_ms: string | number | null;
}

interface TotpRow extends Record<string, unknown> {
  user_id: string;
  secret: string;
  confirmed: unknown;
  recovery_code_hashes: unknown;
  last_accepted_step: string | number | null;
}

interface OidcRow extends Record<string, unknown> {
  state: string;
  code_verifier: string;
  nonce: string;
  expires_at_ms: string | number;
}

interface OAuth2Row extends Record<string, unknown> {
  state: string;
  code_verifier: string;
  expires_at_ms: string | number;
}

interface CredentialRow extends Record<string, unknown> {
  credential_id: string;
  user_id: string;
  public_key: unknown;
  counter: number | string;
  transports: string[] | null;
}

function assertCleanupLimit(limit: number): void {
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new RangeError("deleteExpired limit must be a positive safe integer");
  }
}

function numberValue(value: number | string): number {
  if (typeof value !== "number" && typeof value !== "string") {
    throw new TypeError("PostgreSQL returned an invalid numeric value");
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new TypeError("PostgreSQL returned an invalid timestamp");
  return parsed;
}

function toStoredSession(row: SessionRow): StoredSession {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    userId: row.user_id,
    createdAtMs: numberValue(row.created_at_ms),
    expiresAtMs: numberValue(row.expires_at_ms),
    ...(row.token_issued_at_ms === null ? {} : { tokenIssuedAtMs: numberValue(row.token_issued_at_ms) }),
  };
}

function parseStringArray(value: unknown): string[] {
  const parsed = typeof value === "string" ? JSON.parse(value) as unknown : value;
  if (!Array.isArray(parsed) || parsed.some((entry) => typeof entry !== "string")) {
    throw new TypeError("PostgreSQL returned an invalid stored string array");
  }
  return parsed;
}

function booleanValue(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (value === "t" || value === "true") return true;
  if (value === "f" || value === "false") return false;
  if (value === 1) return true;
  if (value === 0) return false;
  throw new TypeError("PostgreSQL returned an invalid boolean value");
}

function publicKeyBytes(value: unknown): ReturnType<Uint8Array["slice"]> {
  if (value instanceof Uint8Array) return value.slice();
  if (value instanceof ArrayBuffer) return new Uint8Array(value).slice();
  if (typeof value === "string") {
    const hex = value.startsWith("\\x") ? value.slice(2) : value;
    if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new TypeError("PostgreSQL returned invalid credential public key bytes");
    }
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return bytes;
  }
  throw new TypeError("PostgreSQL returned invalid credential public key bytes");
}

function toTotpRecord(row: TotpRow): TotpRecord {
  return {
    secret: row.secret,
    confirmed: booleanValue(row.confirmed),
    recoveryCodeHashes: parseStringArray(row.recovery_code_hashes),
    lastAcceptedStep: row.last_accepted_step === null ? null : numberValue(row.last_accepted_step),
  };
}

function toCredential(row: CredentialRow): PostgresWebAuthnCredential {
  const transports = row.transports ?? [];
  if (!Array.isArray(transports) || transports.some((value) => typeof value !== "string")) {
    throw new TypeError("PostgreSQL returned invalid WebAuthn transports");
  }
  return {
    id: row.credential_id,
    publicKey: publicKeyBytes(row.public_key),
    counter: numberValue(row.counter),
    ...(transports.length > 0 ? { transports } : {}),
  };
}

/** Create persistent stores using a dedicated connected PostgreSQL client. */
export function createPostgresStores(client: PostgresConnection): PostgresAuthStores {
  const sessions: SessionStore = {
    async create(session) {
      await client.query(
        "INSERT INTO auth_sessions (id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
        [session.id, session.tokenHash, session.userId, session.createdAtMs, session.expiresAtMs, session.tokenIssuedAtMs ?? null],
      );
    },
    async findByTokenHash(tokenHash) {
      const result = await client.query(
        "SELECT id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms FROM auth_sessions WHERE token_hash = $1",
        [tokenHash],
      );
      const row = result.rows[0] as SessionRow | undefined;
      return row ? toStoredSession(row) : null;
    },
    async deleteByTokenHash(tokenHash) {
      await client.query("DELETE FROM auth_sessions WHERE token_hash = $1", [tokenHash]);
    },
    async listByUserId(userId) {
      const result = await client.query(
        "SELECT id, token_hash, user_id, created_at_ms, expires_at_ms, token_issued_at_ms FROM auth_sessions WHERE user_id = $1 ORDER BY created_at_ms DESC, id DESC",
        [userId],
      );
      return result.rows.map((row) => toStoredSession(row as SessionRow));
    },
    async deleteByIdForUser(id, userId) {
      await client.query("DELETE FROM auth_sessions WHERE id = $1 AND user_id = $2", [id, userId]);
    },
    async deleteByUserId(userId) {
      await client.query("DELETE FROM auth_sessions WHERE user_id = $1", [userId]);
    },
    async rotate({ currentTokenHash, replacement, nowMs }) {
      if (replacement.expiresAtMs <= nowMs || replacement.tokenIssuedAtMs !== nowMs) return false;
      // The guarded update makes concurrent rotations a single-winner compare-and-swap.
      try {
        const result = await client.query(
          "UPDATE auth_sessions SET id = $1, token_hash = $2, expires_at_ms = $3, token_issued_at_ms = $4 WHERE token_hash = $5 AND user_id = $6 AND created_at_ms = $7 AND expires_at_ms > $8 RETURNING id",
          [replacement.id, replacement.tokenHash, replacement.expiresAtMs, replacement.tokenIssuedAtMs ?? nowMs,
            currentTokenHash, replacement.userId, replacement.createdAtMs, nowMs],
        );
        return result.rows.length === 1;
      } catch (error) {
        if ((error as { code?: unknown } | null)?.code === "23505") return false;
        throw error;
      }
    },
    async refreshExpiry({ tokenHash, expiresAtMs }) {
      await client.query(
        "UPDATE auth_sessions SET expires_at_ms = GREATEST(expires_at_ms, $1) WHERE token_hash = $2",
        [expiresAtMs, tokenHash],
      );
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT id FROM auth_sessions WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_sessions AS sessions USING expired WHERE sessions.id = expired.id",
        [nowMs, limit],
      );
    },
  };

  const actionTokens: AuthActionTokenStore = {
    async create({ purpose, userId, tokenHash, expiresAtMs }) {
      await client.query(
        "INSERT INTO auth_action_tokens (token_hash, purpose, user_id, expires_at_ms) VALUES ($1, $2, $3, $4) ON CONFLICT (purpose, user_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, expires_at_ms = EXCLUDED.expires_at_ms",
        [tokenHash, purpose, userId, expiresAtMs],
      );
    },
    async consume({ purpose, tokenHash, nowMs }) {
      const result = await client.query(
        "DELETE FROM auth_action_tokens WHERE purpose = $1 AND token_hash = $2 AND expires_at_ms > $3 RETURNING user_id",
        [purpose, tokenHash, nowMs],
      );
      const row = result.rows[0] as { user_id: string } | undefined;
      return row ? { userId: row.user_id } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT token_hash FROM auth_action_tokens WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_action_tokens AS tokens USING expired WHERE tokens.token_hash = expired.token_hash",
        [nowMs, limit],
      );
    },
  };

  const totp: TotpStore = {
    async get(userId) {
      const result = await client.query(
        "SELECT user_id, secret, confirmed, recovery_code_hashes, last_accepted_step FROM auth_totp_records WHERE user_id = $1",
        [userId],
      );
      const row = result.rows[0] as TotpRow | undefined;
      return row ? toTotpRecord(row) : null;
    },
    async set(userId, record) {
      if (new Set(record.recoveryCodeHashes).size !== record.recoveryCodeHashes.length) {
        throw new TypeError("TOTP recovery code hashes must be unique");
      }
      await client.query(
        "INSERT INTO auth_totp_records (user_id, secret, confirmed, recovery_code_hashes, last_accepted_step) VALUES ($1, $2, $3, $4::jsonb, $5) ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, confirmed = EXCLUDED.confirmed, recovery_code_hashes = EXCLUDED.recovery_code_hashes, last_accepted_step = EXCLUDED.last_accepted_step",
        [userId, record.secret, record.confirmed, JSON.stringify(record.recoveryCodeHashes), record.lastAcceptedStep ?? null],
      );
    },
    async delete(userId) {
      await client.query("DELETE FROM auth_totp_records WHERE user_id = $1", [userId]);
    },
    async consumeRecoveryCode(userId, codeHash) {
      // Check and remove the hash in one statement so a recovery code has one winner.
      const result = await client.query(
        "UPDATE auth_totp_records SET recovery_code_hashes = recovery_code_hashes - $2 WHERE user_id = $1 AND recovery_code_hashes ? $2 RETURNING user_id",
        [userId, codeHash],
      );
      return result.rows.length === 1;
    },
    async consumeAcceptedStep(userId, step) {
      // One guarded update makes a replayed or concurrently accepted step lose.
      const result = await client.query(
        "UPDATE auth_totp_records SET last_accepted_step = $2 WHERE user_id = $1 AND confirmed AND (last_accepted_step IS NULL OR last_accepted_step < $2) RETURNING user_id",
        [userId, step],
      );
      return result.rows.length === 1;
    },
  };

  const oidcTransactions: PostgresTransactionStore<PostgresOidcTransaction> = {
    async create(transaction) {
      await client.query(
        "INSERT INTO auth_oidc_transactions (state, code_verifier, nonce, expires_at_ms) VALUES ($1, $2, $3, $4)",
        [transaction.state, transaction.codeVerifier, transaction.nonce, transaction.expiresAtMs],
      );
    },
    async consume({ state, nowMs }) {
      const result = await client.query(
        "DELETE FROM auth_oidc_transactions WHERE state = $1 AND expires_at_ms > $2 RETURNING state, code_verifier, nonce, expires_at_ms",
        [state, nowMs],
      );
      const row = result.rows[0] as OidcRow | undefined;
      return row ? {
        state: row.state,
        codeVerifier: row.code_verifier,
        nonce: row.nonce,
        expiresAtMs: numberValue(row.expires_at_ms),
      } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT state FROM auth_oidc_transactions WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_oidc_transactions AS transactions USING expired WHERE transactions.state = expired.state",
        [nowMs, limit],
      );
    },
  };

  const oauth2Transactions: PostgresTransactionStore<PostgresOAuth2Transaction> = {
    async create(transaction) {
      await client.query(
        "INSERT INTO auth_oauth2_transactions (state, code_verifier, expires_at_ms) VALUES ($1, $2, $3)",
        [transaction.state, transaction.codeVerifier, transaction.expiresAtMs],
      );
    },
    async consume({ state, nowMs }) {
      const result = await client.query(
        "DELETE FROM auth_oauth2_transactions WHERE state = $1 AND expires_at_ms > $2 RETURNING state, code_verifier, expires_at_ms",
        [state, nowMs],
      );
      const row = result.rows[0] as OAuth2Row | undefined;
      return row ? { state: row.state, codeVerifier: row.code_verifier, expiresAtMs: numberValue(row.expires_at_ms) } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT state FROM auth_oauth2_transactions WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_oauth2_transactions AS transactions USING expired WHERE transactions.state = expired.state",
        [nowMs, limit],
      );
    },
  };

  const steamTransactions: PostgresTransactionStore<PostgresSteamTransaction> = {
    async create(transaction) {
      await client.query(
        "INSERT INTO auth_steam_transactions (state, expires_at_ms) VALUES ($1, $2)",
        [transaction.state, transaction.expiresAtMs],
      );
    },
    async consume({ state, nowMs }) {
      const result = await client.query(
        "DELETE FROM auth_steam_transactions WHERE state = $1 AND expires_at_ms > $2 RETURNING state, expires_at_ms",
        [state, nowMs],
      );
      const row = result.rows[0] as { state: string; expires_at_ms: string | number } | undefined;
      return row ? { state: row.state, expiresAtMs: numberValue(row.expires_at_ms) } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT state FROM auth_steam_transactions WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_steam_transactions AS transactions USING expired WHERE transactions.state = expired.state",
        [nowMs, limit],
      );
    },
  };

  const webauthnChallenges: PostgresWebAuthnChallengeStore = {
    async create(challenge) {
      await client.query(
        "INSERT INTO auth_webauthn_challenges (id, purpose, user_id, value, expires_at_ms) VALUES ($1, $2, $3, $4, $5)",
        [challenge.id, challenge.purpose, challenge.userId, challenge.value, challenge.expiresAtMs],
      );
    },
    async consume({ id, purpose, userId, nowMs }) {
      const result = await client.query(
        "DELETE FROM auth_webauthn_challenges WHERE id = $1 AND purpose = $2 AND user_id IS NOT DISTINCT FROM $3 AND expires_at_ms > $4 RETURNING value",
        [id, purpose, userId, nowMs],
      );
      const row = result.rows[0] as { value: string } | undefined;
      return row ? { value: row.value } : null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      await client.query(
        "WITH expired AS (SELECT id FROM auth_webauthn_challenges WHERE expires_at_ms <= $1 ORDER BY expires_at_ms LIMIT $2) DELETE FROM auth_webauthn_challenges AS challenges USING expired WHERE challenges.id = expired.id",
        [nowMs, limit],
      );
    },
  };

  const webauthnCredentials: PostgresWebAuthnCredentialStore = {
    async listByUserId(userId) {
      const result = await client.query(
        "SELECT credential_id, user_id, public_key, counter, transports FROM auth_webauthn_credentials WHERE user_id = $1 ORDER BY credential_id",
        [userId],
      );
      return result.rows.map((row) => toCredential(row as CredentialRow));
    },
    async findById(id) {
      const result = await client.query(
        "SELECT credential_id, user_id, public_key, counter, transports FROM auth_webauthn_credentials WHERE credential_id = $1",
        [id],
      );
      const row = result.rows[0] as CredentialRow | undefined;
      return row ? { userId: row.user_id, credential: toCredential(row) } : null;
    },
    async create({ userId, credential }) {
      const result = await client.query(
        "INSERT INTO auth_webauthn_credentials (credential_id, user_id, public_key, counter, transports) VALUES ($1, $2, $3, $4, $5::jsonb) ON CONFLICT (credential_id) DO NOTHING RETURNING credential_id",
        [credential.id, userId, credential.publicKey, credential.counter, JSON.stringify(credential.transports ?? [])],
      );
      return result.rows.length === 1;
    },
    async updateCounter({ id, expectedCounter, newCounter }) {
      const result = await client.query(
        "UPDATE auth_webauthn_credentials SET counter = $1 WHERE credential_id = $2 AND counter = $3 RETURNING credential_id",
        [newCounter, id, expectedCounter],
      );
      return result.rows.length === 1;
    },
  };

  return { sessions, actionTokens, totp, oidcTransactions, oauth2Transactions, steamTransactions, webauthnChallenges, webauthnCredentials };
}
