import type {
  AuthActionTokenPurpose,
  AuthActionTokenStore,
  SessionStore,
  StoredSession,
  TotpRecord,
  TotpStore,
} from "../src/types.js";
import type { PersistentStoreSet, WebAuthnCredential } from "./store-contracts.js";

function assertCleanupLimit(limit: number): void {
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new RangeError("cleanup limit must be a positive safe integer");
  }
}

export function createMemoryStores(): PersistentStoreSet {
  const sessions = new Map<string, StoredSession>();
  const actionTokens = new Map<string, { purpose: AuthActionTokenPurpose; userId: string; tokenHash: string; expiresAtMs: number }>();
  const totpRecords = new Map<string, TotpRecord>();
  const oidcTransactions = new Map<string, { state: string; codeVerifier: string; nonce: string; expiresAtMs: number }>();
  const oauth2Transactions = new Map<string, { state: string; codeVerifier: string; expiresAtMs: number }>();
  const steamTransactions = new Map<string, { state: string; expiresAtMs: number }>();
  const webauthnChallenges = new Map<string, { id: string; purpose: "registration" | "authentication"; userId: string | null; value: string; expiresAtMs: number }>();
  const credentials = new Map<string, { userId: string; credential: WebAuthnCredential }>();

  const sessionsStore: SessionStore = {
    async create(session) {
      if (sessions.has(session.tokenHash) || [...sessions.values()].some((existing) => existing.id === session.id)) {
        throw new Error("duplicate session id or token hash");
      }
      sessions.set(session.tokenHash, session);
    },
    async findByTokenHash(tokenHash) { return sessions.get(tokenHash) ?? null; },
    async deleteByTokenHash(tokenHash) { sessions.delete(tokenHash); },
    async listByUserId(userId) {
      return [...sessions.values()]
        .filter((session) => session.userId === userId)
        .sort((a, b) => b.createdAtMs - a.createdAtMs || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
    },
    async deleteByIdForUser(id, userId) {
      for (const [tokenHash, session] of sessions) {
        if (session.id === id && session.userId === userId) sessions.delete(tokenHash);
      }
    },
    async deleteByUserId(userId) {
      for (const [tokenHash, session] of sessions) {
        if (session.userId === userId) sessions.delete(tokenHash);
      }
    },
    async rotate({ currentTokenHash, replacement, nowMs }) {
      const current = sessions.get(currentTokenHash);
      if (!current || current.expiresAtMs <= nowMs || current.userId !== replacement.userId ||
          current.createdAtMs !== replacement.createdAtMs || replacement.tokenIssuedAtMs !== nowMs ||
          sessions.has(replacement.tokenHash) ||
          [...sessions.values()].some((existing) => existing.id === replacement.id && existing.tokenHash !== currentTokenHash)) return false;
      sessions.delete(currentTokenHash);
      sessions.set(replacement.tokenHash, replacement);
      return true;
    },
    async refreshExpiry({ tokenHash, expiresAtMs }) {
      const session = sessions.get(tokenHash);
      if (session && expiresAtMs > session.expiresAtMs) sessions.set(tokenHash, { ...session, expiresAtMs });
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      let deleted = 0;
      for (const [tokenHash, session] of sessions) {
        if (session.expiresAtMs <= nowMs && deleted < limit) {
          sessions.delete(tokenHash);
          deleted += 1;
        }
      }
    },
  };

  const actionTokenStore: AuthActionTokenStore = {
    async create(record) { actionTokens.set(`${record.purpose}:${record.userId}`, record); },
    async consume({ purpose, tokenHash, nowMs }) {
      for (const [key, record] of actionTokens) {
        if (record.purpose === purpose && record.tokenHash === tokenHash && record.expiresAtMs > nowMs) {
          actionTokens.delete(key);
          return { userId: record.userId };
        }
      }
      return null;
    },
    async deleteExpired({ nowMs, limit }) {
      assertCleanupLimit(limit);
      let deleted = 0;
      for (const [key, record] of actionTokens) {
        if (record.expiresAtMs <= nowMs && deleted < limit) {
          actionTokens.delete(key);
          deleted += 1;
        }
      }
    },
  };

  const totp: TotpStore = {
    async get(userId) {
      const record = totpRecords.get(userId);
      return record ? { ...record, recoveryCodeHashes: [...record.recoveryCodeHashes] } : null;
    },
    async set(userId, record) {
      if (new Set(record.recoveryCodeHashes).size !== record.recoveryCodeHashes.length) {
        throw new TypeError("TOTP recovery code hashes must be unique");
      }
      totpRecords.set(userId, { ...record, recoveryCodeHashes: [...record.recoveryCodeHashes] });
    },
    async delete(userId) { totpRecords.delete(userId); },
    async consumeRecoveryCode(userId, codeHash) {
      const record = totpRecords.get(userId);
      if (!record) return false;
      const index = record.recoveryCodeHashes.indexOf(codeHash);
      if (index < 0) return false;
      const recoveryCodeHashes = [...record.recoveryCodeHashes];
      recoveryCodeHashes.splice(index, 1);
      totpRecords.set(userId, { ...record, recoveryCodeHashes });
      return true;
    },
    async consumeAcceptedStep(userId, step) {
      const record = totpRecords.get(userId);
      if (!record?.confirmed || (record.lastAcceptedStep != null && record.lastAcceptedStep >= step)) return false;
      totpRecords.set(userId, { ...record, lastAcceptedStep: step });
      return true;
    },
  };

  function transactionStore<T extends { state: string; expiresAtMs: number }>(records: Map<string, T>) {
    return {
      async create(record: T) { records.set(record.state, record); },
      async consume({ state, nowMs }: { state: string; nowMs: number }) {
        const record = records.get(state);
        if (!record || record.expiresAtMs <= nowMs) return null;
        records.delete(state);
        return record;
      },
      async deleteExpired({ nowMs, limit }: { nowMs: number; limit: number }) {
        assertCleanupLimit(limit);
        let deleted = 0;
        for (const [state, record] of records) {
          if (record.expiresAtMs <= nowMs && deleted < limit) {
            records.delete(state);
            deleted += 1;
          }
        }
      },
    };
  }

  return {
    sessions: sessionsStore,
    actionTokens: actionTokenStore,
    totp,
    oidcTransactions: transactionStore(oidcTransactions),
    oauth2Transactions: transactionStore(oauth2Transactions),
    steamTransactions: transactionStore(steamTransactions),
    webauthnChallenges: {
      async create(challenge) { webauthnChallenges.set(challenge.id, challenge); },
      async consume({ id, purpose, userId, nowMs }) {
        const challenge = webauthnChallenges.get(id);
        if (!challenge || challenge.purpose !== purpose || challenge.userId !== userId || challenge.expiresAtMs <= nowMs) return null;
        webauthnChallenges.delete(id);
        return { value: challenge.value };
      },
      async deleteExpired({ nowMs, limit }) {
        assertCleanupLimit(limit);
        let deleted = 0;
        for (const [id, challenge] of webauthnChallenges) {
          if (challenge.expiresAtMs <= nowMs && deleted < limit) {
            webauthnChallenges.delete(id);
            deleted += 1;
          }
        }
      },
    },
    webauthnCredentials: {
      async listByUserId(userId) { return [...credentials.values()].filter((entry) => entry.userId === userId).map((entry) => entry.credential); },
      async findById(id) {
        const entry = credentials.get(id);
        return entry ? { userId: entry.userId, credential: entry.credential } : null;
      },
      async create({ userId, credential }) {
        if (credentials.has(credential.id)) return false;
        const stored = {
          ...credential,
          publicKey: credential.publicKey.slice(),
          ...(credential.transports?.length ? { transports: [...credential.transports] } : {}),
        };
        credentials.set(credential.id, { userId, credential: stored });
        return true;
      },
      async updateCounter({ id, expectedCounter, newCounter }) {
        const entry = credentials.get(id);
        if (!entry || entry.credential.counter !== expectedCounter) return false;
        credentials.set(id, { ...entry, credential: { ...entry.credential, counter: newCounter } });
        return true;
      },
    },
  };
}
