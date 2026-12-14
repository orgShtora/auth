import type { AuthActionTokenPurpose, AuthActionTokenStore, SessionStore, StoredSession, TotpStore } from "../src/types.js";

export interface TransactionStore<Transaction extends { state: string; expiresAtMs: number }> {
  create(transaction: Transaction): Promise<void>;
  consume(input: { state: string; nowMs: number }): Promise<Transaction | null>;
  deleteExpired(input: { nowMs: number; limit: number }): Promise<void>;
}

export interface WebAuthnChallenge {
  id: string;
  purpose: "registration" | "authentication";
  userId: string | null;
  value: string;
  expiresAtMs: number;
}

export interface WebAuthnChallengeStore {
  create(challenge: WebAuthnChallenge): Promise<void>;
  consume(input: { id: string; purpose: WebAuthnChallenge["purpose"]; userId: string | null; nowMs: number }): Promise<{ value: string } | null>;
  deleteExpired(input: { nowMs: number; limit: number }): Promise<void>;
}

export interface WebAuthnCredential {
  id: string;
  publicKey: ReturnType<Uint8Array["slice"]>;
  counter: number;
  transports?: string[];
}

export interface WebAuthnCredentialStore {
  listByUserId(userId: string): Promise<readonly WebAuthnCredential[]>;
  findById(id: string): Promise<{ userId: string; credential: WebAuthnCredential } | null>;
  create(input: { userId: string; credential: WebAuthnCredential }): Promise<boolean>;
  updateCounter(input: { id: string; expectedCounter: number; newCounter: number }): Promise<boolean>;
}

export interface PersistentStoreSet {
  sessions: SessionStore;
  actionTokens: AuthActionTokenStore;
  totp: TotpStore;
  oidcTransactions: TransactionStore<{ state: string; codeVerifier: string; nonce: string; expiresAtMs: number }>;
  oauth2Transactions: TransactionStore<{ state: string; codeVerifier: string; expiresAtMs: number }>;
  steamTransactions: TransactionStore<{ state: string; expiresAtMs: number }>;
  webauthnChallenges: WebAuthnChallengeStore;
  webauthnCredentials: WebAuthnCredentialStore;
}

export type RegisterTest = (name: string, run: () => Promise<void>) => void;

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function equal(actual: unknown, expected: unknown, message: string): void {
  if (actual !== expected) throw new Error(`${message}: expected ${String(expected)}, received ${String(actual)}`);
}

async function randomHash(): Promise<string> {
  const input = new TextEncoder().encode(globalThis.crypto.randomUUID());
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", input));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function newSession(userId: string, tokenHash: string, nowMs: number): StoredSession {
  return { id: globalThis.crypto.randomUUID(), tokenHash, userId, createdAtMs: nowMs, expiresAtMs: nowMs + 60_000 };
}

export function registerPersistentStoreContracts(register: RegisterTest, stores: PersistentStoreSet, prefix: string): void {
  register(`${prefix}: session lookup, atomic rotation, and owner-scoped deletion`, async () => {
    if (!stores.sessions.rotate) throw new Error("SessionStore.rotate is required by the adapter contract");
    const nowMs = Date.now();
    const userId = globalThis.crypto.randomUUID();
    const oldHash = await randomHash();
    await stores.sessions.create(newSession(userId, oldHash, nowMs));
    equal((await stores.sessions.findByTokenHash(oldHash))?.userId, userId, "session lookup returns owner");

    const newHashes = await Promise.all([randomHash(), randomHash()]);
    const outcomes = await Promise.all(newHashes.map((tokenHash) => stores.sessions.rotate!({
      currentTokenHash: oldHash,
      replacement: { ...newSession(userId, tokenHash, nowMs + 1), createdAtMs: nowMs, tokenIssuedAtMs: nowMs + 1 },
      nowMs: nowMs + 1,
    })));
    equal(outcomes.filter(Boolean).length, 1, "one rotation wins");
    equal(await stores.sessions.findByTokenHash(oldHash), null, "old token hash is consumed");
    const live = (await stores.sessions.listByUserId(userId)).filter((session) => session.expiresAtMs > nowMs);
    equal(live.length, 1, "one successor remains");
    equal(live[0]?.createdAtMs, nowMs, "rotation preserves original session creation time");
    equal(live[0]?.tokenIssuedAtMs, nowMs + 1, "rotation records the new token issue time");

    const otherUser = globalThis.crypto.randomUUID();
    const otherHash = await randomHash();
    await stores.sessions.create(newSession(otherUser, otherHash, nowMs));
    await stores.sessions.deleteByIdForUser(live[0]!.id, otherUser);
    assert(await stores.sessions.findByTokenHash(live[0]!.tokenHash), "wrong owner cannot delete session");
    const collision = await stores.sessions.rotate({
      currentTokenHash: live[0]!.tokenHash,
      replacement: { ...newSession(userId, otherHash, nowMs + 2), createdAtMs: nowMs, tokenIssuedAtMs: nowMs + 2 },
      nowMs: nowMs + 2,
    });
    equal(collision, false, "rotation onto an existing token hash loses instead of throwing");
    assert(await stores.sessions.findByTokenHash(live[0]!.tokenHash), "failed collision rotation keeps the live session");
    await stores.sessions.deleteByUserId(otherUser);
    await stores.sessions.create(newSession(otherUser, otherHash, nowMs));
    await stores.sessions.deleteByUserId(userId);
    equal(await stores.sessions.findByTokenHash(live[0]!.tokenHash), null, "owner deletes own session");
    assert(await stores.sessions.findByTokenHash(otherHash), "owner delete leaves another user's session");
    await stores.sessions.deleteByUserId(otherUser);
  });

  register(`${prefix}: expiry refresh is monotonic and cleanup is bounded`, async () => {
    if (!stores.sessions.refreshExpiry) throw new Error("SessionStore.refreshExpiry is required by the adapter contract");
    const nowMs = Date.now();
    const userId = globalThis.crypto.randomUUID();
    const activeHash = await randomHash();
    await stores.sessions.create(newSession(userId, activeHash, nowMs));
    await stores.sessions.refreshExpiry({ tokenHash: activeHash, expiresAtMs: nowMs + 120_000 });
    await stores.sessions.refreshExpiry({ tokenHash: activeHash, expiresAtMs: nowMs + 90_000 });
    equal((await stores.sessions.findByTokenHash(activeHash))?.expiresAtMs, nowMs + 120_000, "refresh never shortens expiry");

    for (const tokenHash of await Promise.all([randomHash(), randomHash()])) {
      await stores.sessions.create({ ...newSession(userId, tokenHash, nowMs - 60_000), expiresAtMs: nowMs - 1 });
    }
    await stores.sessions.deleteExpired({ nowMs, limit: 1 });
    equal((await stores.sessions.listByUserId(userId)).filter((session) => session.expiresAtMs <= nowMs).length, 1, "cleanup respects limit");
    assert(await stores.sessions.findByTokenHash(activeHash), "cleanup preserves active session");
    await stores.sessions.deleteByUserId(userId);

    const cleanupStores = [
      ["sessions", stores.sessions],
      ["action tokens", stores.actionTokens],
      ["OIDC transactions", stores.oidcTransactions],
      ["OAuth2 transactions", stores.oauth2Transactions],
      ["Steam transactions", stores.steamTransactions],
      ["WebAuthn challenges", stores.webauthnChallenges],
    ] as const;
    for (const [name, cleanupStore] of cleanupStores) {
      for (const limit of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
        let rejected = false;
        try {
          await cleanupStore.deleteExpired({ nowMs, limit });
        } catch {
          rejected = true;
        }
        assert(rejected, `${name} rejects invalid cleanup limit ${String(limit)}`);
      }
    }
  });

  register(`${prefix}: action tokens replace and consume once for every purpose`, async () => {
    const nowMs = Date.now();
    const userId = globalThis.crypto.randomUUID();
    const purposes: readonly AuthActionTokenPurpose[] = [
      "email-verification",
      "password-reset",
      "magic-link",
      "totp-challenge",
    ];
    for (const purpose of purposes) {
      const replacedHash = await randomHash();
      const activeHash = await randomHash();
      await stores.actionTokens.create({ purpose, userId, tokenHash: replacedHash, expiresAtMs: nowMs + 60_000 });
      await stores.actionTokens.create({ purpose, userId, tokenHash: activeHash, expiresAtMs: nowMs + 60_000 });
      equal(await stores.actionTokens.consume({ purpose, tokenHash: replacedHash, nowMs }), null, `${purpose} replacement invalidates prior token`);
      const mismatchedPurpose: AuthActionTokenPurpose = purpose === "magic-link" ? "password-reset" : "magic-link";
      equal(await stores.actionTokens.consume({ purpose: mismatchedPurpose, tokenHash: activeHash, nowMs }), null, `${purpose} token rejects a mismatched purpose`);
      const consumed = await Promise.all(Array.from({ length: 2 }, () => stores.actionTokens.consume({ purpose, tokenHash: activeHash, nowMs })));
      equal(consumed.filter(Boolean).length, 1, `${purpose} concurrent consume has one winner`);
      equal(consumed.find(Boolean)?.userId, userId, `${purpose} consume returns owning user`);

      const expiredHash = await randomHash();
      await stores.actionTokens.create({ purpose, userId, tokenHash: expiredHash, expiresAtMs: nowMs });
      equal(await stores.actionTokens.consume({ purpose, tokenHash: expiredHash, nowMs }), null, `${purpose} token is rejected at exact expiry`);
      await stores.actionTokens.deleteExpired({ nowMs, limit: 100 });
    }
  });

  register(`${prefix}: session list is newest-first with a stable tie-break`, async () => {
    const userId = globalThis.crypto.randomUUID();
    const nowMs = Date.now();
    await stores.sessions.create({ id: "session-a", tokenHash: await randomHash(), userId, createdAtMs: nowMs, expiresAtMs: nowMs + 60_000 });
    await stores.sessions.create({ id: "session-b", tokenHash: await randomHash(), userId, createdAtMs: nowMs, expiresAtMs: nowMs + 60_000 });
    await stores.sessions.create({ id: "session-c", tokenHash: await randomHash(), userId, createdAtMs: nowMs + 1, expiresAtMs: nowMs + 60_000 });
    const listed = await stores.sessions.listByUserId(userId);
    equal(listed.map((session) => session.id).join(","), "session-c,session-b,session-a", "sessions sort by createdAtMs desc, then id desc");
    await stores.sessions.deleteByUserId(userId);
  });

  register(`${prefix}: TOTP set round-trips the accepted step`, async () => {
    const userId = globalThis.crypto.randomUUID();
    await stores.totp.set(userId, { secret: "JBSWY3DPEHPK3PXP", confirmed: true, recoveryCodeHashes: [], lastAcceptedStep: 7 });
    equal((await stores.totp.get(userId))?.lastAcceptedStep, 7, "set persists lastAcceptedStep");
    const record = await stores.totp.get(userId);
    assert(record, "TOTP record exists");
    await stores.totp.set(userId, { ...record, confirmed: false });
    equal((await stores.totp.get(userId))?.lastAcceptedStep, 7, "replacing the record preserves the accepted step supplied by the caller");
    await stores.totp.delete(userId);
  });

  register(`${prefix}: Steam transactions are single-use and expiry-checked`, async () => {
    const nowMs = Date.now();
    const state = globalThis.crypto.randomUUID();
    await stores.steamTransactions.create({ state, expiresAtMs: nowMs + 60_000 });
    equal((await stores.steamTransactions.consume({ state, nowMs }))?.state, state, "Steam transaction is consumed");
    equal(await stores.steamTransactions.consume({ state, nowMs }), null, "Steam state cannot be reused");
    const expired = globalThis.crypto.randomUUID();
    await stores.steamTransactions.create({ state: expired, expiresAtMs: nowMs });
    equal(await stores.steamTransactions.consume({ state: expired, nowMs }), null, "expired Steam state is rejected at exact expiry");
    await stores.steamTransactions.deleteExpired({ nowMs, limit: 20 });
  });

  register(`${prefix}: TOTP recovery codes are consumed once`, async () => {
    const userId = globalThis.crypto.randomUUID();
    const hashes = await Promise.all([randomHash(), randomHash()]);
    await stores.totp.set(userId, { secret: "JBSWY3DPEHPK3PXP", confirmed: true, recoveryCodeHashes: hashes });
    equal((await stores.totp.get(userId))?.recoveryCodeHashes.length, 2, "TOTP record is persisted");
    const outcomes = await Promise.all([
      stores.totp.consumeRecoveryCode(userId, hashes[0]!),
      stores.totp.consumeRecoveryCode(userId, hashes[0]!),
    ]);
    equal(outcomes.filter(Boolean).length, 1, "recovery code has one winner");
    equal((await stores.totp.get(userId))?.recoveryCodeHashes.length, 1, "consumed hash is removed");
    await stores.totp.delete(userId);
    equal(await stores.totp.get(userId), null, "TOTP record is deleted");
  });

  register(`${prefix}: accepted TOTP time steps are single-use and monotonic`, async () => {
    const userId = globalThis.crypto.randomUUID();
    await stores.totp.set(userId, { secret: "JBSWY3DPEHPK3PXP", confirmed: true, recoveryCodeHashes: [] });
    equal(await stores.totp.consumeAcceptedStep(userId, 42), true, "first acceptance of a step succeeds");
    const concurrent = await Promise.all([
      stores.totp.consumeAcceptedStep(userId, 43),
      stores.totp.consumeAcceptedStep(userId, 43),
    ]);
    equal(concurrent.filter(Boolean).length, 1, "concurrent same-step acceptance has one winner");
    equal(await stores.totp.consumeAcceptedStep(userId, 43), false, "an accepted step cannot be replayed");
    equal(await stores.totp.consumeAcceptedStep(userId, 42), false, "a stale step loses");
    equal(await stores.totp.consumeAcceptedStep(userId, 44), true, "a newer step is accepted");

    await stores.totp.delete(userId);
    equal(await stores.totp.consumeAcceptedStep(userId, 50), false, "a missing record rejects");
    await stores.totp.set(userId, { secret: "JBSWY3DPEHPK3PXP", confirmed: false, recoveryCodeHashes: [] });
    equal(await stores.totp.consumeAcceptedStep(userId, 51), false, "an unconfirmed record rejects");
    await stores.totp.delete(userId);
  });

  register(`${prefix}: OIDC and OAuth2 states are single-use and expiry-checked`, async () => {
    const nowMs = Date.now();
    const oidcState = globalThis.crypto.randomUUID();
    await stores.oidcTransactions.create({ state: oidcState, codeVerifier: "private-verifier", nonce: "private-nonce", expiresAtMs: nowMs + 60_000 });
    equal((await stores.oidcTransactions.consume({ state: oidcState, nowMs }))?.nonce, "private-nonce", "OIDC transaction is consumed");
    equal(await stores.oidcTransactions.consume({ state: oidcState, nowMs }), null, "OIDC state cannot be reused");

    const oauthState = globalThis.crypto.randomUUID();
    await stores.oauth2Transactions.create({ state: oauthState, codeVerifier: "private-verifier", expiresAtMs: nowMs - 1 });
    equal(await stores.oauth2Transactions.consume({ state: oauthState, nowMs }), null, "expired OAuth2 state is rejected");
    await stores.oidcTransactions.deleteExpired({ nowMs, limit: 20 });
    await stores.oauth2Transactions.deleteExpired({ nowMs, limit: 20 });
  });

  register(`${prefix}: WebAuthn challenges are owner-bound and single-use`, async () => {
    const nowMs = Date.now();
    const challenge: WebAuthnChallenge = {
      id: globalThis.crypto.randomUUID(),
      purpose: "authentication",
      userId: globalThis.crypto.randomUUID(),
      value: globalThis.crypto.randomUUID(),
      expiresAtMs: nowMs + 60_000,
    };
    await stores.webauthnChallenges.create(challenge);
    equal(await stores.webauthnChallenges.consume({ ...challenge, userId: globalThis.crypto.randomUUID(), nowMs }), null, "wrong user cannot consume challenge");
    equal((await stores.webauthnChallenges.consume({ ...challenge, nowMs }))?.value, challenge.value, "matching challenge is consumed");
    equal(await stores.webauthnChallenges.consume({ ...challenge, nowMs }), null, "challenge cannot be reused");
  });

  register(`${prefix}: WebAuthn credential ID and counter are protected by constraints`, async () => {
    const userId = globalThis.crypto.randomUUID();
    const credential: WebAuthnCredential = { id: globalThis.crypto.randomUUID(), publicKey: new Uint8Array([1, 2, 3]), counter: 0, transports: ["internal"] };
    assert(await stores.webauthnCredentials.create({ userId, credential }), "first credential create succeeds");
    equal(await stores.webauthnCredentials.create({ userId, credential }), false, "duplicate credential ID is rejected");
    const stored = await stores.webauthnCredentials.findById(credential.id);
    equal(stored?.userId, userId, "credential lookup returns owner");
    equal(stored?.credential.publicKey[1], 2, "credential key bytes are preserved");
    equal(stored?.credential.transports?.join(","), "internal", "credential transports are preserved");
    const emptyTransports: WebAuthnCredential = { id: globalThis.crypto.randomUUID(), publicKey: new Uint8Array([4, 5]), counter: 0, transports: [] };
    assert(await stores.webauthnCredentials.create({ userId, credential: emptyTransports }), "empty-transport credential create succeeds");
    equal((await stores.webauthnCredentials.findById(emptyTransports.id))?.credential.transports?.length ?? 0, 0, "empty transports round-trip as no transports");
    assert(await stores.webauthnCredentials.updateCounter({ id: credential.id, expectedCounter: 0, newCounter: 1 }), "expected counter update succeeds");
    equal(await stores.webauthnCredentials.updateCounter({ id: credential.id, expectedCounter: 0, newCounter: 2 }), false, "stale counter loses CAS");
    equal((await stores.webauthnCredentials.findById(credential.id))?.credential.counter, 1, "only the successful counter is stored");
  });
}
