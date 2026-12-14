import { describe, expect, test } from "bun:test";
import { Client } from "pg";
import { createPostgresStores, type PostgresConnection } from "../src/postgres.js";

describe("PostgreSQL adapter public types", () => {
  test("accept a dedicated node-postgres client without opening a connection", () => {
    const stores = createPostgresStores(new Client());
    expect(stores.sessions.rotate).toBeDefined();
    expect(stores.actionTokens.consume).toBeDefined();
    expect(stores.steamTransactions.consume).toBeDefined();
  });
});

class FakeConnection implements PostgresConnection {
  readonly queries: Array<{ text: string; values?: unknown[] }> = [];
  readonly results: Array<{ rows: Record<string, unknown>[] }> = [];

  async query(text: string, values?: unknown[]) {
    this.queries.push({ text, values });
    return this.results.shift() ?? { rows: [] };
  }
}

describe("PostgreSQL adapter row conversion (fake connection)", () => {
  test("totp.set persists lastAcceptedStep", async () => {
    const conn = new FakeConnection();
    const stores = createPostgresStores(conn);
    await stores.totp.set("user-1", { secret: "s", confirmed: true, recoveryCodeHashes: [], lastAcceptedStep: 7 });
    expect(conn.queries[0]!.text).toContain("last_accepted_step");
    expect(conn.queries[0]!.values).toEqual(["user-1", "s", true, "[]", 7]);
  });

  test("totp.get coerces boolean representations and rejects invalid ones", async () => {
    const conn = new FakeConnection();
    const stores = createPostgresStores(conn);
    const base = { user_id: "user-1", secret: "s", recovery_code_hashes: [], last_accepted_step: null };
    conn.results.push({ rows: [{ ...base, confirmed: "t" }] });
    expect((await stores.totp.get("user-1"))?.confirmed).toBe(true);
    conn.results.push({ rows: [{ ...base, confirmed: "f" }] });
    expect((await stores.totp.get("user-1"))?.confirmed).toBe(false);
    conn.results.push({ rows: [{ ...base, confirmed: "yes" }] });
    await expect(stores.totp.get("user-1")).rejects.toThrow("invalid boolean");
  });

  test("credential public key accepts hex BYTEA text and rejects invalid values", async () => {
    const conn = new FakeConnection();
    const stores = createPostgresStores(conn);
    const row = { credential_id: "cred-1", user_id: "user-1", counter: "3", transports: ["internal"] };
    conn.results.push({ rows: [{ ...row, public_key: "\\x0102" }] });
    const found = await stores.webauthnCredentials.findById("cred-1");
    expect([...found!.credential.publicKey]).toEqual([1, 2]);
    expect(found!.credential.counter).toBe(3);
    expect(found!.credential.transports).toEqual(["internal"]);

    conn.results.push({ rows: [{ ...row, public_key: "zz" }] });
    await expect(stores.webauthnCredentials.findById("cred-1")).rejects.toThrow("invalid credential public key");
    conn.results.push({ rows: [{ ...row, public_key: 42 }] });
    await expect(stores.webauthnCredentials.findById("cred-1")).rejects.toThrow("invalid credential public key");
  });

  test("session rotate maps unique-violation to false and rethrows other errors", async () => {
    const replacement = { id: "s2", tokenHash: "h2", userId: "u1", createdAtMs: 10, expiresAtMs: 1000, tokenIssuedAtMs: 500 };

    const dup = new FakeConnection();
    dup.query = async () => {
      const error = new Error("duplicate key") as Error & { code?: string };
      error.code = "23505";
      throw error;
    };
    expect(await createPostgresStores(dup).sessions.rotate!({ currentTokenHash: "h1", replacement, nowMs: 500 })).toBe(false);

    const other = new FakeConnection();
    other.query = async () => {
      throw new Error("boom");
    };
    await expect(createPostgresStores(other).sessions.rotate!({ currentTokenHash: "h1", replacement, nowMs: 500 })).rejects.toThrow("boom");
  });

  test("session list orders by creation then id; invalid numeric rows throw", async () => {
    const conn = new FakeConnection();
    const stores = createPostgresStores(conn);
    await stores.sessions.listByUserId("user-1");
    expect(conn.queries[0]!.text).toContain("ORDER BY created_at_ms DESC, id DESC");

    conn.results.push({ rows: [{ id: "s", token_hash: "h", user_id: "u", created_at_ms: {}, expires_at_ms: 1, token_issued_at_ms: null }] });
    await expect(stores.sessions.listByUserId("user-1")).rejects.toThrow("invalid numeric");
  });

  test("steam transactions use the steam table", async () => {
    const conn = new FakeConnection();
    const stores = createPostgresStores(conn);
    await stores.steamTransactions.create({ state: "st", expiresAtMs: 123 });
    expect(conn.queries[0]!.text).toContain("auth_steam_transactions");

    conn.results.push({ rows: [{ state: "st", expires_at_ms: "456" }] });
    expect(await stores.steamTransactions.consume({ state: "st", nowMs: 100 })).toEqual({ state: "st", expiresAtMs: 456 });

    await stores.steamTransactions.deleteExpired({ nowMs: 100, limit: 5 });
    expect(conn.queries.at(-1)!.text).toContain("auth_steam_transactions");
  });
});
