import { afterAll, beforeAll, describe, test } from "bun:test";
import { Client } from "pg";
import { createPostgresStores } from "../../src/postgres.js";
import { registerPersistentStoreContracts } from "../../tests/store-contracts.js";

const databaseUrl = Bun.env.AUTH_POSTGRES_TEST_URL;

if (!databaseUrl) {
  describe.skip("PostgreSQL adapter contracts", () => {
    test("set AUTH_POSTGRES_TEST_URL to a disposable local PostgreSQL database", () => {});
  });
} else {
  const hostname = new URL(databaseUrl).hostname.toLowerCase();
  if (!new Set(["localhost", "127.0.0.1", "::1"]).has(hostname)) {
    throw new Error("AUTH_POSTGRES_TEST_URL must point to a local disposable PostgreSQL database");
  }

  const client = new Client({ connectionString: databaseUrl });
  const stores = createPostgresStores(client);
  const schemaName = `auth_test_${globalThis.crypto.randomUUID().replaceAll("-", "")}`;
  const schema = `"${schemaName}"`;

  beforeAll(async () => {
    await client.connect();
    await client.query(`CREATE SCHEMA ${schema}`);
    await client.query(`SET search_path TO ${schema}`);
    await client.query("CREATE TABLE app_users (id TEXT PRIMARY KEY, email TEXT NOT NULL)");
    await client.query("INSERT INTO app_users (id, email) VALUES ($1, $2)", ["migration-fixture", "preserve@example.test"]);
    const migration = await Bun.file(new URL("../../migrations/postgres/0001_auth_store_tables.sql", import.meta.url)).text();
    await client.query(migration);
    const preserved = await client.query<{ email: string }>("SELECT email FROM app_users WHERE id = $1", ["migration-fixture"]);
    if (preserved.rows[0]?.email !== "preserve@example.test") {
      throw new Error("PostgreSQL adapter migration changed an application-owned table");
    }
  });

  afterAll(async () => {
    try {
      await client.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    } finally {
      await client.end();
    }
  });

  describe("PostgreSQL persistent store contracts", () => {
    registerPersistentStoreContracts((name, run) => test(name, run), stores, "PostgreSQL");
  });
}
