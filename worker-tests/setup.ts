/// <reference types="@cloudflare/workers-types" />

import type { D1Migration } from "@cloudflare/vitest-plugin";
import { applyD1Migrations, env } from "cloudflare:test";

const testEnv = env as typeof env & { DB: D1Database; TEST_MIGRATIONS: D1Migration[] };
await testEnv.DB.prepare("CREATE TABLE IF NOT EXISTS app_users (id TEXT PRIMARY KEY NOT NULL, email TEXT NOT NULL)").run();
await testEnv.DB.prepare("INSERT INTO app_users (id, email) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET email = excluded.email")
  .bind("migration-fixture", "preserve@example.test")
  .run();
await applyD1Migrations(testEnv.DB, testEnv.TEST_MIGRATIONS);
