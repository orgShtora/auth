/// <reference types="@cloudflare/workers-types" />

import { describe, expect, test } from "vitest";
import { env } from "cloudflare:test";
import { createAuth } from "../src/auth.js";
import { createD1Stores } from "../src/d1.js";
import type { AuthUser, UserStore } from "../src/types.js";
import { registerPersistentStoreContracts } from "../tests/store-contracts.js";

const testEnv = env as typeof env & { DB: D1Database };
const stores = createD1Stores(testEnv.DB);

describe("D1 persistent store contracts", () => {
  registerPersistentStoreContracts((name, run) => test(name, run), stores, "D1");
});

describe("D1 schema constraints", () => {
  test("preserves an application-owned table while applying adapter migrations", async () => {
    const appUser = await testEnv.DB.prepare("SELECT email FROM app_users WHERE id = ?")
      .bind("migration-fixture")
      .first<{ email: string }>();
    expect(appUser?.email).toBe("preserve@example.test");
  });

  test("requires array-shaped JSON for recovery codes and WebAuthn transports", async () => {
    const nonArray = JSON.stringify({ invalid: true });
    await expect(testEnv.DB.prepare(
      "INSERT INTO auth_totp_records (user_id, secret, confirmed, recovery_code_hashes_json) VALUES (?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), "secret", 0, nonArray).run()).rejects.toThrow();
    await expect(testEnv.DB.prepare(
      "INSERT INTO auth_webauthn_credentials (credential_id, user_id, public_key, counter, transports_json) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), crypto.randomUUID(), new Uint8Array([1]), 0, nonArray).run()).rejects.toThrow();
  });
});

describe("D1-backed auth handler in workerd", () => {
  test("registers, logs in, and resolves a cookie session using the D1 binding", async () => {
    const byEmail = new Map<string, AuthUser>();
    const byId = new Map<string, AuthUser>();
    const users: UserStore = {
      async findByIdentifier({ value }) { return byEmail.get(value) ?? null; },
      async findByEmail(email) { return byEmail.get(email) ?? null; },
      async findById(id) { return byId.get(id) ?? null; },
      async create({ email }) {
        if (!email || byEmail.has(email)) return { created: false };
        const user = { id: crypto.randomUUID(), email };
        byEmail.set(email, user);
        byId.set(user.id, user);
        return { created: true, user };
      },
    };
    const auth = createAuth({
      users,
      credentials: {
        async verify({ user, password }) { return user !== null && password === "worker-test-password-long"; },
      },
      sessions: stores.sessions,
    });
    const origin = "https://worker.example.test";
    const email = `worker-${crypto.randomUUID()}@example.test`;
    const request = (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (init.method === "POST") {
        headers.set("Content-Type", "application/json");
        headers.set("Origin", origin);
      }
      return new Request(`${origin}${path}`, { ...init, headers });
    };
    const registration = await auth.handle(request("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, password: "worker-test-password-long" }),
    }));
    expect(registration.status).toBe(202);

    const login = await auth.handle(request("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password: "worker-test-password-long" }),
    }));
    expect(login.status).toBe(200);
    const token = login.headers.get("set-cookie")?.match(/__Host-shtora\.session=([a-f0-9]{64})/)?.[1];
    expect(token).toBeDefined();

    const session = await auth.handle(request("/api/auth/session", {
      headers: { Cookie: `__Host-shtora.session=${token}` },
    }));
    expect(session.status).toBe(200);
    expect(await session.json()).toEqual({ user: { id: byEmail.get(email)?.id, email } });
    const saved = await stores.sessions.listByUserId(byEmail.get(email)!.id);
    expect(saved).toHaveLength(1);
    expect(saved[0]?.tokenHash).not.toBe(token);
  });
});
