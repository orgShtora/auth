/// <reference types="@cloudflare/workers-types" />

import { createAuth } from "../../../src/auth.js";
import { cleanupD1RateLimits, createD1RateLimiter, createD1RequestRateLimiter, createD1Stores } from "../../../src/d1.js";
import { createPostgresStores } from "../../../src/postgres.js";
import { createSteamAuth } from "../../../src/steam.js";
import { createWebAuthn } from "../../../src/webauthn.js";
import type { AuthUser, UserStore } from "../../../src/types.js";
import { Client } from "pg";

// Demo app-owned user store. Replace with your database.
//
// SECURITY WARNING: insecureDemoHash below is a bare SHA-256 digest, kept only
// so this demo compiles without native dependencies. It is NOT a password KDF.
// Deploying it would let attackers verify guesses at GPU speed — use a real
// password KDF (argon2id/bcrypt/scrypt) in production.
interface DemoUser extends AuthUser { passwordHash: string; verified: boolean }
const usersByEmail = new Map<string, DemoUser>();
const usersById = new Map<string, DemoUser>();
const usersBySteam = new Map<string, DemoUser>();
async function insecureDemoHash(password: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(password));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const users: UserStore<DemoUser> = {
  async findByIdentifier({ value }) { return usersByEmail.get(value) ?? null; },
  async findByEmail(email) { return usersByEmail.get(email) ?? null; },
  async findById(id) { return usersById.get(id) ?? null; },
  async create({ email, password }) {
    if (!email || usersByEmail.has(email)) return { created: false };
    const user: DemoUser = { id: crypto.randomUUID(), email, passwordHash: await insecureDemoHash(password), verified: false };
    usersByEmail.set(email, user); usersById.set(user.id, user);
    return { created: true, user };
  },
};

interface Env { DB: D1Database; HYPERDRIVE?: { connectionString: string } }

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const hyperdrive = env.HYPERDRIVE;
    const client = hyperdrive ? new Client({ connectionString: hyperdrive.connectionString }) : null;
    if (client) await client.connect();
    try {
      const stores = client ? createPostgresStores(client) : createD1Stores(env.DB);
      const resolveClientIp = () => request.headers.get("cf-connecting-ip");
      // Persistent fixed-window limiters backed by D1 (migrations/d1/0002_auth_rate_limits.sql).
      const rateLimiter = createD1RateLimiter(env.DB, {
        identifier: { limit: 5, windowSeconds: 300 },
        ip: { limit: 20, windowSeconds: 300 },
      });
      const requestRateLimiter = createD1RequestRateLimiter(env.DB, { limit: 30, windowSeconds: 300 });
      const auth = createAuth({
        identity: { registration: "either", login: "either" },
        users,
        credentials: {
          async verify({ user, password }) {
            return user !== null && user.passwordHash === await insecureDemoHash(password);
          },
        },
        sessions: stores.sessions,
        rateLimiter,
        resolveClientIp,
        allowedHosts: [new URL(request.url).host],
        passwordReset: {
          tokens: stores.actionTokens,
          async setPassword({ userId, password }) { const u = usersById.get(userId); if (u) u.passwordHash = await insecureDemoHash(password); },
          async send() { /* enqueue email delivery in your app */ },
        },
        magicLink: {
          tokens: stores.actionTokens,
          delivery: { async send() { /* enqueue email delivery in your app */ } },
        },
        totp: { store: stores.totp, challengeTokens: stores.actionTokens, issuer: "Example App" },
      });
      const steam = createSteamAuth({
        callbackUrl: new URL("/api/auth/steam/callback", request.url).href,
        successPath: "/profile",
        transactions: stores.steamTransactions,
        auth, rateLimiter: requestRateLimiter, resolveClientIp,
        async resolveUser({ steamId }) {
          let user = usersBySteam.get(steamId);
          if (!user) {
            user = { id: crypto.randomUUID(), username: `steam_${steamId}`, passwordHash: "", verified: true };
            usersBySteam.set(steamId, user); usersById.set(user.id, user);
          }
          return user;
        },
      });
      const webauthn = createWebAuthn({
        expectedOrigin: new URL(request.url).origin,
        rpID: new URL(request.url).hostname,
        rpName: "Example App",
        challenges: stores.webauthnChallenges,
        credentials: stores.webauthnCredentials,
        auth, rateLimiter: requestRateLimiter, resolveClientIp,
        async resolveRegistrationUser(req) {
          const user = await auth.getSession(req);
          return user ? { id: user.id, name: user.email ?? user.id, displayName: user.email ?? user.id } : null;
        },
      });
      const path = new URL(request.url).pathname;
      if (path.startsWith("/webauthn/")) return webauthn.handle(request);
      if (path === "/start" || path === "/api/auth/steam/callback") return steam(request);
      return auth.handle(request);
    } finally {
      // Hyperdrive (Workers) cleans up per-request clients automatically; a
      // Node/Bun pool client must be released by your app instead.
    }
  },
  async scheduled(_event: unknown, env: Env): Promise<void> {
    const stores = createD1Stores(env.DB);
    await stores.sessions.deleteExpired({ nowMs: Date.now(), limit: 500 });
    await stores.actionTokens.deleteExpired({ nowMs: Date.now(), limit: 500 });
    await stores.steamTransactions.deleteExpired({ nowMs: Date.now(), limit: 500 });
    await cleanupD1RateLimits(env.DB, { nowMs: Date.now(), maxWindowSeconds: 300 });
  },
};
