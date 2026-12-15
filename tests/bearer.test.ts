import { describe, expect, test } from "bun:test";
import {
  createAuth,
  extractSessionToken,
  readBearerToken,
  type AuthOptions,
  type AuthUser,
  type SessionStore,
  type StoredSession,
  type UserStore,
} from "../src/index.js";

interface TestUser extends AuthUser {
  readonly passwordHash?: string;
}

const origin = "https://app.example.test";
const password = "Valid-password-123";

function setup(overrides: Partial<AuthOptions<TestUser>> = {}) {
  const byEmail = new Map<string, TestUser>();
  const byId = new Map<string, TestUser>();
  const sessions = new Map<string, StoredSession>();

  const users: UserStore<TestUser> = {
    async findByIdentifier({ value }) {
      return byEmail.get(value) ?? null;
    },
    async findByEmail(email) {
      return byEmail.get(email) ?? null;
    },
    async findById(id) {
      return byId.get(id) ?? null;
    },
    async create({ email }) {
      if (!email || byEmail.has(email)) return { created: false };
      const user: TestUser = { id: `user-${byId.size + 1}`, email };
      byEmail.set(email, user);
      byId.set(user.id, user);
      return { created: true, user };
    },
  };

  const sessionStore: SessionStore = {
    async create(session) {
      sessions.set(session.tokenHash, session);
    },
    async findByTokenHash(tokenHash) {
      return sessions.get(tokenHash) ?? null;
    },
    async deleteByTokenHash(tokenHash) {
      sessions.delete(tokenHash);
    },
    async listByUserId(userId) {
      return [...sessions.values()].filter((session) => session.userId === userId);
    },
    async deleteByIdForUser(id, userId) {
      for (const [hash, session] of sessions) {
        if (session.id === id && session.userId === userId) sessions.delete(hash);
      }
    },
    async deleteByUserId(userId) {
      for (const [hash, session] of sessions) {
        if (session.userId === userId) sessions.delete(hash);
      }
    },
    async rotate({ currentTokenHash, replacement, nowMs }) {
      const current = sessions.get(currentTokenHash);
      if (!current || current.expiresAtMs <= nowMs || current.userId !== replacement.userId ||
          current.createdAtMs !== replacement.createdAtMs || replacement.tokenIssuedAtMs !== nowMs ||
          sessions.has(replacement.tokenHash)) {
        return false;
      }
      sessions.delete(currentTokenHash);
      sessions.set(replacement.tokenHash, replacement);
      return true;
    },
    async deleteExpired() {},
  };

  const auth = createAuth<TestUser>({
    users,
    credentials: {
      async verify({ password: inputPassword }) {
        return inputPassword === password;
      },
    },
    sessions: sessionStore,
    ...overrides,
  });

  return { auth, users, sessions, byEmail, byId };
}

describe("Bearer token helpers", () => {
  test("readBearerToken parses valid bearer tokens case-insensitively", () => {
    const valid = "a".repeat(64);
    expect(readBearerToken(`Bearer ${valid}`)).toBe(valid);
    expect(readBearerToken(`bearer ${valid}`)).toBe(valid);
    expect(readBearerToken(`BEARER   ${valid}`)).toBe(valid);
  });

  test("readBearerToken rejects malformed or non-bearer tokens", () => {
    expect(readBearerToken(null)).toBeNull();
    expect(readBearerToken("")).toBeNull();
    expect(readBearerToken("Basic 12345")).toBeNull();
    expect(readBearerToken("Bearer")).toBeNull();
    expect(readBearerToken("Bearer short")).toBeNull();
    expect(readBearerToken(`Bearer ${"a".repeat(65)}`)).toBeNull();
    expect(readBearerToken(`Bearer ${"g".repeat(64)}`)).toBeNull(); // non-hex
    expect(readBearerToken("Bearer " + "a".repeat(2000))).toBeNull(); // too long
  });

  test("extractSessionToken checks bearer first, falls back to cookie", () => {
    const bearer = "a".repeat(64);
    const cookie = "b".repeat(64);

    const bearerReq = new Request("https://example.test", {
      headers: { Authorization: `Bearer ${bearer}` },
    });
    expect(extractSessionToken(bearerReq, "__Host-session")).toEqual({
      token: bearer,
      transport: "bearer",
    });

    const cookieReq = new Request("https://example.test", {
      headers: { Cookie: `__Host-session=${cookie}` },
    });
    expect(extractSessionToken(cookieReq, "__Host-session")).toEqual({
      token: cookie,
      transport: "cookie",
    });

    const bothReq = new Request("https://example.test", {
      headers: {
        Authorization: `Bearer ${bearer}`,
        Cookie: `__Host-session=${cookie}`,
      },
    });
    expect(extractSessionToken(bothReq, "__Host-session")).toEqual({
      token: bearer,
      transport: "bearer",
    });
  });
});

describe("Bearer token authentication in createAuth", () => {
  test("login with X-Auth-Mode: bearer returns sessionToken in JSON body", async () => {
    const { auth } = setup();
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const response = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "X-Auth-Mode": "bearer",
        },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    expect(response.status).toBe(200);
    const body = (await response.json()) as { user: { id: string }; sessionToken?: string };
    expect(body.user.id).toBe("user-1");
    expect(body.sessionToken).toMatch(/^[a-f0-9]{64}$/);
  });

  test("GET /api/auth/session succeeds via Bearer token without Origin header", async () => {
    const { auth } = setup();
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json", "X-Auth-Mode": "bearer" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

    // Request from native mobile app without any Origin header:
    const sessionRes = await auth.handle(
      new Request(`${origin}/api/auth/session`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
    );

    expect(sessionRes.status).toBe(200);
    const body = (await sessionRes.json()) as { user: { email: string } };
    expect(body.user.email).toBe("mobile@example.test");
  });

  test("auth.getSession and getSessionDetails resolve from Bearer token", async () => {
    const { auth } = setup({ exposeSessionToken: true });
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

    const req = new Request(`${origin}/api/auth/session`, {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });

    const user = await auth.getSession(req);
    expect(user?.email).toBe("mobile@example.test");

    const details = await auth.getSessionDetails(req);
    expect(details?.user.email).toBe("mobile@example.test");
    expect(details?.createdAtMs).toBeGreaterThan(0);
  });

  test("session management (GET/DELETE /sessions) works via Bearer token without Origin", async () => {
    const { auth, sessions } = setup();
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json", "X-Auth-Mode": "bearer" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

    const listRes = await auth.handle(
      new Request(`${origin}/api/auth/sessions`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { sessions: Array<{ id: string }> };
    expect(listBody.sessions).toHaveLength(1);
    const sessionId = listBody.sessions[0]!.id;

    const deleteOne = await auth.handle(
      new Request(`${origin}/api/auth/sessions/${sessionId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
    );
    expect(deleteOne.status).toBe(204);
    expect(sessions.size).toBe(0);
  });

  test("logout via Bearer token revokes the session and omits Set-Cookie", async () => {
    const { auth, sessions } = setup();
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json", "X-Auth-Mode": "bearer" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };
    expect(sessions.size).toBe(1);

    const logoutRes = await auth.handle(
      new Request(`${origin}/api/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
    );
    expect(logoutRes.status).toBe(204);
    expect(logoutRes.headers.get("set-cookie")).toBeNull();
    expect(sessions.size).toBe(0);
  });

  test("session rotation via Bearer returns sessionToken and Authentication-Info header", async () => {
    const originalNow = Date.now;
    const fixedNow = 1_700_000_000_000;
    Date.now = () => fixedNow;
    try {
      const { auth } = setup({ sessionRotationSeconds: 1 });
      await auth.handle(
        new Request(`${origin}/api/auth/register`, {
          method: "POST",
          headers: { Origin: origin, "Content-Type": "application/json" },
          body: JSON.stringify({ email: "mobile@example.test", password }),
        }),
      );

      const loginRes = await auth.handle(
        new Request(`${origin}/api/auth/login`, {
          method: "POST",
          headers: { Origin: origin, "Content-Type": "application/json", "X-Auth-Mode": "bearer" },
          body: JSON.stringify({ email: "mobile@example.test", password }),
        }),
      );
      const { sessionToken } = (await loginRes.json()) as { sessionToken: string };
      Date.now = () => fixedNow + 1100;

      const rotatedRes = await auth.handle(
        new Request(`${origin}/api/auth/session`, {
          headers: { Authorization: `Bearer ${sessionToken}` },
        }),
      );

      expect(rotatedRes.status).toBe(200);
      const body = (await rotatedRes.json()) as { user: { email: string }; sessionToken?: string };
      expect(body.user.email).toBe("mobile@example.test");
      expect(body.sessionToken).toBeDefined();
      expect(body.sessionToken).not.toBe(sessionToken);
      expect(rotatedRes.headers.get("authentication-info")).toBe(`next-token="${body.sessionToken}"`);
    } finally {
      Date.now = originalNow;
    }
  });

  test("disabling allowBearer rejects Bearer authentication", async () => {
    const { auth } = setup({ allowBearer: false, exposeSessionToken: true });
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

    const sessionRes = await auth.handle(
      new Request(`${origin}/api/auth/session`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
    );
    expect(sessionRes.status).toBe(401);
  });

  test("requireOriginForBearer rejects Bearer requests without an Origin", async () => {
    const { auth } = setup({ requireOriginForBearer: true });
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "strict@example.test", password }),
      }),
    );
    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "strict@example.test", password }),
      }),
    );
    const token = loginRes.headers.get("set-cookie")?.match(/__Host-shtora\.session=([a-f0-9]{64})/)?.[1];
    expect(token).toBeDefined();

    const noOrigin = await auth.handle(
      new Request(`${origin}/api/auth/sessions`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
    );
    expect(noOrigin.status).toBe(403);
    expect(await noOrigin.json()).toEqual({ error: "invalid_origin" });

    const sameOrigin = await auth.handle(
      new Request(`${origin}/api/auth/sessions`, {
        headers: { Authorization: `Bearer ${token}`, Origin: origin },
      }),
    );
    expect(sameOrigin.status).toBe(200);
  });

  test("requireOriginForBearer must be a boolean", () => {
    expect(() => setup({ requireOriginForBearer: "yes" as unknown as boolean }))
      .toThrow("requireOriginForBearer must be a boolean");
  });

  test("extraRoutes serves a custom route with origin validation and error mapping", async () => {
    const seen: string[] = [];
    const { auth } = setup({
      extraRoutes: {
        "GET /ping": async () => new Response("pong", { status: 200 }),
        "POST /boom": async () => {
          throw new Error("exploded");
        },
      },
      async onError({ operation, error }) {
        seen.push(`${operation}:${(error as Error).message}`);
      },
    });

    const ping = await auth.handle(new Request(`${origin}/api/auth/ping`));
    expect(ping.status).toBe(200);
    expect(await ping.text()).toBe("pong");

    const crossOrigin = await auth.handle(new Request(`${origin}/api/auth/boom`, {
      method: "POST",
      headers: { Origin: "https://attacker.example.test" },
    }));
    expect(crossOrigin.status).toBe(403);
    expect(await crossOrigin.json()).toEqual({ error: "invalid_origin" });

    const boom = await auth.handle(new Request(`${origin}/api/auth/boom`, {
      method: "POST",
      headers: { Origin: origin },
    }));
    expect(boom.status).toBe(500);
    expect(await boom.json()).toEqual({ error: "internal_error" });
    expect(seen).toEqual(["extra POST /boom:exploded"]);

    const wrongMethod = await auth.handle(new Request(`${origin}/api/auth/ping`, { method: "POST" }));
    expect(wrongMethod.status).toBe(404);
  });

  test("extraRoutes rejects malformed keys at construction", () => {
    expect(() => setup({ extraRoutes: { "ping": async () => new Response() } }))
      .toThrow("extraRoutes keys must be 'METHOD /route' and values must be handler functions");
  });

  test("Bearer request that supplies an invalid Origin is rejected", async () => {    const { auth } = setup({ exposeSessionToken: true });
    await auth.handle(
      new Request(`${origin}/api/auth/register`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );

    const loginRes = await auth.handle(
      new Request(`${origin}/api/auth/login`, {
        method: "POST",
        headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "mobile@example.test", password }),
      }),
    );
    const { sessionToken } = (await loginRes.json()) as { sessionToken: string };

    const blockedRes = await auth.handle(
      new Request(`${origin}/api/auth/sessions`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${sessionToken}`,
          Origin: "https://attacker.example.test",
        },
      }),
    );
    expect(blockedRes.status).toBe(403);
  });
});
