import { describe, expect, test } from "bun:test";
import { createSteamAuth, type SteamProfile, type SteamTransactionStore } from "../src/steam.js";
import type { AuthRequestRateLimiter, AuthUser } from "../src/types.js";

interface TestUser extends AuthUser {
  readonly id: string;
  readonly steamId?: string;
}

function memoryTransactions(): SteamTransactionStore {
  const records = new Map<string, { state: string; expiresAtMs: number }>();
  return {
    async create(transaction) { records.set(transaction.state, transaction); },
    async consume({ state, nowMs }) {
      const record = records.get(state);
      if (!record || record.expiresAtMs <= nowMs) return null;
      records.delete(state);
      return record;
    },
    async deleteExpired({ nowMs, limit }) {
      let removed = 0;
      for (const [state, record] of records) {
        if (record.expiresAtMs <= nowMs && removed < limit) { records.delete(state); removed += 1; }
      }
    },
  };
}

function steamNonce(offsetMs = 0): string {
  return `${new Date(Date.now() + offsetMs).toISOString()}unique`;
}

const dummyRateLimiter: AuthRequestRateLimiter = {
  async check() {
    return { allowed: true };
  },
};

const dummyAuth = {
  async createSessionResponse(_req: Request, userId: string) {
    return new Response(null, {
      status: 200,
      headers: { "Set-Cookie": `__Host-shtora.session=mock-steam-session-for-${userId}; Path=/; Secure; HttpOnly` },
    });
  },
};

describe("Steam OpenID 2.0 validation & flow", () => {
  test("createSteamAuth validates callbackUrl and successPath", () => {
    const validBase = {
      callbackUrl: "https://app.example.test/api/auth/steam/callback",
      successPath: "/profile",
      auth: dummyAuth,
      transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    };

    expect(() =>
      createSteamAuth({
        ...validBase,
        callbackUrl: "http://app.example.test/api/auth/steam/callback",
      }),
    ).toThrow("callbackUrl must use HTTPS");

    expect(() =>
      createSteamAuth({
        ...validBase,
        successPath: "https://evil.com/phish",
      }),
    ).toThrow("successPath must be a fixed absolute same-origin path");

    expect(() =>
      createSteamAuth({
        ...validBase,
        successPath: "/%2e%2e/admin",
      }),
    ).toThrow("successPath must be a fixed absolute same-origin path");
  });

  test("start flow redirects to Steam OpenID 2.0 with state cookie", async () => {
    const handler = createSteamAuth<TestUser>({
      callbackUrl: "https://app.example.test/api/auth/steam/callback",
      successPath: "/profile",
      auth: dummyAuth,
      transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    const res = await handler(new Request("https://app.example.test/start"));
    expect(res.status).toBe(302);

    const location = new URL(res.headers.get("location")!);
    expect(location.origin).toBe("https://steamcommunity.com");
    expect(location.pathname).toBe("/openid/login");
    expect(location.searchParams.get("openid.ns")).toBe("http://specs.openid.net/auth/2.0");
    expect(location.searchParams.get("openid.mode")).toBe("checkid_setup");
    expect(location.searchParams.get("openid.identity")).toBe("http://specs.openid.net/auth/2.0/identifier_select");
    expect(location.searchParams.get("openid.claimed_id")).toBe("http://specs.openid.net/auth/2.0/identifier_select");

    const returnTo = new URL(location.searchParams.get("openid.return_to")!);
    expect(returnTo.origin).toBe("https://app.example.test");
    expect(returnTo.pathname).toBe("/api/auth/steam/callback");
    const state = returnTo.searchParams.get("state")!;
    expect(typeof state).toBe("string");
    expect(state.length).toBeGreaterThan(20);

    const setCookie = res.headers.get("set-cookie")!;
    expect(setCookie).toContain(`__Host-shtora.steam-state-${state}=${state}`);
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");
  });

  test("callback rejects missing cookie or invalid mode or invalid claimed_id", async () => {
    const handler = createSteamAuth<TestUser>({
      callbackUrl: "https://app.example.test/api/auth/steam/callback",
      successPath: "/profile",
      auth: dummyAuth,
      transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    // Cancelled by user on Steam
    const cancelled = await handler(
      new Request("https://app.example.test/api/auth/steam/callback?openid.mode=cancel&state=state123"),
    );
    expect(cancelled.status).toBe(400);

    // Missing cookie
    const noCookie = await handler(
      new Request(
        "https://app.example.test/api/auth/steam/callback?openid.mode=id_res&openid.claimed_id=https://steamcommunity.com/openid/id/76561198000000000&state=state123",
      ),
    );
    expect(noCookie.status).toBe(400);

    // Invalid claimed_id pattern
    const invalidClaimedUrl = new URL("https://app.example.test/api/auth/steam/callback");
    invalidClaimedUrl.searchParams.set("openid.mode", "id_res");
    invalidClaimedUrl.searchParams.set("openid.claimed_id", "https://evil.test/id/123");
    invalidClaimedUrl.searchParams.set("state", "state123");
    invalidClaimedUrl.searchParams.set("openid.return_to", "https://app.example.test/api/auth/steam/callback?state=state123");
    const invalidClaimed = await handler(
      new Request(invalidClaimedUrl, {
        headers: { Cookie: "__Host-shtora.steam-state-state123=state123" },
      }),
    );
    expect(invalidClaimed.status).toBe(400);

    // Duplicate parameter (HPP)
    const duplicateParam = await handler(
      new Request(
        "https://app.example.test/api/auth/steam/callback?openid.mode=id_res&openid.claimed_id=https://steamcommunity.com/openid/id/76561198000000000&state=state123&state=evil",
        { headers: { Cookie: "__Host-shtora.steam-state-state123=state123" } },
      ),
    );
    expect(duplicateParam.status).toBe(400);

    // Disallowed query parameter
    const disallowedParam = await handler(
      new Request(
        "https://app.example.test/api/auth/steam/callback?openid.mode=id_res&openid.claimed_id=https://steamcommunity.com/openid/id/76561198000000000&state=state123&evil=bad",
        { headers: { Cookie: "__Host-shtora.steam-state-state123=state123" } },
      ),
    );
    expect(disallowedParam.status).toBe(400);
  });

  test("callback verifies signature with Steam, resolves user, and issues session", async () => {
    const originalFetch = globalThis.fetch;
    let verifiedBody: string | undefined;
    const redirectModes: Array<RequestRedirect | undefined> = [];

    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      redirectModes.push(init?.redirect);
      const urlStr = url.toString();
      if (urlStr === "https://steamcommunity.com/openid/login") {
        verifiedBody = init?.body?.toString();
        // Steam replies with is_valid:true
        return new Response("ns:http://specs.openid.net/auth/2.0\nis_valid:true\n", {
          status: 200,
          headers: { "Content-Type": "text/plain" },
        });
      }
      if (urlStr.includes("ISteamUser/GetPlayerSummaries")) {
        return new Response(
          JSON.stringify({
            response: {
              players: [
                {
                  steamid: "76561198000000000",
                  personaname: "GabeN",
                  profileurl: "https://steamcommunity.com/id/gaben",
                  avatar: "https://avatars.steamstatic.com/avatar.jpg",
                  avatarmedium: "https://avatars.steamstatic.com/avatar_med.jpg",
                  avatarfull: "https://avatars.steamstatic.com/avatar_full.jpg",
                },
              ],
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not found", { status: 404 });
    }) as unknown as typeof fetch;

    try {
      let capturedSteamId: string | undefined;
      let capturedProfile: SteamProfile | undefined;

      const handler = createSteamAuth<TestUser>({
        callbackUrl: "https://app.example.test/api/auth/steam/callback",
        successPath: "/community",
        apiKey: "steam-web-api-key-test",
        auth: dummyAuth,
        transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
        resolveClientIp: () => "127.0.0.1",
        resolveUser: async ({ steamId, profile }) => {
          capturedSteamId = steamId;
          capturedProfile = profile;
          return { id: `user_steam_${steamId}`, steamId };
        },
      });

      // 1. Start flow to get state and cookie
      const startRes = await handler(new Request("https://app.example.test/start"));
      const startLoc = new URL(startRes.headers.get("location")!);
      const returnTo = new URL(startLoc.searchParams.get("openid.return_to")!);
      const state = returnTo.searchParams.get("state")!;
      const stateCookie = startRes.headers.get("set-cookie")!.split(";")[0]!;

      // 2. Callback from Steam
      const callbackUrl = new URL("https://app.example.test/api/auth/steam/callback");
      callbackUrl.searchParams.set("openid.ns", "http://specs.openid.net/auth/2.0");
      callbackUrl.searchParams.set("openid.mode", "id_res");
      callbackUrl.searchParams.set("openid.claimed_id", "https://steamcommunity.com/openid/id/76561198000000000");
      callbackUrl.searchParams.set("openid.identity", "https://steamcommunity.com/openid/id/76561198000000000");
      callbackUrl.searchParams.set("openid.sig", "mock_signature_123");
      callbackUrl.searchParams.set("openid.signed", "signed,sig,claimed_id,identity,return_to,response_nonce");
      callbackUrl.searchParams.set("openid.response_nonce", steamNonce());
      callbackUrl.searchParams.set("openid.response_nonce", steamNonce());
      callbackUrl.searchParams.set("openid.return_to", returnTo.href);
      callbackUrl.searchParams.set("state", state);

      const callbackRes = await handler(
        new Request(callbackUrl.href, {
          headers: {
            Host: "app.example.test",
            Cookie: stateCookie,
          },
        }),
      );

      expect(callbackRes.status).toBe(303);
      const replay = await handler(new Request(callbackUrl.href, { headers: { Host: "app.example.test", Cookie: stateCookie } }));
      expect(replay.status).toBe(400);
      expect(callbackRes.headers.get("location")).toBe("https://app.example.test/community");
      expect(callbackRes.headers.get("set-cookie")).toContain(`__Host-shtora.steam-state-${state}=;`);
      expect(callbackRes.headers.get("set-cookie")).toContain(
        "__Host-shtora.session=mock-steam-session-for-user_steam_76561198000000000",
      );

      // Verify that direct validation call to Steam used check_authentication
      expect(verifiedBody).toContain("openid.mode=check_authentication");
      expect(verifiedBody).toContain("openid.sig=mock_signature_123");
      expect(redirectModes).toEqual(["error", "error"]);

      // Verify profile captured
      expect(capturedSteamId).toBe("76561198000000000");
      expect(capturedProfile?.player?.personaname).toBe("GabeN");
      expect(capturedProfile?.player?.avatar).toBe("https://avatars.steamstatic.com/avatar.jpg");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("callback rejects a Steam assertion for a different return_to URL", async () => {
    const originalFetch = globalThis.fetch;
    let validationCalls = 0;
    globalThis.fetch = (async () => {
      validationCalls += 1;
      return new Response("is_valid:true\n", { status: 200 });
    }) as unknown as typeof fetch;

    try {
      const handler = createSteamAuth<TestUser>({
        callbackUrl: "https://app.example.test/api/auth/steam/callback",
        successPath: "/community",
        auth: dummyAuth,
        transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
        resolveClientIp: () => "127.0.0.1",
        resolveUser: async () => ({ id: "u1" }),
      });
      const start = await handler(new Request("https://app.example.test/start"));
      const initialReturnTo = new URL(start.headers.get("location")!).searchParams.get("openid.return_to")!;
      const state = new URL(initialReturnTo).searchParams.get("state")!;
      const claimedId = "https://steamcommunity.com/openid/id/76561198000000000";
      const callback = new URL("https://app.example.test/api/auth/steam/callback");
      callback.searchParams.set("openid.mode", "id_res");
      callback.searchParams.set("openid.claimed_id", claimedId);
      callback.searchParams.set("openid.identity", claimedId);
      callback.searchParams.set("openid.sig", "mock_signature_123");
      // Spec-conformant signature coverage, so the only defect is the mismatched return_to.
      callback.searchParams.set("openid.signed", "signed,sig,claimed_id,identity,return_to,response_nonce");
      callback.searchParams.set("openid.response_nonce", steamNonce());
      callback.searchParams.set("openid.return_to", "https://app.example.test/api/auth/steam/callback?state=other");
      callback.searchParams.set("state", state);

      const response = await handler(new Request(callback.href, {
        headers: {
          Cookie: start.headers.get("set-cookie")!.split(";")[0]!,
          Host: "app.example.test",
        },
      }));

      expect(response.status).toBe(400);
      expect(validationCalls).toBe(0);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("callback rejects assertions whose signed field list omits the identity fields", async () => {
    const originalFetch = globalThis.fetch;
    let validationCalls = 0;
    globalThis.fetch = (async () => {
      validationCalls += 1;
      return new Response("is_valid:true\n", { status: 200 });
    }) as unknown as typeof fetch;

    try {
      const handler = createSteamAuth<TestUser>({
        callbackUrl: "https://app.example.test/api/auth/steam/callback",
        successPath: "/community",
        auth: dummyAuth,
        transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
        resolveClientIp: () => "127.0.0.1",
        resolveUser: async () => ({ id: "u1" }),
      });
      const start = await handler(new Request("https://app.example.test/start"));
      const returnTo = new URL(start.headers.get("location")!).searchParams.get("openid.return_to")!;
      const state = new URL(returnTo).searchParams.get("state")!;
      const claimedId = "https://steamcommunity.com/openid/id/76561198000000000";

      const buildCallback = (mutate: (params: URLSearchParams) => void) => {
        const callback = new URL("https://app.example.test/api/auth/steam/callback");
        callback.searchParams.set("openid.mode", "id_res");
        callback.searchParams.set("openid.claimed_id", claimedId);
        callback.searchParams.set("openid.identity", claimedId);
        callback.searchParams.set("openid.sig", "mock_signature_123");
        callback.searchParams.set("openid.signed", "signed,sig,claimed_id,identity,return_to,response_nonce");
        callback.searchParams.set("openid.response_nonce", steamNonce());
        callback.searchParams.set("openid.return_to", returnTo);
        callback.searchParams.set("state", state);
        mutate(callback.searchParams);
        return handler(new Request(callback.href, {
          headers: {
            Cookie: start.headers.get("set-cookie")!.split(";")[0]!,
            Host: "app.example.test",
          },
        }));
      };

      const missingSigned = await buildCallback((params) => { params.delete("openid.signed"); });
      expect(missingSigned.status).toBe(400);

      const unsignedClaimedId = await buildCallback((params) => {
        params.set("openid.signed", "signed,sig,identity,return_to");
      });
      expect(unsignedClaimedId.status).toBe(400);

      const unsignedReturnTo = await buildCallback((params) => {
        params.set("openid.signed", "signed,sig,claimed_id,identity");
      });
      expect(unsignedReturnTo.status).toBe(400);

      const mismatchedIdentity = await buildCallback((params) => {
        params.set("openid.identity", "https://steamcommunity.com/openid/id/76561198000000001");
      });
      expect(mismatchedIdentity.status).toBe(400);

      const missingIdentity = await buildCallback((params) => { params.delete("openid.identity"); });
      expect(missingIdentity.status).toBe(400);

      // No case above may reach Steam's verification endpoint.
      expect(validationCalls).toBe(0);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("callback rejects when Steam signature validation fails", async () => {
    const originalFetch = globalThis.fetch;

    globalThis.fetch = (async () => {
      // Steam returns false and a misleading field name containing the valid substring.
      return new Response("ns:http://specs.openid.net/auth/2.0\nis_valid:false\nnot_is_valid:true\n", {
        status: 200,
        headers: { "Content-Type": "text/plain" },
      });
    }) as unknown as typeof fetch;

    try {
      const handler = createSteamAuth<TestUser>({
        callbackUrl: "https://app.example.test/api/auth/steam/callback",
        successPath: "/community",
        auth: dummyAuth,
        transactions: memoryTransactions(),
      rateLimiter: dummyRateLimiter,
        resolveClientIp: () => "127.0.0.1",
        resolveUser: async () => ({ id: "u1" }),
      });

      const startRes = await handler(new Request("https://app.example.test/start"));
      const startLoc = new URL(startRes.headers.get("location")!);
      const returnTo = new URL(startLoc.searchParams.get("openid.return_to")!);
      const state = returnTo.searchParams.get("state")!;
      const stateCookie = startRes.headers.get("set-cookie")!.split(";")[0]!;

      const callbackUrl = new URL("https://app.example.test/api/auth/steam/callback");
      callbackUrl.searchParams.set("openid.mode", "id_res");
      callbackUrl.searchParams.set("openid.claimed_id", "https://steamcommunity.com/openid/id/76561198000000000");
      callbackUrl.searchParams.set("openid.response_nonce", steamNonce());
      callbackUrl.searchParams.set("openid.response_nonce", steamNonce());
      callbackUrl.searchParams.set("openid.return_to", returnTo.href);
      callbackUrl.searchParams.set("state", state);

      const callbackRes = await handler(
        new Request(callbackUrl.href, {
          headers: {
            Host: "app.example.test",
            Cookie: stateCookie,
          },
        }),
      );

      expect(callbackRes.status).toBe(400);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
