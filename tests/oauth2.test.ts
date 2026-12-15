import { describe, expect, test } from "bun:test";
import {
  createDiscordOAuth2,
  createGitHubOAuth2,
  createOAuth2,
  createSpotifyOAuth2,
  discordOAuth2Config,
  githubOAuth2Config,
  spotifyOAuth2Config,
  type GitHubProfile,
  type OAuth2Transaction,
  type OAuth2TransactionStore,
} from "../src/oauth2.js";
import type { AuthRequestRateLimiter, AuthUser } from "../src/types.js";

interface TestUser extends AuthUser {
  readonly id: string;
  readonly email?: string;
}

function createDummyStore(): { store: OAuth2TransactionStore; transactions: Map<string, OAuth2Transaction> } {
  const transactions = new Map<string, OAuth2Transaction>();
  return {
    transactions,
    store: {
      async create(t) {
        transactions.set(t.state, t);
      },
      async consume({ state }) {
        const item = transactions.get(state);
        if (item) transactions.delete(state);
        return item ?? null;
      },
      async deleteExpired({ nowMs, limit }) {
        let deleted = 0;
        for (const [state, transaction] of transactions) {
          if (deleted >= limit) break;
          if (transaction.expiresAtMs <= nowMs) {
            transactions.delete(state);
            deleted++;
          }
        }
      },
    },
  };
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
      headers: { "Set-Cookie": `__Host-shtora.session=mock-session-for-${userId}; Path=/; Secure; HttpOnly` },
    });
  },
};

describe("OAuth 2.0 configuration validation", () => {
  test("createOAuth2 rejects non-HTTPS or invalid URLs", () => {
    const { store } = createDummyStore();
    const validBase = {
      authorizationUrl: "https://auth.example.test/authorize",
      tokenUrl: "https://auth.example.test/token",
      clientId: "client-1",
      clientSecret: "secret-1",
      callbackUrl: "https://app.example.test/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    };

    expect(() =>
      createOAuth2({
        ...validBase,
        authorizationUrl: "http://auth.example.test/authorize",
      }),
    ).toThrow("must all use HTTPS");

    expect(() =>
      createOAuth2({
        ...validBase,
        tokenUrl: "http://auth.example.test/token",
      }),
    ).toThrow("must all use HTTPS");

    expect(() =>
      createOAuth2({
        ...validBase,
        callbackUrl: "http://app.example.test/callback",
      }),
    ).toThrow("must all use HTTPS");

    expect(() =>
      createOAuth2({
        ...validBase,
        userInfoUrl: "http://auth.example.test/userinfo",
      }),
    ).toThrow("userInfoUrl must use HTTPS and must not contain credentials");

    expect(() =>
      createOAuth2({
        ...validBase,
        userInfoUrl: "https://user:password@auth.example.test/userinfo",
      }),
    ).toThrow("userInfoUrl must use HTTPS and must not contain credentials");

    expect(() =>
      createOAuth2({
        ...validBase,
        successPath: "http://evil.com/phish",
      }),
    ).toThrow("successPath must be a fixed absolute same-origin path");

    expect(() =>
      createOAuth2({
        ...validBase,
        successPath: "/%2e%2e/%2e%2e/admin",
      }),
    ).toThrow("successPath must be a fixed absolute same-origin path");
  });
});

describe("OAuth 2.0 Presets config", () => {
  test("githubOAuth2Config sets endpoints, default scope, and custom overrides", () => {
    const { store } = createDummyStore();
    const config = githubOAuth2Config<TestUser>({
      clientId: "gh-client",
      clientSecret: "gh-secret",
      callbackUrl: "https://app.example.test/api/auth/github/callback",
      successPath: "/app",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    expect(config.authorizationUrl).toBe("https://github.com/login/oauth/authorize");
    expect(config.tokenUrl).toBe("https://github.com/login/oauth/access_token");
    expect(config.scope).toBe("read:user user:email");
    expect(typeof config.fetchProfile).toBe("function");

    const customScope = githubOAuth2Config<TestUser>({
      ...config,
      scope: "read:user",
    });
    expect(customScope.scope).toBe("read:user");
  });

  test("discordOAuth2Config sets Discord endpoints and default scopes", () => {
    const { store } = createDummyStore();
    const config = discordOAuth2Config<TestUser>({
      clientId: "discord-client",
      clientSecret: "discord-secret",
      callbackUrl: "https://app.example.test/api/auth/discord/callback",
      successPath: "/app",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    expect(config.authorizationUrl).toBe("https://discord.com/api/oauth2/authorize");
    expect(config.tokenUrl).toBe("https://discord.com/api/oauth2/token");
    expect(config.userInfoUrl).toBe("https://discord.com/api/users/@me");
    expect(config.scope).toBe("identify email");
  });

  test("spotifyOAuth2Config sets Spotify endpoints and default scopes", () => {
    const { store } = createDummyStore();
    const config = spotifyOAuth2Config<TestUser>({
      clientId: "spotify-client",
      clientSecret: "spotify-secret",
      callbackUrl: "https://app.example.test/api/auth/spotify/callback",
      successPath: "/app",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    expect(config.authorizationUrl).toBe("https://accounts.spotify.com/authorize");
    expect(config.tokenUrl).toBe("https://accounts.spotify.com/api/token");
    expect(config.userInfoUrl).toBe("https://api.spotify.com/v1/me");
    expect(config.scope).toBe("user-read-private user-read-email");
  });

  test("factories instantiate valid handlers with cleanupExpired", () => {
    const { store } = createDummyStore();
    const base = {
      clientId: "client-id",
      clientSecret: "secret",
      callbackUrl: "https://app.example.test/callback",
      successPath: "/app",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    };

    const gh = createGitHubOAuth2(base);
    const discord = createDiscordOAuth2(base);
    const spotify = createSpotifyOAuth2(base);

    expect(typeof gh).toBe("function");
    expect(typeof gh.cleanupExpired).toBe("function");
    expect(typeof discord).toBe("function");
    expect(typeof spotify).toBe("function");
  });
});

describe("OAuth 2.0 flow execution", () => {
  test("start initiates PKCE transaction, sets cookie, and redirects with code_challenge", async () => {
    const { store, transactions } = createDummyStore();
    const handler = createOAuth2<TestUser>({
      authorizationUrl: "https://oauth.provider.test/authorize",
      tokenUrl: "https://oauth.provider.test/token",
      clientId: "client-id-123",
      clientSecret: "client-secret-123",
      callbackUrl: "https://app.example.test/auth/callback",
      successPath: "/account",
      scope: "read write",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    const res = await handler(new Request("https://app.example.test/start"));
    expect(res.status).toBe(302);

    const location = new URL(res.headers.get("location")!);
    expect(location.origin).toBe("https://oauth.provider.test");
    expect(location.pathname).toBe("/authorize");
    expect(location.searchParams.get("client_id")).toBe("client-id-123");
    expect(location.searchParams.get("response_type")).toBe("code");
    expect(location.searchParams.get("redirect_uri")).toBe("https://app.example.test/auth/callback");
    expect(location.searchParams.get("scope")).toBe("read write");
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");

    const state = location.searchParams.get("state")!;
    expect(typeof state).toBe("string");
    expect(state.length).toBeGreaterThan(20);

    const codeChallenge = location.searchParams.get("code_challenge")!;
    expect(typeof codeChallenge).toBe("string");
    expect(codeChallenge.length).toBeGreaterThan(20);

    const setCookie = res.headers.get("set-cookie")!;
    expect(setCookie).toContain(`__Host-shtora.oauth2-state-${state}=${state}`);
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");

    // Stored transaction has state and codeVerifier
    const stored = transactions.get(state);
    expect(stored).toBeDefined();
    expect(stored?.state).toBe(state);
    expect(stored?.codeVerifier).toBeDefined();
  });

  test("callback rejects missing or mismatched state cookie or transaction", async () => {
    const { store } = createDummyStore();
    const handler = createOAuth2<TestUser>({
      authorizationUrl: "https://oauth.provider.test/authorize",
      tokenUrl: "https://oauth.provider.test/token",
      clientId: "client-id-123",
      clientSecret: "client-secret-123",
      callbackUrl: "https://app.example.test/auth/callback",
      successPath: "/account",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    // 1. Missing cookie
    const noCookie = await handler(
      new Request("https://app.example.test/auth/callback?code=foo&state=mystate"),
    );
    expect(noCookie.status).toBe(400);

    // 2. Mismatched cookie state
    const badCookie = await handler(
      new Request("https://app.example.test/auth/callback?code=foo&state=mystate", {
        headers: { Cookie: "__Host-shtora.oauth2-state-otherstate=otherstate" },
      }),
    );
    expect(badCookie.status).toBe(400);

    // 3. Provider error in callback
    const providerError = await handler(
      new Request("https://app.example.test/auth/callback?error=access_denied&state=mystate", {
        headers: { Cookie: "__Host-shtora.oauth2-state-mystate=mystate" },
      }),
    );
    expect(providerError.status).toBe(400);

    // 4. Duplicate query parameter (HTTP parameter pollution)
    const duplicateState = await handler(
      new Request("https://app.example.test/auth/callback?code=foo&state=mystate&state=evil", {
        headers: { Cookie: "__Host-shtora.oauth2-state-mystate=mystate" },
      }),
    );
    expect(duplicateState.status).toBe(400);

    // 5. Unknown query parameter
    const unknownParam = await handler(
      new Request("https://app.example.test/auth/callback?code=foo&state=mystate&evil=payload", {
        headers: { Cookie: "__Host-shtora.oauth2-state-mystate=mystate" },
      }),
    );
    expect(unknownParam.status).toBe(400);
  });

  test("callback completes token exchange, profile fetch, user resolution, and session creation", async () => {
    const originalFetch = globalThis.fetch;
    let exchangedBody: string | undefined;
    let userInfoAuthHeader: string | undefined;
    const redirectModes: Array<RequestRedirect | undefined> = [];

    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      redirectModes.push(init?.redirect);
      const urlStr = url.toString();
      if (urlStr === "https://oauth.provider.test/token") {
        exchangedBody = init?.body?.toString();
        return new Response(
          JSON.stringify({
            access_token: "mock-access-token-xyz",
            token_type: "bearer",
            expires_in: 3600,
            scope: "read:user",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (urlStr === "https://oauth.provider.test/userinfo") {
        const headers = new Headers(init?.headers);
        userInfoAuthHeader = headers.get("authorization") ?? undefined;
        return new Response(
          JSON.stringify({
            id: 12345,
            login: "octocat",
            email: "octocat@github.test",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not found", { status: 404 });
    }) as unknown as typeof fetch;

    try {
      const { store } = createDummyStore();
      let capturedProfile: unknown;
      let capturedAccessToken: string | undefined;

      const handler = createOAuth2<TestUser, GitHubProfile>({
        authorizationUrl: "https://oauth.provider.test/authorize",
        tokenUrl: "https://oauth.provider.test/token",
        userInfoUrl: "https://oauth.provider.test/userinfo",
        clientId: "client-id-123",
        clientSecret: "client-secret-123",
        callbackUrl: "https://app.example.test/auth/callback",
        successPath: "/welcome",
        transactions: store,
        auth: dummyAuth,
        rateLimiter: dummyRateLimiter,
        resolveClientIp: () => "127.0.0.1",
        resolveUser: async ({ profile, tokens }) => {
          capturedProfile = profile;
          capturedAccessToken = tokens.accessToken;
          return { id: "user_octo", email: (profile as { email?: string }).email };
        },
      });

      // 1. Start flow
      const startRes = await handler(new Request("https://app.example.test/start"));
      const startLoc = new URL(startRes.headers.get("location")!);
      const state = startLoc.searchParams.get("state")!;
      const stateCookie = startRes.headers.get("set-cookie")!.split(";")[0]!;

      // 2. Callback flow
      const callbackRes = await handler(
        new Request(`https://app.example.test/auth/callback?code=mock_auth_code_789&state=${state}`, {
          headers: {
            Host: "app.example.test",
            Cookie: stateCookie,
          },
        }),
      );

      expect(callbackRes.status).toBe(303);
      expect(callbackRes.headers.get("location")).toBe("https://app.example.test/welcome");
      expect(callbackRes.headers.get("set-cookie")).toContain(`__Host-shtora.oauth2-state-${state}=;`);
      expect(callbackRes.headers.get("set-cookie")).toContain("__Host-shtora.session=mock-session-for-user_octo");

      // Verify token exchange payload
      expect(exchangedBody).toContain("grant_type=authorization_code");
      expect(exchangedBody).toContain("code=mock_auth_code_789");
      expect(exchangedBody).toContain("client_id=client-id-123");
      expect(exchangedBody).toContain("client_secret=client-secret-123");
      expect(exchangedBody).toContain("code_verifier=");

      // Verify userinfo request
      expect(userInfoAuthHeader).toBe("Bearer mock-access-token-xyz");
      expect(redirectModes).toEqual(["error", "error"]);

      // Verify resolved user received correct data
      expect(capturedAccessToken).toBe("mock-access-token-xyz");
      expect((capturedProfile as { login: string }).login).toBe("octocat");
      expect((capturedProfile as { email: string }).email).toBe("octocat@github.test");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("cleanupExpired preserves unexpired transactions", async () => {
    const { store, transactions } = createDummyStore();
    const nowMs = Date.now();
    transactions.set("s1", { state: "s1", codeVerifier: "v1", expiresAtMs: nowMs - 1000 });
    transactions.set("s2", { state: "s2", codeVerifier: "v2", expiresAtMs: nowMs + 60_000 });

    const handler = createOAuth2<TestUser>({
      authorizationUrl: "https://oauth.provider.test/authorize",
      tokenUrl: "https://oauth.provider.test/token",
      clientId: "client-id-123",
      clientSecret: "client-secret-123",
      callbackUrl: "https://app.example.test/auth/callback",
      successPath: "/welcome",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "u1" }),
    });

    await handler.cleanupExpired();
    expect(transactions.has("s1")).toBe(false);
    expect(transactions.has("s2")).toBe(true);
  });
});
