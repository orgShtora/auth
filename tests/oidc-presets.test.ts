import { describe, expect, mock, test } from "bun:test";
import {
  appleOidcConfig,
  createAppleOidc,
  createGitLabOidc,
  createGoogleOidc,
  createMicrosoftOidc,
  createSlackOidc,
  createTwitchOidc,
  gitlabOidcConfig,
  googleOidcConfig,
  microsoftOidcConfig,
  slackOidcConfig,
  twitchOidcConfig,
  type GoogleIdTokenClaims,
  type OidcTransaction,
  type OidcTransactionStore,
} from "../src/oidc.js";
import type { AuthRequestRateLimiter, AuthUser } from "../src/types.js";

interface TestUser extends AuthUser {
  readonly id: string;
  readonly email?: string;
}

function createDummyStore(): { store: OidcTransactionStore; transactions: Map<string, OidcTransaction> } {
  const transactions = new Map<string, OidcTransaction>();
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
      async deleteExpired() {},
    },
  };
}

const dummyRateLimiter: AuthRequestRateLimiter = {
  async check() {
    return { allowed: true };
  },
};

const dummyAuth = {
  async createSessionResponse() {
    return new Response(null, { status: 200 });
  },
};

describe("OIDC Provider Presets configuration", () => {
  test("googleOidcConfig sets defaults and preserves overrides", () => {
    const { store } = createDummyStore();
    const config = googleOidcConfig<TestUser>({
      clientId: "google-client-id",
      clientSecret: "google-secret",
      callbackUrl: "https://example.test/api/auth/google/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });

    expect(config.issuer).toBe("https://accounts.google.com");
    expect(config.scope).toBe("openid email profile");
    expect(config.clientId).toBe("google-client-id");
    expect(config.clientSecret).toBe("google-secret");

    const customScope = googleOidcConfig<TestUser>({
      clientId: "google-client-id",
      callbackUrl: "https://example.test/api/auth/google/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
      scope: "openid email",
    });
    expect(customScope.scope).toBe("openid email");
  });

  test("microsoftOidcConfig supports default and custom tenants", () => {
    const { store } = createDummyStore();
    const defaultConfig = microsoftOidcConfig<TestUser>({
      clientId: "ms-client-id",
      callbackUrl: "https://example.test/api/auth/microsoft/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });
    expect(defaultConfig.issuer).toBe("https://login.microsoftonline.com/common/v2.0");
    expect(defaultConfig.scope).toBe("openid email profile");

    const orgConfig = microsoftOidcConfig<TestUser>({
      clientId: "ms-client-id",
      callbackUrl: "https://example.test/api/auth/microsoft/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
      tenant: "organizations",
    });
    expect(orgConfig.issuer).toBe("https://login.microsoftonline.com/organizations/v2.0");

    const guidTenant = "11111111-2222-3333-4444-555555555555";
    const tenantConfig = microsoftOidcConfig<TestUser>({
      clientId: "ms-client-id",
      callbackUrl: "https://example.test/api/auth/microsoft/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
      tenant: guidTenant,
    });
    expect(tenantConfig.issuer).toBe(`https://login.microsoftonline.com/${guidTenant}/v2.0`);
  });

  test("appleOidcConfig sets Apple issuer and default scope", () => {
    const { store } = createDummyStore();
    const config = appleOidcConfig<TestUser>({
      clientId: "apple-client-id",
      callbackUrl: "https://example.test/api/auth/apple/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });
    expect(config.issuer).toBe("https://appleid.apple.com");
    expect(config.scope).toBe("openid email name");
  });

  test("gitlabOidcConfig sets GitLab issuer and normalizes custom instance URL", () => {
    const { store } = createDummyStore();
    const defaultConfig = gitlabOidcConfig<TestUser>({
      clientId: "gitlab-client-id",
      callbackUrl: "https://example.test/api/auth/gitlab/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });
    expect(defaultConfig.issuer).toBe("https://gitlab.com");
    expect(defaultConfig.scope).toBe("openid read_user profile email");

    const customInstance = gitlabOidcConfig<TestUser>({
      clientId: "gitlab-client-id",
      callbackUrl: "https://example.test/api/auth/gitlab/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
      instanceUrl: "https://gitlab.internal.corp///",
    });
    expect(customInstance.issuer).toBe("https://gitlab.internal.corp");
  });

  test("twitchOidcConfig sets Twitch issuer and default scope", () => {
    const { store } = createDummyStore();
    const config = twitchOidcConfig<TestUser>({
      clientId: "twitch-client-id",
      callbackUrl: "https://example.test/api/auth/twitch/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });
    expect(config.issuer).toBe("https://id.twitch.tv/oauth2");
    expect(config.scope).toBe("openid user:read:email");
  });

  test("slackOidcConfig sets Slack issuer and default scope", () => {
    const { store } = createDummyStore();
    const config = slackOidcConfig<TestUser>({
      clientId: "slack-client-id",
      callbackUrl: "https://example.test/api/auth/slack/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    });
    expect(config.issuer).toBe("https://slack.com");
    expect(config.scope).toBe("openid profile email");
  });
});

describe("OIDC handlers created by factories", () => {
  test("createGoogleOidc, createMicrosoftOidc, createAppleOidc, createGitLabOidc, createTwitchOidc, and createSlackOidc instantiate handlers", () => {
    const { store } = createDummyStore();
    const base = {
      clientId: "test-client",
      callbackUrl: "https://example.test/callback",
      successPath: "/dashboard",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    };

    const google = createGoogleOidc(base);
    const ms = createMicrosoftOidc(base);
    const apple = createAppleOidc(base);
    const gitlab = createGitLabOidc(base);
    const twitch = createTwitchOidc(base);
    const slack = createSlackOidc(base);

    expect(typeof google).toBe("function");
    expect(typeof google.cleanupExpired).toBe("function");
    expect(typeof ms).toBe("function");
    expect(typeof apple).toBe("function");
    expect(typeof gitlab).toBe("function");
    expect(typeof twitch).toBe("function");
    expect(typeof slack).toBe("function");
  });

  test("OIDC presets reject a successPath containing a percent escape", () => {
    const { store } = createDummyStore();
    const base = {
      clientId: "test-client",
      callbackUrl: "https://example.test/callback",
      successPath: "/%2e%2e/admin",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async () => ({ id: "user_1" }),
    };
    expect(() => createGoogleOidc(base)).toThrow("successPath must be a fixed absolute same-origin path");
    expect(() => createAppleOidc(base)).toThrow("successPath must be a fixed absolute same-origin path");
  });

  test("OIDC callback passes typed provider claims to resolveUser and normalizes issuer trailing slash", async () => {
    let capturedClaims: GoogleIdTokenClaims | undefined;
    let capturedIssuer: string | undefined;
    let capturedSub: string | undefined;

    mock.module("openid-client", () => ({
      async discovery() {
        return {};
      },
      randomState() {
        return "state_test_123";
      },
      randomNonce() {
        return "nonce_test_123";
      },
      randomPKCECodeVerifier() {
        return "verifier_test_123";
      },
      async calculatePKCECodeChallenge() {
        return "challenge_test_123";
      },
      buildAuthorizationUrl(_client: unknown, params: Record<string, string>) {
        const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
        for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
        return url;
      },
      async authorizationCodeGrant() {
        // Notice: Google ID Token iss is https://accounts.google.com (no trailing slash)
        return {
          claims: () => ({
            sub: "google-sub-999",
            iss: "https://accounts.google.com",
            email: "dev@company.com",
            email_verified: true,
            name: "Dev User",
            picture: "https://lh3.googleusercontent.com/avatar",
            hd: "company.com",
          }),
        };
      },
    }));

    const { store } = createDummyStore();
    const handler = createGoogleOidc<TestUser>({
      clientId: "google-id",
      callbackUrl: "https://example.test/api/auth/google/callback",
      successPath: "/welcome",
      transactions: store,
      auth: dummyAuth,
      rateLimiter: dummyRateLimiter,
      resolveClientIp: () => "127.0.0.1",
      resolveUser: async ({ issuer, subject, claims }) => {
        capturedIssuer = issuer;
        capturedSub = subject;
        capturedClaims = claims;
        return { id: "resolved_user_1", email: claims?.email };
      },
    });

    // 1. Initiate start
    const startRes = await handler(new Request("https://example.test/start"));
    expect(startRes.status).toBe(302);
    const location = new URL(startRes.headers.get("location")!);
    expect(location.searchParams.get("scope")).toBe("openid email profile");
    expect(location.searchParams.get("state")).toBe("state_test_123");

    const stateCookie = startRes.headers.get("set-cookie")!.split(";")[0]!;

    // 2. Complete callback
    const callbackRes = await handler(
      new Request("https://example.test/api/auth/google/callback?code=fake_code&state=state_test_123", {
        headers: {
          Host: "example.test",
          Cookie: stateCookie,
        },
      }),
    );

    expect(callbackRes.status).toBe(303);
    expect(callbackRes.headers.get("location")).toBe("https://example.test/welcome");
    expect(capturedIssuer).toBe("https://accounts.google.com");
    expect(capturedSub).toBe("google-sub-999");
    expect(capturedClaims?.email).toBe("dev@company.com");
    expect(capturedClaims?.email_verified).toBe(true);
    expect(capturedClaims?.hd).toBe("company.com");
    expect(capturedClaims?.name).toBe("Dev User");
  });
});
