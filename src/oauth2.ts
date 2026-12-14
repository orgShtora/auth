import type { AuthApi, AuthRequestRateLimiter, AuthUser, ExpiredRecordStore } from "./types.js";

export interface OAuth2Transaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly expiresAtMs: number;
}

export interface OAuth2TransactionStore extends ExpiredRecordStore {
  create(transaction: OAuth2Transaction): Promise<void>;
  /** Consume a matching unexpired state atomically; cleanup must delete at most the requested limit. */
  consume(input: { state: string; nowMs: number }): Promise<OAuth2Transaction | null>;
}

/** Provider tokens passed to resolveUser; access and refresh tokens must not be logged. */
export interface OAuth2Tokens {
  readonly accessToken: string;
  readonly tokenType?: string;
  readonly expiresIn?: number;
  readonly refreshToken?: string;
  readonly scope?: string;
  readonly idToken?: string;
  /** Complete token response, which may contain credentials not represented by the typed fields. */
  readonly raw: Record<string, unknown>;
}

export interface OAuth2Handler {
  (request: Request): Promise<Response>;
  cleanupExpired(): Promise<void>;
}

export interface OAuth2Config<User extends AuthUser, Profile = Record<string, unknown>> {
  readonly authorizationUrl: string;
  readonly tokenUrl: string;
  readonly userInfoUrl?: string;
  readonly clientId: string;
  readonly clientSecret: string;
  /** Absolute, pre-registered callback URL. */
  readonly callbackUrl: string;
  /** Fixed same-origin path after success, e.g. "/dashboard". */
  readonly successPath: string;
  readonly transactions: OAuth2TransactionStore;
  readonly resolveUser: (context: { profile: Profile; tokens: OAuth2Tokens; request: Request }) => Promise<User | null>;
  readonly auth: Pick<AuthApi, "createSessionResponse">;
  readonly resolveClientIp: (request: Request) => string | null | Promise<string | null>;
  readonly rateLimiter: AuthRequestRateLimiter;
  readonly scope?: string;
  readonly transactionTtlSeconds?: number;
  /** Optional provider-specific loader; custom fetches must enforce their own redirect policy. */
  readonly fetchProfile?: (tokens: OAuth2Tokens) => Promise<Profile>;
  readonly onError?: (input: { operation: "start" | "callback" | "cleanup"; error: unknown }) => void | Promise<void>;
}

const cookiePrefix = "__Host-shtora.oauth2-state-";
const stateCookieName = (state: string): string | null =>
  /^[A-Za-z0-9_-]{1,128}$/.test(state) ? `${cookiePrefix}${state}` : null;
const defaultTtlSeconds = 600;

function randomBase64Url(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function calculatePKCECodeChallenge(verifier: string): Promise<string> {
  const encoder = new TextEncoder();
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  const bytes = new Uint8Array(digest);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Creates a Web-Request handler for OAuth 2.0 Authorization Code Flow with PKCE. */
export function createOAuth2<User extends AuthUser, Profile = Record<string, unknown>>(
  options: OAuth2Config<User, Profile>,
): OAuth2Handler {
  const authUrl = new URL(options.authorizationUrl);
  const tokenUrl = new URL(options.tokenUrl);
  const callbackUrl = new URL(options.callbackUrl);

  if (authUrl.protocol !== "https:" || tokenUrl.protocol !== "https:" || callbackUrl.protocol !== "https:") {
    throw new TypeError("OAuth2 authorization, token, and callback URLs must all use HTTPS");
  }
  if (options.userInfoUrl) {
    const userInfoUrl = new URL(options.userInfoUrl);
    if (userInfoUrl.protocol !== "https:" || userInfoUrl.username || userInfoUrl.password) {
      throw new TypeError("userInfoUrl must use HTTPS and must not contain credentials");
    }
  }
  if (!options.successPath.startsWith("/") || options.successPath.startsWith("//") || /[?#\\]/.test(options.successPath)) {
    throw new TypeError("successPath must be a fixed absolute same-origin path");
  }

  const ttl = options.transactionTtlSeconds ?? defaultTtlSeconds;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 3600) {
    throw new RangeError("transactionTtlSeconds must be between 1 and 3600");
  }

  const cookie = (name: string, state: string, maxAge: number): string =>
    `${name}=${state}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Lax`;
  const clearCookie = (name: string): string =>
    `${name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;

  const readStateCookie = (request: Request, name: string): string | null => {
    let found: string | null = null;
    for (const value of (request.headers.get("cookie") ?? "").split(";")) {
      const pair = value.trim();
      const equals = pair.indexOf("=");
      if (equals < 0 || pair.slice(0, equals) !== name) continue;
      if (found !== null) return null;
      found = pair.slice(equals + 1);
    }
    return found;
  };

  const callbackRequestUrl = (request: Request): URL | null => {
    const host = request.headers.get("host");
    if (host) {
      try {
        const requestAuthority = new URL(`https://${host}`);
        if (
          requestAuthority.host !== callbackUrl.host ||
          requestAuthority.username ||
          requestAuthority.password ||
          requestAuthority.pathname !== "/" ||
          requestAuthority.search ||
          requestAuthority.hash
        ) {
          return null;
        }
      } catch {
        return null;
      }
    }
    const incoming = new URL(request.url);
    if (incoming.pathname !== callbackUrl.pathname) return null;
    const allowed = new Set(["code", "state", "error", "error_description", "error_uri", "scope"]);
    for (const key of new Set(incoming.searchParams.keys())) {
      const values = incoming.searchParams.getAll(key);
      if (!allowed.has(key) || values.length !== 1) return null;
    }
    return incoming;
  };

  const report = async (operation: "start" | "callback" | "cleanup", error: unknown) => {
    try {
      await options.onError?.({ operation, error });
    } catch {
      /* observer failures do not affect the response */
    }
  };

  const failure = (headers?: HeadersInit, status = 400) =>
    new Response("Sign-in failed", {
      status,
      headers: {
        "Cache-Control": "no-store",
        "Content-Type": "text/plain; charset=utf-8",
        ...Object.fromEntries(new Headers(headers)),
      },
    });

  const rateLimited = async (
    action: "oauth2-start" | "oauth2-callback",
    request: Request,
    headers?: Headers,
  ): Promise<Response | null> => {
    try {
      const ip = await options.resolveClientIp(request);
      const decision = ip
        ? await options.rateLimiter.check({ action, ip })
        : { allowed: false, retryAfterSeconds: 60 };
      if (decision.allowed) return null;
      const seconds =
        Number.isSafeInteger(decision.retryAfterSeconds) && decision.retryAfterSeconds! > 0
          ? decision.retryAfterSeconds!
          : 60;
      const responseHeaders = new Headers(headers);
      responseHeaders.set("Retry-After", String(seconds));
      return failure(responseHeaders, 429);
    } catch (error) {
      await report(action === "oauth2-start" ? "start" : "callback", error);
      return failure(headers, 503);
    }
  };

  const exchangeToken = async (code: string, codeVerifier: string): Promise<OAuth2Tokens> => {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: options.callbackUrl,
      client_id: options.clientId,
      client_secret: options.clientSecret,
      code_verifier: codeVerifier,
    });

    const res = await fetch(options.tokenUrl, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
        "User-Agent": "shtora-auth",
      },
      body: body.toString(),
    });

    if (!res.ok) {
      throw new Error(`Token endpoint responded with status ${res.status}`);
    }

    const data = (await res.json()) as Record<string, unknown>;
    if (typeof data.error === "string") {
      throw new Error(`Token error: ${data.error}`);
    }
    if (typeof data.access_token !== "string") {
      throw new Error("Token endpoint response missing access_token");
    }

    return {
      accessToken: data.access_token,
      tokenType: typeof data.token_type === "string" ? data.token_type : undefined,
      expiresIn: typeof data.expires_in === "number" ? data.expires_in : undefined,
      refreshToken: typeof data.refresh_token === "string" ? data.refresh_token : undefined,
      scope: typeof data.scope === "string" ? data.scope : undefined,
      idToken: typeof data.id_token === "string" ? data.id_token : undefined,
      raw: data,
    };
  };

  const getProfile = async (tokens: OAuth2Tokens): Promise<Profile> => {
    if (options.fetchProfile) {
      return await options.fetchProfile(tokens);
    }
    if (!options.userInfoUrl) {
      return tokens.raw as unknown as Profile;
    }
    const res = await fetch(options.userInfoUrl, {
      redirect: "error",
      headers: {
        Authorization: `Bearer ${tokens.accessToken}`,
        Accept: "application/json",
        "User-Agent": "shtora-auth",
      },
    });
    if (!res.ok) {
      throw new Error(`UserInfo endpoint responded with status ${res.status}`);
    }
    return (await res.json()) as Profile;
  };

  const handler = async (request: Request): Promise<Response> => {
    const current = new URL(request.url);
    if (request.method !== "GET") {
      return new Response("Method not allowed", {
        status: 405,
        headers: { Allow: "GET", "Cache-Control": "no-store" },
      });
    }

    // Callback flow
    if (current.pathname === callbackUrl.pathname) {
      let headers = new Headers({ "Cache-Control": "no-store" });
      try {
        const callbackRequest = callbackRequestUrl(request);
        const state = callbackRequest?.searchParams.get("state");
        const code = callbackRequest?.searchParams.get("code");
        const error = callbackRequest?.searchParams.get("error");
        if (error) {
          return failure(headers);
        }

        const name = state ? stateCookieName(state) : null;
        if (name) headers = new Headers({ "Cache-Control": "no-store", "Set-Cookie": clearCookie(name) });
        const limited = await rateLimited("oauth2-callback", request, headers);
        if (limited) return limited;

        if (!callbackRequest || !state || !code || !name || readStateCookie(request, name) !== state) {
          return failure(headers);
        }

        const transaction = await options.transactions.consume({ state, nowMs: Date.now() });
        if (!transaction || transaction.state !== state || transaction.expiresAtMs <= Date.now()) {
          return failure(headers);
        }

        const tokens = await exchangeToken(code, transaction.codeVerifier);
        const profile = await getProfile(tokens);
        const user = await options.resolveUser({ profile, tokens, request });
        if (!user) return failure(headers);

        const sessionResponse = await options.auth.createSessionResponse(request, user.id);
        if (sessionResponse.status !== 200) {
          return failure(headers, sessionResponse.status >= 500 ? 500 : 400);
        }

        const responseHeaders = new Headers(sessionResponse.headers);
        responseHeaders.append("Set-Cookie", clearCookie(name));
        responseHeaders.set("Location", new URL(options.successPath, callbackUrl.origin).href);
        responseHeaders.set("Cache-Control", "no-store");
        return new Response(null, { status: 303, headers: responseHeaders });
      } catch (error) {
        await report("callback", error);
        return failure(headers);
      }
    }

    // Start flow
    if (current.pathname !== new URL(callbackUrl.origin + "/start").pathname) {
      return new Response("Not found", { status: 404, headers: { "Cache-Control": "no-store" } });
    }

    try {
      const limited = await rateLimited("oauth2-start", request);
      if (limited) return limited;

      const state = randomBase64Url(32);
      const name = stateCookieName(state);
      if (!name) throw new TypeError("OAuth2 state cannot be used as a cookie selector");

      const codeVerifier = randomBase64Url(32);
      const codeChallenge = await calculatePKCECodeChallenge(codeVerifier);

      await options.transactions.create({
        state,
        codeVerifier,
        expiresAtMs: Date.now() + ttl * 1000,
      });

      const destination = new URL(options.authorizationUrl);
      destination.searchParams.set("response_type", "code");
      destination.searchParams.set("client_id", options.clientId);
      destination.searchParams.set("redirect_uri", options.callbackUrl);
      destination.searchParams.set("state", state);
      destination.searchParams.set("code_challenge", codeChallenge);
      destination.searchParams.set("code_challenge_method", "S256");
      if (options.scope) {
        destination.searchParams.set("scope", options.scope);
      }

      return new Response(null, {
        status: 302,
        headers: {
          Location: destination.href,
          "Set-Cookie": cookie(name, state, ttl),
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        },
      });
    } catch (error) {
      await report("start", error);
      return failure();
    }
  };

  return Object.assign(handler, {
    async cleanupExpired() {
      try {
        await options.transactions.deleteExpired({ nowMs: Date.now(), limit: 500 });
      } catch (error) {
        await report("cleanup", error);
        throw error;
      }
    },
  });
}

export type BaseOAuth2PresetOptions<User extends AuthUser, Profile> = Omit<
  OAuth2Config<User, Profile>,
  "authorizationUrl" | "tokenUrl" | "userInfoUrl" | "fetchProfile" | "scope"
> & {
  readonly scope?: string;
};

// GitHub OAuth 2.0 Preset

export interface GitHubUserEmail {
  readonly email: string;
  readonly primary: boolean;
  readonly verified: boolean;
  readonly visibility: string | null;
}

export interface GitHubProfile {
  readonly id: number;
  readonly login: string;
  readonly name: string | null;
  readonly email: string | null;
  readonly avatar_url: string;
  readonly html_url: string;
  readonly bio: string | null;
  readonly emails?: readonly GitHubUserEmail[];
  readonly [key: string]: unknown;
}

export type GitHubOAuth2Options<User extends AuthUser> = BaseOAuth2PresetOptions<User, GitHubProfile>;

export function githubOAuth2Config<User extends AuthUser>(
  options: GitHubOAuth2Options<User>,
): OAuth2Config<User, GitHubProfile> {
  return {
    ...options,
    authorizationUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    scope: options.scope ?? "read:user user:email",
    async fetchProfile(tokens: OAuth2Tokens): Promise<GitHubProfile> {
      const headers = {
        Authorization: `Bearer ${tokens.accessToken}`,
        Accept: "application/json",
        "User-Agent": "shtora-auth",
      };

      const userRes = await fetch("https://api.github.com/user", { redirect: "error", headers });
      if (!userRes.ok) {
        throw new Error(`GitHub user API failed with status ${userRes.status}`);
      }
      const profile = (await userRes.json()) as GitHubProfile;

      // If email is null or private, attempt to fetch user emails if scope permits
      let resolvedEmail = profile.email;
      let emails: GitHubUserEmail[] | undefined;
      try {
        const emailsRes = await fetch("https://api.github.com/user/emails", { redirect: "error", headers });
        if (emailsRes.ok) {
          emails = (await emailsRes.json()) as GitHubUserEmail[];
          const primaryVerified = emails.find((e) => e.primary && e.verified);
          if (primaryVerified) {
            resolvedEmail = primaryVerified.email;
          }
        }
      } catch {
        // Fall back to profile.email
      }

      return {
        ...profile,
        email: resolvedEmail,
        emails,
      };
    },
  };
}

export function createGitHubOAuth2<User extends AuthUser>(
  options: GitHubOAuth2Options<User>,
): OAuth2Handler {
  return createOAuth2(githubOAuth2Config(options));
}

// Discord OAuth 2.0 Preset

export interface DiscordProfile {
  readonly id: string;
  readonly username: string;
  readonly discriminator: string;
  readonly global_name: string | null;
  readonly avatar: string | null;
  readonly email?: string | null;
  readonly verified?: boolean;
  readonly banner?: string | null;
  readonly accent_color?: number | null;
  readonly locale?: string;
  readonly mfa_enabled?: boolean;
  readonly [key: string]: unknown;
}

export type DiscordOAuth2Options<User extends AuthUser> = BaseOAuth2PresetOptions<User, DiscordProfile>;

export function discordOAuth2Config<User extends AuthUser>(
  options: DiscordOAuth2Options<User>,
): OAuth2Config<User, DiscordProfile> {
  return {
    ...options,
    authorizationUrl: "https://discord.com/api/oauth2/authorize",
    tokenUrl: "https://discord.com/api/oauth2/token",
    userInfoUrl: "https://discord.com/api/users/@me",
    scope: options.scope ?? "identify email",
  };
}

export function createDiscordOAuth2<User extends AuthUser>(
  options: DiscordOAuth2Options<User>,
): OAuth2Handler {
  return createOAuth2(discordOAuth2Config(options));
}

// Spotify OAuth 2.0 Preset

export interface SpotifyProfile {
  readonly id: string;
  readonly display_name: string | null;
  readonly email?: string;
  readonly images?: ReadonlyArray<{ url: string; height: number | null; width: number | null }>;
  readonly country?: string;
  readonly product?: string;
  readonly uri?: string;
  readonly [key: string]: unknown;
}

export type SpotifyOAuth2Options<User extends AuthUser> = BaseOAuth2PresetOptions<User, SpotifyProfile>;

export function spotifyOAuth2Config<User extends AuthUser>(
  options: SpotifyOAuth2Options<User>,
): OAuth2Config<User, SpotifyProfile> {
  return {
    ...options,
    authorizationUrl: "https://accounts.spotify.com/authorize",
    tokenUrl: "https://accounts.spotify.com/api/token",
    userInfoUrl: "https://api.spotify.com/v1/me",
    scope: options.scope ?? "user-read-private user-read-email",
  };
}

export function createSpotifyOAuth2<User extends AuthUser>(
  options: SpotifyOAuth2Options<User>,
): OAuth2Handler {
  return createOAuth2(spotifyOAuth2Config(options));
}
