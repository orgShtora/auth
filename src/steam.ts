import type { AuthApi, AuthRequestRateLimiter, AuthUser, ExpiredRecordStore } from "./types.js";

export interface SteamPlayerSummary {
  readonly steamid: string;
  readonly communityvisibilitystate?: number;
  readonly profilestate?: number;
  readonly personaname: string;
  readonly profileurl: string;
  readonly avatar: string;
  readonly avatarmedium: string;
  readonly avatarfull: string;
  readonly avatarhash?: string;
  readonly lastlogoff?: number;
  readonly personastate?: number;
  readonly realname?: string;
  readonly primaryclanid?: string;
  readonly timecreated?: number;
  readonly personastateflags?: number;
  readonly loccountrycode?: string;
  readonly [key: string]: unknown;
}

export interface SteamProfile {
  readonly steamId: string;
  readonly player?: SteamPlayerSummary;
}

export interface SteamHandler {
  (request: Request): Promise<Response>;
  cleanupExpired(): Promise<void>;
}

export interface SteamTransaction {
  readonly state: string;
  readonly expiresAtMs: number;
}

/** Single-use Steam state. consume must atomically delete a matching unexpired transaction. */
export interface SteamTransactionStore extends ExpiredRecordStore {
  create(transaction: SteamTransaction): Promise<void>;
  consume(input: { state: string; nowMs: number }): Promise<SteamTransaction | null>;
}

export interface SteamConfig<User extends AuthUser> {
  /** Absolute, pre-registered HTTPS callback URL. */
  readonly callbackUrl: string;
  /** Fixed same-origin path after success, e.g. "/dashboard". */
  readonly successPath: string;
  /** Realm URL for OpenID 2.0 (defaults to callbackUrl origin). */
  readonly realm?: string;
  /** Optional Steam Web API Key to populate player details (name, avatar, etc.). */
  readonly apiKey?: string;
  readonly resolveUser: (context: { steamId: string; profile: SteamProfile; request: Request }) => Promise<User | null>;
  readonly auth: Pick<AuthApi, "createSessionResponse">;
  readonly resolveClientIp: (request: Request) => string | null | Promise<string | null>;
  readonly rateLimiter: AuthRequestRateLimiter;
  readonly transactions: SteamTransactionStore;
  readonly stateTtlSeconds?: number;
  readonly onError?: (input: { operation: "start" | "callback" | "cleanup"; error: unknown }) => void | Promise<void>;
}

const cookiePrefix = "__Host-shtora.steam-state-";
const stateCookieName = (state: string): string | null =>
  /^[A-Za-z0-9_-]{1,128}$/.test(state) ? `${cookiePrefix}${state}` : null;
const defaultTtlSeconds = 600;
const steamOpenIdEndpoint = "https://steamcommunity.com/openid/login";

function randomBase64Url(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function steamNonceTimeMs(nonce: string): number | null {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/.exec(nonce);
  if (!match?.[1]) return null;
  const timeMs = Date.parse(match[1]);
  return Number.isFinite(timeMs) ? timeMs : null;
}

/** Creates a Web-Request handler for Steam OpenID 2.0 authentication. */
export function createSteamAuth<User extends AuthUser>(options: SteamConfig<User>): SteamHandler {
  const callbackUrl = new URL(options.callbackUrl);
  if (callbackUrl.protocol !== "https:") {
    throw new TypeError("callbackUrl must use HTTPS");
  }
  if (!options.successPath.startsWith("/") || options.successPath.startsWith("//") || /[?#\\]/.test(options.successPath)) {
    throw new TypeError("successPath must be a fixed absolute same-origin path");
  }

  const realm = options.realm ? new URL(options.realm).href : callbackUrl.origin;
  const ttl = options.stateTtlSeconds ?? defaultTtlSeconds;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 3600) {
    throw new RangeError("stateTtlSeconds must be between 1 and 3600");
  }
  if (typeof options.transactions?.create !== "function" ||
      typeof options.transactions?.consume !== "function" ||
      typeof options.transactions?.deleteExpired !== "function") {
    throw new TypeError("transactions store with create, consume, and deleteExpired is required");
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
    for (const key of new Set(incoming.searchParams.keys())) {
      if (key !== "state" && !key.startsWith("openid.")) return null;
      const values = incoming.searchParams.getAll(key);
      if (values.length !== 1) return null;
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
    action: "steam-start" | "steam-callback",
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
      await report(action === "steam-start" ? "start" : "callback", error);
      return failure(headers, 503);
    }
  };

  const verifyWithSteam = async (searchParams: URLSearchParams): Promise<boolean> => {
    const body = new URLSearchParams();
    for (const [key, value] of searchParams.entries()) {
      if (key.startsWith("openid.")) {
        body.set(key, value);
      }
    }
    body.set("openid.mode", "check_authentication");

    const res = await fetch(steamOpenIdEndpoint, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "shtora-auth",
      },
      body: body.toString(),
    });

    if (!res.ok) return false;
    const text = await res.text();
    const validityLines = text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.startsWith("is_valid:"));
    return validityLines.length === 1 && validityLines[0] === "is_valid:true";
  };

  const fetchPlayerSummary = async (steamId: string): Promise<SteamPlayerSummary | undefined> => {
    if (!options.apiKey) return undefined;
    try {
      const url = `https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/?key=${encodeURIComponent(options.apiKey)}&steamids=${encodeURIComponent(steamId)}`;
      const res = await fetch(url, {
        redirect: "error",
        headers: { Accept: "application/json", "User-Agent": "shtora-auth" },
      });
      if (!res.ok) return undefined;
      const data = (await res.json()) as { response?: { players?: SteamPlayerSummary[] } };
      return data.response?.players?.[0];
    } catch {
      return undefined;
    }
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
        const mode = callbackRequest?.searchParams.get("openid.mode");
        const claimedId = callbackRequest?.searchParams.get("openid.claimed_id");
        const returnedTo = callbackRequest?.searchParams.get("openid.return_to");

        if (mode !== "id_res" || !claimedId) {
          return failure(headers);
        }

        const name = state ? stateCookieName(state) : null;
        if (name) headers = new Headers({ "Cache-Control": "no-store", "Set-Cookie": clearCookie(name) });
        const limited = await rateLimited("steam-callback", request, headers);
        if (limited) return limited;

        if (!callbackRequest || !state || !name || readStateCookie(request, name) !== state) {
          return failure(headers);
        }

        const expectedReturnTo = new URL(options.callbackUrl);
        expectedReturnTo.searchParams.set("state", state);
        // The signed return_to binds Steam's assertion to this browser's state and callback URL.
        // Only trust it when the assertion signs it; see the openid.signed checks below.
        if (returnedTo !== expectedReturnTo.href) return failure(headers);

        const steamIdMatch = /^https:\/\/steamcommunity\.com\/openid\/id\/(\d{17,25})$/.exec(claimedId);
        if (!steamIdMatch || !steamIdMatch[1]) {
          return failure(headers);
        }
        const steamId = steamIdMatch[1];

        // OpenID 2.0 section 10.1: a consumer must only trust the fields the assertion
        // signs. Require the identity fields this flow depends on to be covered, and
        // require the claimed and asserted identifiers to match (section 11.4), so an
        // unsigned substitution cannot ride along with a valid signature.
        const signedFields = callbackRequest.searchParams.get("openid.signed");
        if (!signedFields) return failure(headers);
        const signed = new Set(signedFields.split(",").map((field) => field.trim()).filter((field) => field.length > 0));
        if (!signed.has("claimed_id") || !signed.has("return_to") || !signed.has("response_nonce")) return failure(headers);
        const identity = callbackRequest.searchParams.get("openid.identity");
        if (identity === null || identity !== claimedId) return failure(headers);

        // The nonce timestamp bounds how long a captured assertion stays usable;
        // consuming the single-use transaction below rejects a replay even inside that window.
        const nonce = callbackRequest.searchParams.get("openid.response_nonce");
        const nonceTimeMs = nonce ? steamNonceTimeMs(nonce) : null;
        const nowMs = Date.now();
        if (nonceTimeMs === null || nowMs - nonceTimeMs > ttl * 1000 || nonceTimeMs - nowMs > 60_000) {
          return failure(headers);
        }

        const transaction = await options.transactions.consume({ state, nowMs });
        if (!transaction || transaction.state !== state || transaction.expiresAtMs <= nowMs) {
          return failure(headers);
        }

        // Verify the signed assertion with Steam before resolving the account.
        const isValid = await verifyWithSteam(callbackRequest.searchParams);
        if (!isValid) {
          return failure(headers);
        }

        const player = await fetchPlayerSummary(steamId);
        const profile: SteamProfile = { steamId, player };
        const user = await options.resolveUser({ steamId, profile, request });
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
      const limited = await rateLimited("steam-start", request);
      if (limited) return limited;

      const state = randomBase64Url(32);
      const name = stateCookieName(state);
      if (!name) throw new TypeError("Steam state cannot be used as a cookie selector");
      await options.transactions.create({ state, expiresAtMs: Date.now() + ttl * 1000 });

      const returnTo = new URL(options.callbackUrl);
      returnTo.searchParams.set("state", state);

      const destination = new URL(steamOpenIdEndpoint);
      destination.searchParams.set("openid.ns", "http://specs.openid.net/auth/2.0");
      destination.searchParams.set("openid.mode", "checkid_setup");
      destination.searchParams.set("openid.return_to", returnTo.href);
      destination.searchParams.set("openid.realm", realm);
      destination.searchParams.set("openid.identity", "http://specs.openid.net/auth/2.0/identifier_select");
      destination.searchParams.set("openid.claimed_id", "http://specs.openid.net/auth/2.0/identifier_select");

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
