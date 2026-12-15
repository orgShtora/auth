import type { AuthRequestRateLimiter } from "./types.js";

export type ProtocolOperation = "start" | "callback" | "cleanup";

export interface ProtocolObserver {
  onError?: (input: { operation: ProtocolOperation; error: unknown }) => void | Promise<void>;
}

/** Builds the __Host- state cookie shared by the protocol handlers. */
export function stateCookie(name: string, state: string, maxAge: number): string {
  return `${name}=${state}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Lax`;
}

export function clearStateCookie(name: string): string {
  return `${name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}

/** Returns the state cookie name for a valid state value, or null when the state cannot be a cookie selector. */
export function stateCookieName(prefix: string, state: string): string | null {
  return /^[A-Za-z0-9_-]{1,128}$/.test(state) ? `${prefix}${state}` : null;
}

/** Returns the single state-cookie value, or null when the cookie name appears twice. */
export function readStateCookie(request: Request, name: string): string | null {
  let found: string | null = null;
  for (const value of (request.headers.get("cookie") ?? "").split(";")) {
    const pair = value.trim();
    const equals = pair.indexOf("=");
    if (equals < 0 || pair.slice(0, equals) !== name) continue;
    if (found !== null) return null;
    found = pair.slice(equals + 1);
  }
  return found;
}

/** True when the request Host authority matches the registered callback authority. An absent Host passes. */
export function callbackHostMatches(request: Request, callbackUrl: URL): boolean {
  const host = request.headers.get("host");
  if (!host) return true;
  try {
    const authority = new URL(`https://${host}`);
    return authority.host === callbackUrl.host && !authority.username && !authority.password &&
      authority.pathname === "/" && !authority.search && !authority.hash;
  } catch {
    return false;
  }
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** URL-safe Base64 of cryptographically random bytes. */
export function randomBase64Url(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

/** URL-safe Base64 SHA-256 digest, as required by PKCE S256. */
export async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return bytesToBase64Url(new Uint8Array(digest));
}

/** Shared plain-text failure response for protocol callbacks. */
export function protocolFailure(headers?: HeadersInit, status = 400): Response {
  return new Response("Sign-in failed", {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "text/plain; charset=utf-8",
      ...Object.fromEntries(new Headers(headers)),
    },
  });
}

/** Observer invocation that never affects the handler result. */
export async function protocolReport(
  observer: ProtocolObserver,
  operation: ProtocolOperation,
  error: unknown,
): Promise<void> {
  try {
    await observer.onError?.({ operation, error });
  } catch {
    /* observer failures do not affect the response */
  }
}

const defaultRetryAfterSeconds = 60;

/** Applies the request rate limiter; returns a 429 or 503 Response, or null when allowed. */
export async function protocolRateLimited(input: {
  action: Parameters<AuthRequestRateLimiter["check"]>[0]["action"];
  operation: "start" | "callback";
  request: Request;
  headers?: Headers;
  resolveClientIp: (request: Request) => string | null | Promise<string | null>;
  rateLimiter: AuthRequestRateLimiter;
  observer: ProtocolObserver;
}): Promise<Response | null> {
  try {
    const ip = await input.resolveClientIp(input.request);
    const decision = ip
      ? await input.rateLimiter.check({ action: input.action, ip })
      : { allowed: false, retryAfterSeconds: defaultRetryAfterSeconds };
    if (decision.allowed) return null;
    const seconds = Number.isSafeInteger(decision.retryAfterSeconds) && decision.retryAfterSeconds! > 0
      ? decision.retryAfterSeconds!
      : defaultRetryAfterSeconds;
    const responseHeaders = new Headers(input.headers);
    responseHeaders.set("Retry-After", String(seconds));
    return protocolFailure(responseHeaders, 429);
  } catch (error) {
    await protocolReport(input.observer, input.operation, error);
    return protocolFailure(input.headers, 503);
  }
}
