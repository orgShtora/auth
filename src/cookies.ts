const tokenPattern = /^[a-f0-9]{64}$/;

/** Returns a valid 256-bit lowercase-hex Bearer token, or null for unsupported or malformed headers. */
export function readBearerToken(authHeader: string | null): string | null {
  if (!authHeader || authHeader.length > 1024) return null;
  const separator = authHeader.indexOf(" ");
  if (separator === -1) return null;
  const scheme = authHeader.slice(0, separator).trim();
  if (scheme.toLowerCase() !== "bearer") return null;
  const token = authHeader.slice(separator + 1).trim();
  if (!tokenPattern.test(token)) return null;
  return token;
}

/** A parsed session credential and the transport that supplied it. */
export interface RequestTokenResult {
  readonly token: string | null;
  readonly transport: "cookie" | "bearer" | null;
}

/** Prefer a valid Bearer token when enabled, then fall back to the configured session cookie. */
export function extractSessionToken(
  request: Request,
  cookieName: string,
  allowBearer = true,
): RequestTokenResult {
  if (allowBearer) {
    const bearer = readBearerToken(request.headers.get("authorization"));
    if (bearer) return { token: bearer, transport: "bearer" };
  }
  const cookie = readSessionToken(request.headers.get("cookie"), cookieName);
  if (cookie) return { token: cookie, transport: "cookie" };
  return { token: null, transport: null };
}

/** Returns one valid session-cookie token; duplicates, malformed values, and oversized headers are rejected. */
export function readSessionToken(cookieHeader: string | null, cookieName: string): string | null {
  if (!cookieHeader || cookieHeader.length > 16_384) return null;

  let token: string | null = null;
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0 || part.slice(0, separator).trim() !== cookieName) continue;
    if (token !== null) return null;

    const value = part.slice(separator + 1).trim();
    if (!tokenPattern.test(value)) return null;
    token = value;
  }

  return token;
}

export function sessionCookie(token: string, cookieName: string, ttlSeconds: number, now: number): string {
  const expires = new Date(now + ttlSeconds * 1000).toUTCString();
  return `${cookieName}=${token}; Max-Age=${ttlSeconds}; Expires=${expires}; Path=/; HttpOnly; Secure; SameSite=Lax`;
}

export function clearedSessionCookie(cookieName: string): string {
  return `${cookieName}=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; HttpOnly; Secure; SameSite=Lax`;
}
