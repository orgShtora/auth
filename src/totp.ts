const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Encodes bytes as RFC 4648 Base32 without padding. */
export function base32Encode(bytes: Uint8Array): string {
  let output = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += base32Alphabet[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) output += base32Alphabet[(value << (5 - bits)) & 0x1f];
  return output;
}

/** Decodes Base32 while ignoring padding, spaces, and hyphens; invalid alphabet characters throw. */
export function base32Decode(encoded: string): Uint8Array<ArrayBuffer> {
  const clean = encoded.toUpperCase().replace(/[= -]/g, "");
  if (!/^[A-Z2-7]+$/.test(clean)) throw new TypeError("secret is not valid Base32");
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const character of clean) {
    value = (value << 5) | base32Alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

/** Creates a cryptographically random 256-bit TOTP secret encoded as Base32. */
export function createTotpSecret(): string {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return base32Encode(bytes);
}

/** Compares equal-length strings without an early exit on differing characters. */
export function constantTimeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

async function hotp(secret: Uint8Array<ArrayBuffer>, counter: number, digits: number): Promise<string> {
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setBigUint64(0, BigInt(counter));
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    secret,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, counterBytes));
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return (binary % 10 ** digits).toString().padStart(digits, "0");
}

/** Input for RFC 6238 verification; unsupported digits, invalid timing values, or malformed codes return false. */
export interface TotpVerificationInput {
  secret: string;
  token: string;
  digits: number;
  periodSeconds: number;
  skew: number;
  nowMs: number;
}

/** The RFC 6238 time step an accepted code belonged to; callers use it to reject replay inside the skew window. */
export interface TotpVerification {
  readonly step: number;
}

/** Verifies an RFC 6238 code within the configured time-step drift and reports the matched time step, or null. */
export async function verifyTotp(input: TotpVerificationInput): Promise<TotpVerification | null> {
  if (
    (input.digits !== 6 && input.digits !== 8) ||
    !Number.isSafeInteger(input.periodSeconds) || input.periodSeconds < 1 ||
    !Number.isSafeInteger(input.skew) || input.skew < 0 || input.skew > 10 ||
    !Number.isSafeInteger(input.nowMs) || input.nowMs < 0 ||
    typeof input.token !== "string" || input.token.length !== input.digits || !/^[0-9]+$/.test(input.token)
  ) return null;
  const secret = base32Decode(input.secret);
  const currentStep = Math.floor(input.nowMs / 1000 / input.periodSeconds);
  for (let drift = -input.skew; drift <= input.skew; drift += 1) {
    const step = currentStep + drift;
    if (step < 0) continue;
    const expected = await hotp(secret, step, input.digits);
    if (constantTimeEqual(input.token, expected)) return { step };
  }
  return null;
}

/** Formats authenticator settings as an `otpauth://` URI. */
export function createOtpauthUri(input: {
  issuer: string;
  accountLabel: string;
  secret: string;
  digits: number;
  periodSeconds: number;
}): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.accountLabel)}`;
  const params = new URLSearchParams({
    secret: input.secret,
    issuer: input.issuer,
    algorithm: "SHA1",
    digits: String(input.digits),
    period: String(input.periodSeconds),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/** Creates 1–100 random one-time recovery codes; persist only their hashes and consume them atomically. */
export function createRecoveryCodes(count: number): string[] {
  if (!Number.isSafeInteger(count) || count < 1 || count > 100) {
    throw new RangeError("count must be an integer between 1 and 100");
  }
  const codes: string[] = [];
  for (let index = 0; index < count; index += 1) {
    const bytes = new Uint8Array(7);
    globalThis.crypto.getRandomValues(bytes);
    const raw = base32Encode(bytes).slice(0, 10);
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}

/** Normalizes user-typed recovery codes before hashing or comparison. */
export function normalizeRecoveryCode(value: string): string {
  return value.toUpperCase().replace(/[ -]/g, "");
}
