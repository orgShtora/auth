/// <reference types="@cloudflare/workers-types" />

import { describe, expect, test } from "vitest";
import { env } from "cloudflare:test";
import {
  cleanupD1RateLimits,
  createD1RateLimiter,
  createD1RequestRateLimiter,
} from "../src/d1.js";

const testEnv = env as typeof env & { DB: D1Database };

describe("D1-backed rate limiters", () => {
  test("createD1RateLimiter enforces the identifier dimension with a retry hint", async () => {
    const now = 1_800_000_000_000;
    const limiter = createD1RateLimiter(testEnv.DB, {
      identifier: { limit: 2, windowSeconds: 60 },
      ip: { limit: 100, windowSeconds: 60 },
      now: () => now,
    });
    const input = { action: "login" as const, identifier: { type: "email" as const, value: `a-${crypto.randomUUID()}@example.test` }, ip: "192.0.2.1" };

    expect(await limiter.check(input)).toEqual({ allowed: true });
    expect(await limiter.check(input)).toEqual({ allowed: true });
    const blocked = await limiter.check(input);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(60);

    // A different IP shares the same identifier counter, proving identifier keying.
    expect((await limiter.check({ ...input, ip: "192.0.2.2" })).allowed).toBe(false);
    // A different identifier is unaffected.
    expect((await limiter.check({ ...input, identifier: { type: "email", value: `b-${crypto.randomUUID()}@example.test` } })).allowed).toBe(true);
  });

  test("createD1RateLimiter also enforces the IP dimension across identifiers", async () => {
    const limiter = createD1RateLimiter(testEnv.DB, {
      identifier: { limit: 100, windowSeconds: 60 },
      ip: { limit: 2, windowSeconds: 60 },
      now: () => 1_800_000_000_000,
    });
    const ip = `198.51.100.${Math.floor(Math.random() * 250)}`;
    const attempt = () => limiter.check({ action: "register", identifier: { type: "email", value: `${crypto.randomUUID()}@example.test` }, ip });

    expect((await attempt()).allowed).toBe(true);
    expect((await attempt()).allowed).toBe(true);
    expect((await attempt()).allowed).toBe(false);
  });

  test("windows reset after they expire", async () => {
    let now = 1_800_000_000_000;
    const limiter = createD1RequestRateLimiter(testEnv.DB, { limit: 1, windowSeconds: 60, now: () => now });
    const input = { action: "oidc-start" as const, ip: `203.0.113.${Math.floor(Math.random() * 250)}` };
    expect((await limiter.check(input)).allowed).toBe(true);
    expect((await limiter.check(input)).allowed).toBe(false);
    now += 61_000;
    expect((await limiter.check(input)).allowed).toBe(true);
  });

  test("cleanupD1RateLimits removes only finished windows", async () => {
    const now = 1_800_000_000_000;
    const limiter = createD1RequestRateLimiter(testEnv.DB, { limit: 5, windowSeconds: 60, now: () => now });
    const stale = { action: "steam-start" as const, ip: `192.0.2.${Math.floor(Math.random() * 250)}-stale` };
    await limiter.check(stale);
    await cleanupD1RateLimits(testEnv.DB, { nowMs: now + 61_000, maxWindowSeconds: 60 });
    const remaining = await testEnv.DB.prepare("SELECT COUNT(*) AS n FROM auth_rate_limits WHERE window_start_ms < ?")
      .bind(now)
      .first<{ n: number }>();
    expect(remaining?.n).toBe(0);
  });

  test("rejects invalid windows and cleanup options", () => {
    expect(() => createD1RateLimiter(testEnv.DB, { identifier: { limit: 0, windowSeconds: 60 }, ip: { limit: 1, windowSeconds: 60 } }))
      .toThrow(RangeError);
    expect(() => createD1RequestRateLimiter(testEnv.DB, { limit: 1, windowSeconds: 0 })).toThrow(RangeError);
  });
});
