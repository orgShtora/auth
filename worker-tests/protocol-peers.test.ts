import { calculatePKCECodeChallenge, randomNonce, randomPKCECodeVerifier, randomState } from "openid-client";
import { describe, expect, test } from "vitest";
import { createOidc, type OidcTransactionStore } from "../src/oidc.js";
import { createWebAuthn, type WebAuthnChallengeStore, type WebAuthnCredentialStore } from "../src/webauthn.js";

describe("optional protocol peers in workerd", () => {
  test("openid-client generates OIDC state and PKCE values", async () => {
    const state = randomState();
    const nonce = randomNonce();
    const verifier = randomPKCECodeVerifier();
    const challenge = await calculatePKCECodeChallenge(verifier);

    expect(state).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(nonce).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(verifier.length).toBeGreaterThan(0);
    expect(challenge.length).toBeGreaterThan(0);
  });

  test("constructs the OIDC handler without contacting an issuer", async () => {
    const transactions: OidcTransactionStore = {
      async create() {},
      async consume() { return null; },
      async deleteExpired() {},
    };
    const handler = createOidc({
      issuer: "https://issuer.example.test",
      clientId: "workerd-test-client",
      callbackUrl: "https://auth.example.test/callback",
      successPath: "/account",
      transactions,
      async resolveUser() { return null; },
      auth: { async createSessionResponse() { return new Response(null, { status: 200 }); } },
      resolveClientIp() { return "192.0.2.1"; },
      rateLimiter: { async check() { return { allowed: true }; } },
    });

    expect(typeof handler).toBe("function");
    await handler.cleanupExpired();
  });

  test("generates WebAuthn authentication options using the optional server peer", async () => {
    let storedChallenge: Parameters<WebAuthnChallengeStore["create"]>[0] | undefined;
    const challenges: WebAuthnChallengeStore = {
      async create(input) { storedChallenge = input; },
      async consume() { return null; },
      async deleteExpired() {},
    };
    const credentials: WebAuthnCredentialStore = {
      async listByUserId() { return []; },
      async findById() { return null; },
      async create() { return true; },
      async updateCounter() { return true; },
    };
    const handler = createWebAuthn({
      expectedOrigin: "https://auth.example.test",
      rpID: "auth.example.test",
      rpName: "Auth test",
      challenges,
      credentials,
      async resolveRegistrationUser() { return null; },
      auth: { async createSessionResponse() { return new Response(null, { status: 200 }); } },
      resolveClientIp() { return "192.0.2.1"; },
      rateLimiter: { async check() { return { allowed: true }; } },
    });
    const response = await handler.handle(new Request(
      "https://auth.example.test/webauthn/authentication/options",
      { method: "POST", headers: { Origin: "https://auth.example.test" } },
    ));

    expect(response.status).toBe(200);
    const body = await response.json() as {
      transactionId: string;
      options: { challenge: string; rpId: string };
    };
    expect(body.options.rpId).toBe("auth.example.test");
    expect(body.options.challenge.length).toBeGreaterThan(0);
    expect(storedChallenge).toMatchObject({
      id: body.transactionId,
      purpose: "authentication",
      value: body.options.challenge,
    });
  });
});
