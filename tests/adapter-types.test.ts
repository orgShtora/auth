import { expect, test } from "bun:test";
import type { D1AuthStores } from "../src/d1.js";
import type { PostgresAuthStores } from "../src/postgres.js";
import type { OidcTransactionStore } from "../src/oidc.js";
import type { OAuth2TransactionStore } from "../src/oauth2.js";
import type { WebAuthnChallengeStore, WebAuthnCredentialStore } from "../src/webauthn.js";

type IsAssignable<Actual, Expected> = Actual extends Expected ? true : false;

export const adapterTypeContracts = [
  true satisfies IsAssignable<D1AuthStores["oidcTransactions"], OidcTransactionStore>,
  true satisfies IsAssignable<D1AuthStores["oauth2Transactions"], OAuth2TransactionStore>,
  true satisfies IsAssignable<D1AuthStores["webauthnChallenges"], WebAuthnChallengeStore>,
  true satisfies IsAssignable<D1AuthStores["webauthnCredentials"], WebAuthnCredentialStore>,
  true satisfies IsAssignable<PostgresAuthStores["oidcTransactions"], OidcTransactionStore>,
  true satisfies IsAssignable<PostgresAuthStores["oauth2Transactions"], OAuth2TransactionStore>,
  true satisfies IsAssignable<PostgresAuthStores["webauthnChallenges"], WebAuthnChallengeStore>,
  true satisfies IsAssignable<PostgresAuthStores["webauthnCredentials"], WebAuthnCredentialStore>,
] as const;

test("keeps protocol store type checks for both database adapters", () => {
  expect(adapterTypeContracts).toHaveLength(8);
});
