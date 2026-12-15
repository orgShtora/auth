import { createAuth, type AuthRequestRateLimiter } from "@shtora/auth";
import { createD1Stores } from "@shtora/auth/d1";
import { createOidc } from "@shtora/auth/oidc";
import { createOAuth2 } from "@shtora/auth/oauth2";
import { createPostgresStores, type PostgresConnection } from "@shtora/auth/postgres";
import { createSteamAuth } from "@shtora/auth/steam";
import { verifyTotp } from "@shtora/auth/totp";
import { createWebAuthn } from "@shtora/auth/webauthn";
import type { Client } from "pg";

declare const database: D1Database;
declare const client: Client;
declare const requestRateLimiter: AuthRequestRateLimiter;
const d1Stores = createD1Stores(database);
const postgresConnection: PostgresConnection = client;
const postgresStores = createPostgresStores(postgresConnection);

void createAuth;
void createOidc;
void createOAuth2;
void createSteamAuth;
void createWebAuthn;
void d1Stores.sessions;
void d1Stores.steamTransactions;
void postgresStores;
void requestRateLimiter;
void verifyTotp;
