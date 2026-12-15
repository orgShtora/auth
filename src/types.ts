export interface AuthUser {
  readonly id: string;
  readonly email?: string;
  readonly username?: string;
}

export type AuthIdentifier =
  | { readonly type: "email"; readonly value: string }
  | { readonly type: "username"; readonly value: string };

/** Safe lifecycle signals for server-side monitoring; identity values and secrets are intentionally omitted. */
export type AuthEvent =
  | {
      readonly type: "registration";
      readonly outcome: "created" | "duplicate" | "policy_blocked" | "blocked";
      readonly identifierType: AuthIdentifier["type"];
      readonly atMs: number;
    }
  | {
      readonly type: "login";
      readonly outcome: "succeeded" | "rejected" | "mfa_required";
      readonly identifierType: AuthIdentifier["type"];
      readonly atMs: number;
    };

export type RegistrationIdentityMode = "email" | "username" | "both" | "either";
export type LoginIdentityMode = "email" | "username" | "either";

export interface PasswordPolicy {
  minLength?: number;
  maxLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireSpecial?: boolean;
}

export interface UserStore<User extends AuthUser = AuthUser> {
  findByIdentifier(identifier: AuthIdentifier): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;
  findById(id: string): Promise<User | null>;
  /** Enforce canonical email/username uniqueness atomically; hash the password before persistence. */
  create(input: {
    email?: string;
    username?: string;
    password: string;
  }): Promise<{ created: true; user: User } | { created: false }>;
}

export interface CredentialVerifier<User extends AuthUser = AuthUser> {
  verify(input: {
    identifier: AuthIdentifier;
    password: string;
    user: User | null;
  }): Promise<boolean>;
  /**
   * Report the generation of the user's stored credential, such as its password hash version.
   * When implemented, login re-checks it after verification so a session issued against a
   * pre-reset credential cannot survive a concurrent password reset. Transient state only;
   * it is never persisted by this package.
   */
  credentialGeneration?(user: User): PromiseLike<unknown> | unknown;
}

export type AuthActionTokenPurpose = "email-verification" | "password-reset" | "magic-link" | "totp-challenge";

export interface AuthActionTokenStore extends ExpiredRecordStore {
  /** Atomically replace any existing token for this user and purpose. */
  create(input: { purpose: AuthActionTokenPurpose; userId: string; tokenHash: string; expiresAtMs: number }): Promise<void>;
  /** Consume only an unexpired matching token, atomically; never return its stored hash. */
  consume(input: { purpose: AuthActionTokenPurpose; tokenHash: string; nowMs: number }): Promise<{ userId: string } | null>;
}

export interface AuthActionTokenDelivery {
  /** Enqueue delivery promptly; callers must not log the bearer token. */
  send(input: { email: string; token: string; expiresAtMs: number }): Promise<void>;
  tokenTtlSeconds?: number;
}

export interface EmailVerificationOptions<User extends AuthUser = AuthUser> extends AuthActionTokenDelivery {
  tokens: AuthActionTokenStore;
  isVerified(user: User): boolean;
  markVerified(userId: string): Promise<void>;
}

export interface PasswordResetOptions extends AuthActionTokenDelivery {
  tokens: AuthActionTokenStore;
  /** Update the application's password hash; this package never hashes or stores passwords. */
  setPassword(input: { userId: string; password: string }): Promise<void>;
}

/** `id` is random/non-secret; `tokenHash` is the cookie-token digest. Timestamps are Unix milliseconds. `createdAtMs` is immutable across token rotation. */
export interface StoredSession {
  readonly id: string;
  readonly tokenHash: string;
  readonly userId: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  /** Latest token issue time; absent means the initial token was issued at `createdAtMs`. */
  readonly tokenIssuedAtMs?: number;
}

/** secret is Base32 (RFC 4648); recoveryCodeHashes are SHA-256 hex digests of the raw codes. `lastAcceptedStep` is the newest RFC 6238 time step already granted a session, and is null until one is. */
export interface TotpRecord {
  readonly secret: string;
  readonly confirmed: boolean;
  readonly recoveryCodeHashes: readonly string[];
  readonly lastAcceptedStep?: number | null;
}

/** Stores must apply consumeRecoveryCode and consumeAcceptedStep atomically so each code and each time step is usable once. */
export interface TotpStore {
  get(userId: string): Promise<TotpRecord | null>;
  set(userId: string, record: TotpRecord): Promise<void>;
  delete(userId: string): Promise<void>;
  /** Atomically remove one recovery code hash and report whether it existed. */
  consumeRecoveryCode(userId: string, codeHash: string): Promise<boolean>;
  /**
   * Accept `step` only when it is newer than the stored `lastAcceptedStep`, and record it atomically.
   * Returns false for a missing, unconfirmed, stale, or concurrently consumed step.
   */
  consumeAcceptedStep(userId: string, step: number): Promise<boolean>;
}

export interface TotpOptions {
  store: TotpStore;
  /** One-time token store for login challenges; reuse the application's action-token store. */
  challengeTokens: AuthActionTokenStore;
  /** Label shown in authenticator apps, e.g. the product name. */
  issuer: string;
  /** One-time code length. */
  digits?: 6 | 8;
  /** Positive safe integer; defaults to 30 seconds. */
  periodSeconds?: number;
  /** Allowed time-step drift on each side of the current step, from 0 to 10. */
  skew?: number;
  /** Number of one-time recovery codes, from 1 to 100. */
  recoveryCodeCount?: number;
  /** When set, /totp/enroll, /totp/confirm, and /totp/disable require a session created within this many seconds (see isSessionFresh). Disabled by default. */
  requireFreshSessionSeconds?: number;
}

export interface MagicLinkOptions {
  tokens: AuthActionTokenStore;
  delivery: AuthActionTokenDelivery;
}

export interface AuthOptions<User extends AuthUser = AuthUser> {
  users: UserStore<User>;
  credentials: CredentialVerifier<User>;
  sessions: SessionStore;
  identity?: {
    registration?: RegistrationIdentityMode;
    login?: LoginIdentityMode;
  };
  passwordPolicy?: PasswordPolicy;
  emailPolicy?: AccessPolicy;
  resolveClientIp?: (request: Request) => string | null | Promise<string | null>;
  ipPolicy?: AccessPolicy;
  rateLimiter?: AuthRateLimiter;
  emailVerification?: EmailVerificationOptions<User>;
  passwordReset?: PasswordResetOptions;
  allowedHosts?: readonly string[];
  onError?: (event: { operation: string; error: unknown }) => void | Promise<void>;
  /** Observe registration and password-login outcomes without receiving credentials or raw identifiers. */
  onAuthEvent?: (event: AuthEvent) => void | Promise<void>;
  requireOrigin?: boolean;
  /** Require a same-origin Origin header even for valid Bearer-authenticated requests. Defaults to false. */
  requireOriginForBearer?: boolean;
  /** Extra routes handled after the built-in ones; keyed by `METHOD /route` relative to basePath. */
  extraRoutes?: Record<string, (request: Request) => Promise<Response>>;
  basePath?: string;
  cookieName?: string;
  sessionTtlSeconds?: number;
  totp?: TotpOptions;
  magicLink?: MagicLinkOptions;
  /** Sliding inactivity window; requires sessions.refreshExpiry. Absolute lifetime stays sessionTtlSeconds. */
  sessionIdleSeconds?: number;
  /** Rotate tokens only on the session GET route; helper calls and other routes do not return replacements. */
  sessionRotationSeconds?: number;
  /** Return true to reject the password as compromised; runs on registration and password-reset confirmation. */
  passwordBlocklist?: (input: { password: string; request: Request }) => Promise<boolean>;
  /** Support Bearer token authentication via Authorization: Bearer <token>. Defaults to true. */
  allowBearer?: boolean;
  /** Include `sessionToken` in direct JSON session responses; redirect wrappers discard that body. Defaults to false. */
  exposeSessionToken?: boolean;
  maxRequestBytes?: number;
}

export interface ExpiredRecordStore {
  /** Delete at most `limit` expired records; call periodically from a scheduled task. */
  deleteExpired(input: { nowMs: number; limit: number }): Promise<void>;
}

export interface SessionStore extends ExpiredRecordStore {
  create(session: StoredSession): Promise<void>;
  findByTokenHash(tokenHash: string): Promise<StoredSession | null>;
  deleteByTokenHash(tokenHash: string): Promise<void>;
  /** Sessions for the user, newest first (createdAtMs descending, then id descending). */
  listByUserId(userId: string): Promise<readonly StoredSession[]>;
  deleteByIdForUser(id: string, userId: string): Promise<void>;
  deleteByUserId(userId: string): Promise<void>;
  /** Atomically replace the matching unexpired session. `replacement` preserves `createdAtMs` and sets `tokenIssuedAtMs` to `nowMs`; return false if another operation consumed or removed the old token. */
  rotate?(input: { currentTokenHash: string; replacement: StoredSession; nowMs: number }): Promise<boolean>;
  /** Required for sessionIdleSeconds; persist max(current expiry, requested expiry), never an earlier expiry. */
  refreshExpiry?(input: { tokenHash: string; expiresAtMs: number }): Promise<void>;
}

export type AuthRateLimitAction =
  | "register"
  | "login"
  | "email-verification"
  | "password-reset"
  | "magic-link"
  | "totp";

/** Rate limiter for the core registration, login, verification, reset, and TOTP routes. */
export interface AuthRateLimiter {
  check(input: {
    action: AuthRateLimitAction;
    identifier: AuthIdentifier;
    ip: string;
  }): Promise<{
    allowed: boolean;
    retryAfterSeconds?: number;
  }>;
}


export type AuthRequestRateLimitAction =
  | "oidc-start"
  | "oidc-callback"
  | "oauth2-start"
  | "oauth2-callback"
  | "steam-start"
  | "steam-callback"
  | "webauthn-registration-options"
  | "webauthn-registration-verify"
  | "webauthn-authentication-options"
  | "webauthn-authentication-verify";

/** Rate limiter shared by the OIDC, OAuth2, Steam, and WebAuthn request handlers. */
export interface AuthRequestRateLimiter {
  check(input: {
    action: AuthRequestRateLimitAction;
    ip: string;
  }): Promise<{
    allowed: boolean;
    retryAfterSeconds?: number;
  }>;
}

export interface AccessPolicy {
  allow(input: { value: string; request: Request }): Promise<boolean>;
}


export type AuthenticatedUser = AuthUser;
export interface AuthenticatedSession {
  readonly user: AuthenticatedUser;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export interface AuthApi {
  handle(request: Request): Promise<Response>;
  /** Delete a bounded batch of expired sessions and action tokens from each configured store. */
  cleanupExpired(): Promise<void>;
  /** Rejects if a backing adapter fails; unexpected errors are observed before being rethrown. */
  getSession(request: Request): Promise<AuthenticatedUser | null>;
  /** Returns the authenticated user and session timestamps for recent-authentication checks. */
  getSessionDetails(request: Request): Promise<AuthenticatedSession | null>;
  /** Use only after an external identity protocol has been verified; creates a server-side session. */
  createSessionResponse(request: Request, userId: string): Promise<Response>;
}
