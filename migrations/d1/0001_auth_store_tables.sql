CREATE TABLE IF NOT EXISTS auth_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  token_issued_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS auth_sessions_user_created_idx
  ON auth_sessions (user_id, created_at_ms DESC);
CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx
  ON auth_sessions (expires_at_ms);

CREATE TABLE IF NOT EXISTS auth_action_tokens (
  token_hash TEXT PRIMARY KEY NOT NULL,
  purpose TEXT NOT NULL,
  user_id TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  UNIQUE (purpose, user_id)
);

CREATE INDEX IF NOT EXISTS auth_action_tokens_expiry_idx
  ON auth_action_tokens (expires_at_ms);

CREATE TABLE IF NOT EXISTS auth_totp_records (
  user_id TEXT PRIMARY KEY NOT NULL,
  secret TEXT NOT NULL,
  confirmed INTEGER NOT NULL CHECK (confirmed IN (0, 1)),
  recovery_code_hashes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(recovery_code_hashes_json) AND json_type(recovery_code_hashes_json) = 'array'),
  last_accepted_step INTEGER CHECK (last_accepted_step IS NULL OR last_accepted_step >= 0)
);

CREATE TABLE IF NOT EXISTS auth_oidc_transactions (
  state TEXT PRIMARY KEY NOT NULL,
  code_verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_oidc_transactions_expiry_idx
  ON auth_oidc_transactions (expires_at_ms);

CREATE TABLE IF NOT EXISTS auth_oauth2_transactions (
  state TEXT PRIMARY KEY NOT NULL,
  code_verifier TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_oauth2_transactions_expiry_idx
  ON auth_oauth2_transactions (expires_at_ms);

CREATE TABLE IF NOT EXISTS auth_webauthn_challenges (
  id TEXT PRIMARY KEY NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('registration', 'authentication')),
  user_id TEXT,
  value TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_webauthn_challenges_expiry_idx
  ON auth_webauthn_challenges (expires_at_ms);

CREATE TABLE IF NOT EXISTS auth_webauthn_credentials (
  credential_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL CHECK (counter >= 0),
  transports_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(transports_json) AND json_type(transports_json) = 'array')
);

CREATE INDEX IF NOT EXISTS auth_webauthn_credentials_user_idx
  ON auth_webauthn_credentials (user_id);

CREATE TABLE IF NOT EXISTS auth_steam_transactions (
  state TEXT PRIMARY KEY NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_steam_transactions_expiry_idx
  ON auth_steam_transactions (expires_at_ms);
