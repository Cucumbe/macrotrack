-- Additive MacroTrack passkey recovery migration.
-- Stores public WebAuthn credential data, short-lived challenges/tickets,
-- and R2 pointers to client-encrypted recovery packages. No passwords,
-- passkey private keys, PRF output, workspace keys, or device tokens are stored.

CREATE TABLE IF NOT EXISTS mt_passkey_recovery_credentials (
  credential_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  profile_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  user_handle TEXT NOT NULL,
  public_key_x TEXT NOT NULL,
  public_key_y TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT,
  package_device_id TEXT,
  package_iv TEXT,
  package_size INTEGER,
  package_updated_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS mt_passkey_recovery_credentials_device_idx
  ON mt_passkey_recovery_credentials (workspace_id, profile_id, device_id, revoked_at);

CREATE TABLE IF NOT EXISTS mt_passkey_recovery_challenges (
  challenge_hash TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'recover')),
  workspace_id TEXT,
  profile_id TEXT,
  device_id TEXT,
  user_handle TEXT,
  credential_id TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  ticket_hash TEXT,
  ticket_expires_at TEXT,
  ticket_used_at TEXT,
  completed_at TEXT,
  new_device_id TEXT,
  new_token_hash TEXT
);
CREATE INDEX IF NOT EXISTS mt_passkey_recovery_challenges_expiry_idx
  ON mt_passkey_recovery_challenges (expires_at, used_at);
CREATE INDEX IF NOT EXISTS mt_passkey_recovery_challenges_ticket_idx
  ON mt_passkey_recovery_challenges (ticket_hash, ticket_expires_at);
