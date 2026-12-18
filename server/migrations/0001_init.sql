-- EXAT OS schema v1
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  phone TEXT,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
  member_id INTEGER,
  status TEXT NOT NULL CHECK (status IN ('invited','active','disabled')),
  pw_hash TEXT,
  pw_salt TEXT,
  mfa_method TEXT NOT NULL DEFAULT 'email' CHECK (mfa_method IN ('email','totp','sms','whatsapp')),
  totp_secret TEXT,
  totp_last INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  pw_changed_at INTEGER,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  idle_ms INTEGER NOT NULL,
  ip TEXT,
  ua TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS challenges (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  code_hash TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  sends INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER NOT NULL,
  meta TEXT,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS challenges_user ON challenges(user_id, kind);
CREATE TABLE IF NOT EXISTS trusted_devices (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  ua TEXT
);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,
  detail TEXT,
  ip TEXT
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS records (
  coll TEXT NOT NULL,
  id TEXT NOT NULL,
  data TEXT,
  ver INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT,
  PRIMARY KEY (coll, id)
);
CREATE INDEX IF NOT EXISTS records_ver ON records(ver);
CREATE TABLE IF NOT EXISTS blobs (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_by TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta(key,value) VALUES ('ver','0');
INSERT OR IGNORE INTO meta(key,value) VALUES ('settings','{"requireMfa":true,"sessionHours":12,"rememberDays":14,"trustDays":30}');
