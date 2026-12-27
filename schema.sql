CREATE TABLE IF NOT EXISTS users (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT NOT NULL,
  email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash   TEXT NOT NULL,
  role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reset_hash      TEXT,
  reset_expires   INTEGER,
  session_version INTEGER NOT NULL DEFAULT 0  -- bumped on reset to end old sessions
);
