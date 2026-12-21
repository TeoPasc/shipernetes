CREATE TABLE users(
  id TEXT PRIMARY KEY,
  subject TEXT UNIQUE NOT NULL,
  email TEXT,
  display_name TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE role_bindings(
  id INTEGER PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('viewer','responder','security_analyst','admin')),
  cluster TEXT NOT NULL DEFAULT '*',
  namespace TEXT NOT NULL DEFAULT '*',
  environment TEXT NOT NULL DEFAULT '*'
);
CREATE TABLE sessions(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE integrations(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  config_json TEXT NOT NULL,
  secret_ref TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE integration_status(
  integration_id TEXT PRIMARY KEY REFERENCES integrations(id),
  state TEXT NOT NULL,
  message TEXT,
  last_ok_at TEXT,
  last_checked_at TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE audit_log(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  outcome TEXT NOT NULL,
  detail_json TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
