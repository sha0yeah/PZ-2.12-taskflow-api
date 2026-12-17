CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expiry ON sessions(expires_at);

ALTER TABLE projects
ADD COLUMN owner_id TEXT REFERENCES users(id);

ALTER TABLE tasks
ADD COLUMN owner_id TEXT REFERENCES users(id);

CREATE INDEX idx_projects_owner ON projects(owner_id);
CREATE INDEX idx_tasks_owner ON tasks(owner_id);-- Migration number: 0002 	 2026-12-17T09:26:22.374Z
