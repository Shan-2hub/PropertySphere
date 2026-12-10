CREATE SCHEMA IF NOT EXISTS propertiesphere;
CREATE TABLE IF NOT EXISTS propertiesphere.users (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS propertiesphere.sessions (
  token_hash TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES propertiesphere.users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON propertiesphere.sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON propertiesphere.sessions(expires_at);
CREATE TABLE IF NOT EXISTS propertiesphere.records (
  user_id UUID NOT NULL REFERENCES propertiesphere.users(id) ON DELETE CASCADE,
  resource TEXT NOT NULL CHECK (resource IN ('properties','tenants','brokers','applications','leases','payments','maintenance','inquiries','documents','activities')),
  record_id TEXT NOT NULL,
  data JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(user_id, resource, record_id)
);
CREATE INDEX IF NOT EXISTS records_user_resource_idx ON propertiesphere.records(user_id,resource);
