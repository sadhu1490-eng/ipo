CREATE TABLE IF NOT EXISTS app_users (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('ADMIN','TRANSACTION_USER')),
  is_frozen BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS app_data (
  id BIGINT NOT NULL,
  resource TEXT NOT NULL CHECK (resource IN ('records','smallProfits','internalRecords','lenders','borrowers','transactionLogs','deletedLogs')),
  assigned_user_id BIGINT REFERENCES app_users(id) ON DELETE SET NULL,
  data JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(resource,id)
);
CREATE INDEX IF NOT EXISTS app_data_resource_idx ON app_data(resource);
CREATE INDEX IF NOT EXISTS app_data_assigned_user_idx ON app_data(assigned_user_id);
