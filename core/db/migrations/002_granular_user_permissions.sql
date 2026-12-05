-- Granular per-user permission overrides, tenant role policies, and scoped API keys
-- Idempotent DDL statements safe for re-execution.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS allow_permissions JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS deny_permissions JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE api_keys
  ADD COLUMN IF NOT EXISTS permissions JSONB;

CREATE TABLE IF NOT EXISTS tenant_role_policies (
  tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_by TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, role)
);
