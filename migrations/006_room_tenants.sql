-- Rooms belong to a tenant: one relay deployment, with its own token profile
-- and audience (configured in MOAT_TENANTS). NULL means the default tenant,
-- which is where every room created before tenants existed stays.
ALTER TABLE rooms ADD COLUMN tenant TEXT;

-- Names and namespace prefixes are unique within a tenant, not across them.
ALTER TABLE rooms DROP CONSTRAINT IF EXISTS rooms_name_key;
ALTER TABLE rooms DROP CONSTRAINT IF EXISTS rooms_namespace_prefix_key;
CREATE UNIQUE INDEX rooms_tenant_name_key ON rooms (COALESCE(tenant, ''), name);
CREATE UNIQUE INDEX rooms_tenant_namespace_prefix_key ON rooms (COALESCE(tenant, ''), namespace_prefix);
CREATE INDEX idx_rooms_tenant ON rooms (tenant);
