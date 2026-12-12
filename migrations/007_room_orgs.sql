-- Rooms are grouped by organization, not by relay: any org's rooms can be used
-- on any relay, and the client names the relay when it asks for a token.
-- 006 called the grouping "tenant"; it becomes `org`, backed by an orgs table
-- so an org can exist (and be listed) before it has rooms. NULL is the default
-- org, where every room created before orgs existed stays.
CREATE TABLE orgs (
    name TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO orgs (name)
SELECT DISTINCT tenant FROM rooms WHERE tenant IS NOT NULL
ON CONFLICT DO NOTHING;

ALTER TABLE rooms RENAME COLUMN tenant TO org;
ALTER TABLE rooms ADD CONSTRAINT rooms_org_fkey FOREIGN KEY (org) REFERENCES orgs (name);
ALTER INDEX rooms_tenant_name_key RENAME TO rooms_org_name_key;
ALTER INDEX rooms_tenant_namespace_prefix_key RENAME TO rooms_org_namespace_prefix_key;
ALTER INDEX idx_rooms_tenant RENAME TO idx_rooms_org;
