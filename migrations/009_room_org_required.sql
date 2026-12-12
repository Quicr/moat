-- Every room belongs to an organization; there is no default org any more.
-- Rooms still without one (created before orgs) move to an org named "legacy",
-- created only if there are such rooms.
INSERT INTO orgs (name)
SELECT 'legacy' WHERE EXISTS (SELECT 1 FROM rooms WHERE org IS NULL)
ON CONFLICT DO NOTHING;
UPDATE rooms SET org = 'legacy' WHERE org IS NULL;
ALTER TABLE rooms ALTER COLUMN org SET NOT NULL;
