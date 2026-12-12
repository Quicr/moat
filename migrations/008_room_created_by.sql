-- Who created each room, so moat can cap how many rooms one user creates.
-- Rooms created before this have no creator and do not count against anyone.
ALTER TABLE rooms ADD COLUMN created_by UUID REFERENCES users (id) ON DELETE SET NULL;
CREATE INDEX idx_rooms_created_by ON rooms (created_by);
