-- Extra namespace scopes for a room. A room with no rows here is authorized
-- for its namespace_prefix only (publish + subscribe); a room with rows is
-- authorized for exactly these prefixes, each limited to its access.
CREATE TYPE scope_access AS ENUM ('pubsub', 'publish', 'subscribe');

CREATE TABLE room_scopes (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    namespace_prefix TEXT NOT NULL,
    access scope_access NOT NULL DEFAULT 'pubsub',
    position INT NOT NULL,
    UNIQUE (room_id, namespace_prefix)
);

CREATE INDEX idx_room_scopes_room ON room_scopes (room_id);
