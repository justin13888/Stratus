-- Version 1: identity, grants, sessions, leases, fencing, trash and E2EE envelopes.
--
-- Times are Unix seconds (UTC). The database holds no file contents and no
-- copy of the tree, but every table except leases must survive, because
-- nothing else holds what it records:
--   - users, groups and group_members: grants, sessions, envelopes and trash
--     refer to them by id, and memberships are recorded nowhere else;
--   - grants, sessions and e2ee_envelopes: who may do what, who is signed in,
--     and the only copy of each wrapped key;
--   - fencing_counters: a counter restarted from zero would issue tokens a
--     stale holder's older, higher token outranks;
--   - trash: the original path of each trashed entry.
-- Leases may be lost: they expire, and their holders acquire them again.

-- A person, identified by their OIDC issuer and subject.
CREATE TABLE users (
    id           INTEGER PRIMARY KEY,
    iss          TEXT    NOT NULL,
    sub          TEXT    NOT NULL,
    display_name TEXT,
    created_at   INTEGER NOT NULL,
    UNIQUE (iss, sub)
) STRICT;

CREATE TABLE groups (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE group_members (
    group_id INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
) STRICT;

CREATE INDEX group_members_by_user ON group_members (user_id);

-- Access to a whole share, given to exactly one user or one group.
CREATE TABLE grants (
    id         INTEGER PRIMARY KEY,
    share      TEXT    NOT NULL,
    user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    access     TEXT    NOT NULL CHECK (access IN ('read', 'write', 'admin')),
    created_at INTEGER NOT NULL,
    CHECK ((user_id IS NULL) <> (group_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX grants_per_user ON grants (share, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX grants_per_group ON grants (share, group_id) WHERE group_id IS NOT NULL;

-- A signed-in session. Only a hash of the token is kept.
CREATE TABLE sessions (
    token_hash   BLOB    PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
) STRICT;

CREATE INDEX sessions_by_user ON sessions (user_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

-- The last fencing token issued for a resource. It only ever grows, and
-- outlives the leases that carried it, so a token is never issued twice.
CREATE TABLE fencing_counters (
    share    TEXT    NOT NULL,
    resource BLOB    NOT NULL,
    counter  INTEGER NOT NULL CHECK (counter >= 0),
    PRIMARY KEY (share, resource)
) STRICT;

-- A lease on a resource, at most one per resource.
CREATE TABLE leases (
    share         TEXT    NOT NULL,
    resource      BLOB    NOT NULL,
    session_hash  BLOB    NOT NULL REFERENCES sessions (token_hash) ON DELETE CASCADE,
    fencing_token INTEGER NOT NULL,
    acquired_at   INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    PRIMARY KEY (share, resource)
) STRICT;

CREATE INDEX leases_by_session ON leases (session_hash);
CREATE INDEX leases_by_expiry ON leases (expires_at);

-- An entry moved to a share's trash. Paths are bytes: names need not be UTF-8.
CREATE TABLE trash (
    id            INTEGER PRIMARY KEY,
    share         TEXT    NOT NULL,
    original_path BLOB    NOT NULL,
    trash_name    BLOB    NOT NULL,
    is_dir        INTEGER NOT NULL CHECK (is_dir IN (0, 1)),
    size          INTEGER NOT NULL CHECK (size >= 0),
    deleted_by    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    deleted_at    INTEGER NOT NULL,
    UNIQUE (share, trash_name)
) STRICT;

CREATE INDEX trash_by_age ON trash (share, deleted_at);

-- A user's wrapped key. The server stores it and never opens it.
CREATE TABLE e2ee_envelopes (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    key_id     TEXT    NOT NULL,
    envelope   BLOB    NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, key_id)
) STRICT;
