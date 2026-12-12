-- Version 3: grants as the only access to a share, and the record of every
-- change to them.
--
-- A grant now gives `read`, `write` or `manage` (which may change the share's
-- grants) to one user, one group, or every signed-in user. The table is
-- rebuilt rather than altered, because SQLite cannot change a CHECK
-- constraint in place; a version 1 `admin` grant becomes `manage`.

CREATE TABLE grants_v3 (
    id         INTEGER PRIMARY KEY,
    share      TEXT    NOT NULL,
    -- Who the grant is to: a user, a group, or every signed-in user.
    target     TEXT    NOT NULL CHECK (target IN ('user', 'group', 'everyone')),
    user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,
    group_id   INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    access     TEXT    NOT NULL CHECK (access IN ('read', 'write', 'manage')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((user_id IS NOT NULL) = (target = 'user')),
    CHECK ((group_id IS NOT NULL) = (target = 'group'))
) STRICT;

INSERT INTO grants_v3 (id, share, target, user_id, group_id, access, created_at, updated_at)
SELECT id,
       share,
       CASE WHEN user_id IS NOT NULL THEN 'user' ELSE 'group' END,
       user_id,
       group_id,
       CASE access WHEN 'admin' THEN 'manage' ELSE access END,
       created_at,
       created_at
FROM grants;

DROP TABLE grants;
ALTER TABLE grants_v3 RENAME TO grants;

CREATE UNIQUE INDEX grants_per_user ON grants (share, user_id) WHERE target = 'user';
CREATE UNIQUE INDEX grants_per_group ON grants (share, group_id) WHERE target = 'group';
CREATE UNIQUE INDEX grants_per_everyone ON grants (share) WHERE target = 'everyone';
CREATE INDEX grants_by_group ON grants (group_id) WHERE target = 'group';

-- Every change to a grant: who made it, on which share, for whom, and the
-- access before and after (none before a new grant, none after a revoked
-- one). Who and for whom are kept as text, so the record outlives the users
-- and groups it names.
CREATE TABLE grant_changes (
    id         INTEGER PRIMARY KEY,
    changed_at INTEGER NOT NULL,
    actor      TEXT    NOT NULL,
    share      TEXT    NOT NULL,
    target     TEXT    NOT NULL,
    before     TEXT    CHECK (before IN ('read', 'write', 'manage')),
    after      TEXT    CHECK (after IN ('read', 'write', 'manage')),
    CHECK (before IS NOT NULL OR after IS NOT NULL)
) STRICT;

CREATE INDEX grant_changes_by_share ON grant_changes (share, changed_at);
