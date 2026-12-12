-- Version 2: OIDC sign-in and device-bound sessions.
--
-- Sessions and leases are replaced rather than altered. No build has issued a
-- session, so neither table holds a row: version 1 had no sign-in, and leases
-- are held by sessions.

DROP TABLE leases;
DROP TABLE sessions;

-- The last value of the configured username claim, and when the user last
-- signed in. A user is still identified by (iss, sub) alone: the username may
-- change at the identity provider, and is never used to look a user up.
ALTER TABLE users ADD COLUMN username TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN last_login_at INTEGER;

-- A device's sign-in. Tokens are random and only their SHA-256 hashes are
-- kept. The access token is short-lived; the refresh token rotates on every
-- use and is redeemed only with the device secret whose hash is kept here, so
-- a refresh token copied off the device is useless alone. Presenting any
-- refresh token a rotation replaced ends the session: only a copy can still
-- hold one.
CREATE TABLE sessions (
    id                    INTEGER PRIMARY KEY,
    user_id               INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_hash           BLOB    NOT NULL,
    device_name           TEXT    NOT NULL,
    access_hash           BLOB    NOT NULL UNIQUE,
    access_expires_at     INTEGER NOT NULL,
    refresh_hash          BLOB    NOT NULL UNIQUE,
    created_at            INTEGER NOT NULL,
    expires_at            INTEGER NOT NULL,
    last_seen_at          INTEGER NOT NULL,
    -- When the identity provider last confirmed the user and their groups.
    identity_checked_at   INTEGER NOT NULL,
    -- The identity provider's refresh token, used to confirm the user again.
    -- Without one the session ends when the confirmation is due.
    idp_refresh_token     TEXT
) STRICT;

CREATE INDEX sessions_by_user ON sessions (user_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

-- Every refresh token a rotation replaced, kept while its session lives, so
-- that presenting any of them, however many rotations old, ends the session.
CREATE TABLE retired_refresh_tokens (
    refresh_hash BLOB    PRIMARY KEY,
    session_id   INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX retired_refresh_tokens_by_session ON retired_refresh_tokens (session_id);

-- A lease on a resource, at most one per resource, held by a session.
CREATE TABLE leases (
    share         TEXT    NOT NULL,
    resource      BLOB    NOT NULL,
    session_id    INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    fencing_token INTEGER NOT NULL,
    acquired_at   INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    PRIMARY KEY (share, resource)
) STRICT;

CREATE INDEX leases_by_session ON leases (session_id);
CREATE INDEX leases_by_expiry ON leases (expires_at);
