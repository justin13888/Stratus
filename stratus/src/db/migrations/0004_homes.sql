-- Version 4: per-user homes.
--
-- A home belongs to the user, keyed by issuer and subject, who first opened
-- it, and keeps the folder name it was given then. The name is the user's
-- username at that moment, one file name in the volume's homes folder. It is
-- unique, so a later account taking the same username at the identity
-- provider never reaches the first account's home; and it is never changed,
-- so a renamed user keeps theirs. Nothing else records who owns a home.
CREATE TABLE homes (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
) STRICT;
