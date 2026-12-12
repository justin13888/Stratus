-- Version 5: the node index, which gives every file and directory a client
-- has reached an opaque ID (#19).
--
-- This amends version 1's "no copy of the tree": the index holds each indexed
-- entry's name and parent, never its contents or metadata, which are read from
-- the filesystem on every request. The filesystem stays the source of truth.
-- An entry is indexed when a client first reaches it, and its row is deleted
-- (with every row under it) once the filesystem no longer holds it, so a lost
-- index costs clients their IDs and nothing else: they re-resolve from the
-- share's root.

-- `share` is the share's index key: its configured name, or for the home
-- share `home/` and the home's name, since each home is its own tree.

-- One indexed entry. `id` is 16 random bytes. A share's root has no parent and
-- an empty name; every other entry's name is one component, the bytes the
-- filesystem stores, which the name policy accepted.
CREATE TABLE nodes (
    id     BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    share  TEXT NOT NULL,
    parent BLOB REFERENCES nodes (id) ON DELETE CASCADE,
    name   BLOB NOT NULL,
    CHECK ((parent IS NULL) = (length(name) = 0))
) STRICT;

CREATE UNIQUE INDEX nodes_by_name ON nodes (parent, name) WHERE parent IS NOT NULL;
CREATE UNIQUE INDEX nodes_root ON nodes (share) WHERE parent IS NULL;

-- Each share's index epoch. It moves forward whenever an ID of the share is
-- retired, so a client holding IDs from an earlier epoch knows some of them
-- may now be unknown. It starts at the time the share was first indexed, in
-- milliseconds, and never moves below the current time, so an index rebuilt
-- from nothing still starts past every epoch a client saw before.
CREATE TABLE node_epochs (
    share TEXT    NOT NULL PRIMARY KEY,
    epoch INTEGER NOT NULL CHECK (epoch >= 0)
) STRICT;
