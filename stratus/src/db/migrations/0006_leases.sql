-- Version 6: leases on indexed entries (#20).
--
-- Version 1's `leases` allowed one lease per resource and tied it to a
-- session; nothing ever wrote it. A file takes many shared leases or one
-- exclusive lease, so the table is rebuilt: one row per lease, on a node of
-- the index. A lease follows its node's ID: retiring the ID deletes the lease.
--
-- Leases may be lost. Each row names the process that granted it (`boot`,
-- random per process), and a row from any other process is void, so a
-- restart voids every lease without touching the table. `expires_at` is in
-- milliseconds on that process's monotonic clock, which means nothing to any
-- other process.
--
-- `fencing_counters` (version 1) is kept as it is: an exclusive lease's
-- fencing token is its node's counter, which only ever grows.
DROP TABLE leases;

CREATE TABLE leases (
    id            BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    share         TEXT    NOT NULL,
    node          BLOB    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    holder        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    mode          TEXT    NOT NULL CHECK (mode IN ('shared', 'exclusive')),
    fencing_token INTEGER CHECK ((mode = 'exclusive') = (fencing_token IS NOT NULL)),
    boot          BLOB    NOT NULL CHECK (length(boot) = 16),
    expires_at    INTEGER NOT NULL
) STRICT;

CREATE INDEX leases_by_share ON leases (share, node);
CREATE INDEX leases_by_node ON leases (node);
