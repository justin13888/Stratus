//! Leases: coarse locks on a share's entries, held in the state store and
//! enforced by the server (#20). Nothing here takes a lock on the filesystem.
//!
//! An entry is leased by its node ID (`shares::nodes`). A file holds many
//! shared (read) leases or one exclusive (write) lease. An exclusive lease on
//! a directory covers its whole subtree, for moving, renaming or deleting it:
//! it is refused while anything inside holds an exclusive lease, and while it
//! is live nothing inside can take one. Shared leases inside it are left
//! alone; an open file survives its directory being moved. The share's root
//! takes no exclusive lease: it cannot be moved, renamed or deleted.
//!
//! A lease lives for [`DEFAULT_TTL`] after it was granted or last renewed, and
//! is void once that passes. Every lease names the process that granted it,
//! so a restart voids every lease from before it: a client acquires again and
//! revalidates the entry's version.
//!
//! Each exclusive lease carries a fencing token: its entry's counter in the
//! store, which only ever grows, restarts included. A write is accepted only
//! under a live exclusive lease whose token is the newest issued for the
//! entry ([`Leases::check_write`]), so a write sent under an older lease, even
//! one arriving after its client reconnected, is refused.

#[cfg(test)]
mod property;

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kynos::prelude::*;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::db::{DbError, Store};
use crate::shares::nodes::index::{self, MalformedId, NodeId};

/// How long a lease lives without being renewed.
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// How many live leases one holder may hold in one share. Every acquire
/// looks at the share's live leases while it holds the store, so this bounds
/// what one user can make everyone else's store operations wait on.
pub const MAX_LEASES_PER_HOLDER: u64 = 64;

/// What a lease lets its holder do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Schema, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Read a file; many may hold one at once.
    Shared,
    /// Write a file, or move, rename or delete a directory and everything in
    /// it; one holder at a time.
    Exclusive,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Shared => "shared",
            Mode::Exclusive => "exclusive",
        }
    }

    fn parse(text: &str) -> rusqlite::Result<Self> {
        match text {
            "shared" => Ok(Mode::Shared),
            "exclusive" => Ok(Mode::Exclusive),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                format!("unknown lease mode {other:?}").into(),
            )),
        }
    }
}

/// A lease's ID: 128 random bits, written as 32 lowercase hex digits like a
/// node's.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseId(NodeId);

impl LeaseId {
    fn random() -> Self {
        Self(NodeId::random())
    }
}

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LeaseId({self})")
    }
}

impl FromStr for LeaseId {
    type Err = MalformedId;

    fn from_str(text: &str) -> Result<Self, MalformedId> {
        text.parse().map(Self)
    }
}

/// A live lease, as granted or renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: LeaseId,
    /// The entry it is on.
    pub node: NodeId,
    pub mode: Mode,
    /// The fencing token an exclusive lease carries; none for a shared one.
    pub fencing_token: Option<u64>,
    /// How long it lives from now unless renewed.
    pub ttl: Duration,
}

/// Why a lease operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A live lease of another kind, or on an entry inside or around this
    /// one, stands in the way.
    #[error("another live lease conflicts with the one asked for")]
    Conflict,
    /// The caller holds no live lease by that ID on that entry: it expired,
    /// was released, was granted before the server restarted, or was never
    /// theirs.
    #[error("the lease expired, was released, or was voided by a restart")]
    Gone,
    /// The fencing token is not the newest issued for the entry.
    #[error("the fencing token is older than the entry's newest")]
    Fenced,
    /// The entry is not indexed in the share.
    #[error("the node ID is unknown in the share")]
    StaleNode,
    /// An exclusive lease was asked for on the share's root, which cannot be
    /// moved, renamed or deleted, so no operation needs one; it would only
    /// hold back every other exclusive lease in the share.
    #[error("the share's root takes no exclusive lease")]
    Root,
    /// The holder already holds [`MAX_LEASES_PER_HOLDER`] live leases in the
    /// share.
    #[error("the holder holds as many live leases in the share as it may")]
    TooMany,
}

/// A monotonic clock, in milliseconds since some fixed point of the process.
pub trait Clock: Send + Sync {
    fn now_millis(&self) -> u64;
}

/// The process's monotonic clock, counting from when it was made.
pub struct MonotonicClock(Instant);

impl MonotonicClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_millis(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The lease manager of one server process.
///
/// Every operation is one transaction on the state store, so the check of
/// what stands in the way and the grant it allows commit together.
#[derive(Clone)]
pub struct Leases {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    ttl: Duration,
    /// This process's mark on the leases it grants: random, so no other
    /// process, before or after a restart, can hold the same.
    boot: [u8; 16],
    /// How many live leases one holder may hold in one share.
    max_per_holder: u64,
}

/// A lease as the store holds it.
struct Row {
    node: NodeId,
    mode: Mode,
    fencing_token: Option<u64>,
}

/// The store's integer for `n`.
fn sql(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Leases {
    /// The lease manager of a new process: every lease the store holds from
    /// before is void.
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_clock(store, Arc::new(MonotonicClock::new()), DEFAULT_TTL)
    }

    /// [`Leases::new`], with leases living `ttl` on `clock`.
    pub fn with_clock(store: Arc<Store>, clock: Arc<dyn Clock>, ttl: Duration) -> Self {
        let mut boot = [0u8; 16];
        aws_lc_rs::rand::fill(&mut boot).expect("the system random source is available");
        Self {
            store,
            clock,
            ttl,
            boot,
            max_per_holder: MAX_LEASES_PER_HOLDER,
        }
    }

    /// This manager, letting one holder hold `max` live leases in a share.
    #[cfg(test)]
    fn with_max_per_holder(self, max: u64) -> Self {
        Self {
            max_per_holder: max,
            ..self
        }
    }

    /// The time now, read only once `tx` holds the store: a call that waited
    /// on the store's lock past a lease's end must see the lease as ended.
    fn now(&self, _tx: &Transaction<'_>) -> u64 {
        self.clock.now_millis()
    }

    fn ttl_millis(&self) -> u64 {
        u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX)
    }

    /// Grant `holder` a lease of `mode` on `node` of the share with index key
    /// `share`, unless a live lease stands in the way.
    pub fn acquire(
        &self,
        share: &str,
        node: NodeId,
        holder: i64,
        mode: Mode,
    ) -> Result<Result<Grant, Refusal>, DbError> {
        self.store.transaction(|tx| {
            let now = self.now(tx);
            let Some(ancestors) = index::ancestors(tx, share, node)? else {
                return Ok(Err(Refusal::StaleNode));
            };
            if mode == Mode::Exclusive && ancestors.is_empty() {
                return Ok(Err(Refusal::Root));
            }
            self.purge(tx, share, now)?;
            let held: i64 = tx.query_row(
                "SELECT count(*) FROM leases WHERE share = ?1 AND holder = ?2",
                params![share, holder],
                |row| row.get(0),
            )?;
            if held >= sql(self.max_per_holder) {
                return Ok(Err(Refusal::TooMany));
            }
            for lease in self.in_the_way(tx, share, node, mode)? {
                if self.conflicts(tx, share, (node, mode, &ancestors), &lease)? {
                    return Ok(Err(Refusal::Conflict));
                }
            }
            let fencing_token = match mode {
                Mode::Shared => None,
                Mode::Exclusive => Some(next_token(tx, share, node)?),
            };
            let id = LeaseId::random();
            tx.execute(
                "INSERT INTO leases (id, share, node, holder, mode, fencing_token, boot, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id.0.as_bytes().as_slice(),
                    share,
                    node.as_bytes().as_slice(),
                    holder,
                    mode.as_str(),
                    fencing_token.map(sql),
                    self.boot.as_slice(),
                    sql(now.saturating_add(self.ttl_millis())),
                ],
            )?;
            Ok(Ok(Grant {
                id,
                node,
                mode,
                fencing_token,
                ttl: self.ttl,
            }))
        })
    }

    /// Whether `lease`, which is live, stands in the way of a lease of `mode`
    /// on `node`, whose directories are `ancestors`.
    fn conflicts(
        &self,
        tx: &Transaction<'_>,
        share: &str,
        (node, mode, ancestors): (NodeId, Mode, &[NodeId]),
        lease: &Row,
    ) -> rusqlite::Result<bool> {
        if lease.node == node {
            return Ok(mode == Mode::Exclusive || lease.mode == Mode::Exclusive);
        }
        if mode == Mode::Shared || lease.mode == Mode::Shared {
            // A shared lease only meets leases on its own entry.
            return Ok(false);
        }
        // Two exclusive leases: one must not be inside the other.
        if ancestors.contains(&lease.node) {
            return Ok(true);
        }
        Ok(index::ancestors(tx, share, lease.node)?.is_some_and(|around| around.contains(&node)))
    }

    /// Delete every void lease in the share.
    fn purge(&self, tx: &Transaction<'_>, share: &str, now: u64) -> rusqlite::Result<()> {
        tx.execute(
            "DELETE FROM leases WHERE share = ?1 AND (boot <> ?2 OR expires_at <= ?3)",
            params![share, self.boot.as_slice(), sql(now)],
        )?;
        Ok(())
    }

    /// The share's leases that may stand in the way of a lease of `mode` on
    /// `node`, once void ones are purged: those on `node`, and, for an
    /// exclusive lease, every other exclusive one.
    fn in_the_way(
        &self,
        tx: &Transaction<'_>,
        share: &str,
        node: NodeId,
        mode: Mode,
    ) -> rusqlite::Result<Vec<Row>> {
        let mut stmt = tx.prepare(
            "SELECT node, mode, fencing_token FROM leases
             WHERE share = ?1 AND (node = ?2 OR (?3 AND mode = 'exclusive'))",
        )?;
        stmt.query_map(
            params![share, node.as_bytes().as_slice(), mode == Mode::Exclusive],
            row,
        )?
        .collect()
    }

    /// `holder`'s lease `id` in the share, if it is live; a void one is
    /// deleted.
    fn find(
        &self,
        tx: &Transaction<'_>,
        share: &str,
        id: LeaseId,
        holder: i64,
        now: u64,
    ) -> rusqlite::Result<Option<Row>> {
        let found = tx
            .query_row(
                "SELECT node, mode, fencing_token FROM leases
                 WHERE id = ?1 AND share = ?2 AND holder = ?3 AND boot = ?4 AND expires_at > ?5",
                params![
                    id.0.as_bytes().as_slice(),
                    share,
                    holder,
                    self.boot.as_slice(),
                    sql(now)
                ],
                row,
            )
            .optional()?;
        if found.is_none() {
            tx.execute(
                "DELETE FROM leases WHERE id = ?1 AND share = ?2 AND holder = ?3",
                params![id.0.as_bytes().as_slice(), share, holder],
            )?;
        }
        Ok(found)
    }

    /// The mode of `holder`'s live lease `id` in the share.
    pub fn mode(&self, share: &str, id: LeaseId, holder: i64) -> Result<Option<Mode>, DbError> {
        self.store.transaction(|tx| {
            let now = self.now(tx);
            Ok(self.find(tx, share, id, holder, now)?.map(|row| row.mode))
        })
    }

    /// Extend `holder`'s live lease `id` to live the full time from now.
    pub fn renew(
        &self,
        share: &str,
        id: LeaseId,
        holder: i64,
    ) -> Result<Result<Grant, Refusal>, DbError> {
        self.store.transaction(|tx| {
            let now = self.now(tx);
            let Some(lease) = self.find(tx, share, id, holder, now)? else {
                return Ok(Err(Refusal::Gone));
            };
            tx.execute(
                "UPDATE leases SET expires_at = ?2 WHERE id = ?1",
                params![
                    id.0.as_bytes().as_slice(),
                    sql(now.saturating_add(self.ttl_millis()))
                ],
            )?;
            Ok(Ok(Grant {
                id,
                node: lease.node,
                mode: lease.mode,
                fencing_token: lease.fencing_token,
                ttl: self.ttl,
            }))
        })
    }

    /// End `holder`'s live lease `id`.
    pub fn release(
        &self,
        share: &str,
        id: LeaseId,
        holder: i64,
    ) -> Result<Result<(), Refusal>, DbError> {
        self.store.transaction(|tx| {
            let now = self.now(tx);
            if self.find(tx, share, id, holder, now)?.is_none() {
                return Ok(Err(Refusal::Gone));
            }
            tx.execute(
                "DELETE FROM leases WHERE id = ?1",
                [id.0.as_bytes().as_slice()],
            )?;
            Ok(Ok(()))
        })
    }

    /// Whether a write to `node` that `holder` sends under the lease `id`
    /// and the fencing token `token` may be accepted now: only under a live
    /// exclusive lease on `node` whose token is `token` and the newest issued
    /// for `node`.
    pub fn check_write(
        &self,
        share: &str,
        node: NodeId,
        id: LeaseId,
        holder: i64,
        token: u64,
    ) -> Result<Result<(), Refusal>, DbError> {
        self.store.transaction(|tx| {
            let now = self.now(tx);
            self.check_write_in(tx, share, (node, id, holder, token), now)
        })
    }

    /// Whether `holder` may change the share's tree now, inside the caller's
    /// transaction so the change commits with the check that allowed it.
    ///
    /// A change moves or deletes the entries `moved`, and adds entries to the
    /// directories `into`. Each is refused while another holder holds a live
    /// exclusive lease that covers it: on a moved entry, inside it, or around
    /// it, or on a directory added to or around one. The change acts as an
    /// exclusive subtree lease `holder` takes and releases at once, so the
    /// holder's own leases never stand in its way, and shared leases never
    /// do: an open file survives being moved.
    pub fn check_change_in(
        &self,
        tx: &Transaction<'_>,
        share: &str,
        holder: i64,
        (moved, into): (&[NodeId], &[NodeId]),
    ) -> rusqlite::Result<Result<(), Refusal>> {
        let now = self.now(tx);
        self.purge(tx, share, now)?;
        let others: Vec<NodeId> = {
            let mut stmt = tx.prepare(
                "SELECT node FROM leases
                 WHERE share = ?1 AND holder <> ?2 AND mode = 'exclusive'",
            )?;
            stmt.query_map(params![share, holder], |row| NodeId::from_blob(row.get(0)?))?
                .collect::<rusqlite::Result<_>>()?
        };
        if others.is_empty() {
            return Ok(Ok(()));
        }
        // The entries each change reaches: itself and every directory around
        // it.
        let mut around: Vec<NodeId> = Vec::new();
        for &node in moved.iter().chain(into) {
            around.push(node);
            around.extend(index::ancestors(tx, share, node)?.unwrap_or_default());
        }
        for leased in others {
            if around.contains(&leased) {
                return Ok(Err(Refusal::Conflict));
            }
            // A lease inside a moved entry.
            let inside = index::ancestors(tx, share, leased)?.unwrap_or_default();
            if moved.iter().any(|node| inside.contains(node)) {
                return Ok(Err(Refusal::Conflict));
            }
        }
        Ok(Ok(()))
    }

    /// [`Leases::check_write`], inside the caller's transaction, so a write
    /// can commit what it did with the check that allowed it.
    fn check_write_in(
        &self,
        tx: &Transaction<'_>,
        share: &str,
        (node, id, holder, token): (NodeId, LeaseId, i64, u64),
        now: u64,
    ) -> rusqlite::Result<Result<(), Refusal>> {
        let Some(lease) = self.find(tx, share, id, holder, now)? else {
            return Ok(Err(Refusal::Gone));
        };
        if lease.node != node || lease.mode != Mode::Exclusive {
            return Ok(Err(Refusal::Gone));
        }
        let newest = tx
            .query_row(
                "SELECT counter FROM fencing_counters WHERE share = ?1 AND resource = ?2",
                params![share, node.as_bytes().as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        if lease.fencing_token != Some(token) || newest != Some(sql(token)) {
            return Ok(Err(Refusal::Fenced));
        }
        Ok(Ok(()))
    }
}

/// A lease from its row.
fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        node: NodeId::from_blob(row.get(0)?)?,
        mode: Mode::parse(&row.get::<_, String>(1)?)?,
        fencing_token: row
            .get::<_, Option<i64>>(2)?
            .map(|token| u64::try_from(token).unwrap_or_default()),
    })
}

/// The next fencing token of `node`: one past the last ever issued for it.
fn next_token(tx: &Transaction<'_>, share: &str, node: NodeId) -> rusqlite::Result<u64> {
    let token: i64 = tx.query_row(
        "INSERT INTO fencing_counters (share, resource, counter) VALUES (?1, ?2, 1)
         ON CONFLICT (share, resource) DO UPDATE SET counter = counter + 1
         RETURNING counter",
        params![share, node.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(token).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct Fixed(AtomicU64);

    impl Clock for Fixed {
        fn now_millis(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// A store holding the share `s` with a directory `d`, the files `d/f`
    /// and `g`, and the users 1 and 2.
    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        clock: Arc<Fixed>,
        leases: Leases,
        root: NodeId,
        d: NodeId,
        f: NodeId,
        g: NodeId,
    }

    const TTL: Duration = Duration::from_secs(60);

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(Store::open(&dir.path().join("stratus.db")).unwrap());
            let (root, d, f, g) = store
                .transaction(|tx| {
                    tx.execute_batch(
                        "INSERT INTO users (id, iss, sub, created_at) VALUES (1, 'i', 'a', 0), (2, 'i', 'b', 0);",
                    )?;
                    let root = index::root(tx, "s")?;
                    let d = index::child(tx, "s", root, b"d")?;
                    let f = index::child(tx, "s", d, b"f")?;
                    let g = index::child(tx, "s", root, b"g")?;
                    Ok((root, d, f, g))
                })
                .unwrap();
            let clock = Arc::new(Fixed(AtomicU64::new(0)));
            Self {
                _dir: dir,
                leases: Leases::with_clock(store.clone(), clock.clone(), TTL),
                store,
                clock,
                root,
                d,
                f,
                g,
            }
        }

        fn at(&self, millis: u64) {
            self.clock.0.store(millis, Ordering::SeqCst);
        }

        fn grant(&self, node: NodeId, holder: i64, mode: Mode) -> Grant {
            self.leases
                .acquire("s", node, holder, mode)
                .unwrap()
                .unwrap()
        }

        fn refused(&self, node: NodeId, holder: i64, mode: Mode) -> Refusal {
            self.leases
                .acquire("s", node, holder, mode)
                .unwrap()
                .unwrap_err()
        }
    }

    #[test]
    fn test_many_readers_or_one_writer() {
        let fx = Fixture::new();
        let a = fx.grant(fx.f, 1, Mode::Shared);
        assert_eq!(a.fencing_token, None);
        fx.grant(fx.f, 2, Mode::Shared);
        assert_eq!(fx.refused(fx.f, 2, Mode::Exclusive), Refusal::Conflict);

        // Another file is not in the way.
        let w = fx.grant(fx.g, 1, Mode::Exclusive);
        assert_eq!(w.fencing_token, Some(1));
        assert_eq!(fx.refused(fx.g, 2, Mode::Shared), Refusal::Conflict);
        assert_eq!(fx.refused(fx.g, 1, Mode::Exclusive), Refusal::Conflict);
    }

    #[test]
    fn test_a_directory_lease_covers_its_subtree() {
        let fx = Fixture::new();
        let writer = fx.grant(fx.f, 1, Mode::Exclusive);
        // Nothing around a writer can be moved.
        assert_eq!(fx.refused(fx.d, 2, Mode::Exclusive), Refusal::Conflict);
        fx.leases.release("s", writer.id, 1).unwrap().unwrap();

        // Readers inside do not hold a move back.
        let reader = fx.grant(fx.f, 2, Mode::Shared);
        let mv = fx.grant(fx.d, 1, Mode::Exclusive);
        assert_eq!(fx.refused(fx.f, 2, Mode::Exclusive), Refusal::Conflict);
        // Outside the subtree is free.
        fx.grant(fx.g, 2, Mode::Exclusive);
        fx.leases.release("s", mv.id, 1).unwrap().unwrap();
        fx.leases.release("s", reader.id, 2).unwrap().unwrap();
        fx.grant(fx.f, 2, Mode::Exclusive);
    }

    #[test]
    fn test_the_root_takes_no_exclusive_lease() {
        let fx = Fixture::new();
        // Refused on an empty share, so nothing else explains it.
        assert_eq!(fx.refused(fx.root, 1, Mode::Exclusive), Refusal::Root);
        // Nor does it hold back a lease anywhere else.
        fx.grant(fx.d, 1, Mode::Exclusive);
        fx.grant(fx.g, 2, Mode::Exclusive);
    }

    #[test]
    fn test_a_holder_holds_a_bounded_number_of_leases() {
        let mut fx = Fixture::new();
        fx.leases = fx.leases.clone().with_max_per_holder(2);
        let first = fx.grant(fx.f, 1, Mode::Shared);
        fx.grant(fx.f, 1, Mode::Shared);
        assert_eq!(fx.refused(fx.g, 1, Mode::Exclusive), Refusal::TooMany);
        // Another holder has a bound of its own.
        fx.grant(fx.g, 2, Mode::Exclusive);
        // A released lease frees its place, and so does an expired one.
        fx.leases.release("s", first.id, 1).unwrap().unwrap();
        fx.grant(fx.f, 1, Mode::Shared);
        assert_eq!(fx.refused(fx.f, 1, Mode::Shared), Refusal::TooMany);
        fx.at(TTL.as_millis().try_into().unwrap());
        fx.grant(fx.f, 1, Mode::Shared);
        // The bound is per share.
        let other = fx
            .store
            .transaction(|tx| {
                index::root(tx, "t").and_then(|root| index::child(tx, "t", root, b"h"))
            })
            .unwrap();
        fx.grant(fx.f, 1, Mode::Shared);
        fx.leases
            .acquire("t", other, 1, Mode::Shared)
            .unwrap()
            .unwrap();
        fx.leases
            .acquire("t", other, 1, Mode::Shared)
            .unwrap()
            .unwrap();
    }

    #[test]
    fn test_changes_are_held_back_by_other_holders_exclusive_leases() {
        let fx = Fixture::new();
        let change = |holder, moved: &[NodeId], into: &[NodeId]| {
            fx.store
                .transaction(|tx| fx.leases.check_change_in(tx, "s", holder, (moved, into)))
                .unwrap()
        };
        // Shared leases hold nothing back.
        fx.grant(fx.g, 2, Mode::Shared);
        assert_eq!(change(1, &[fx.g], &[fx.d]), Ok(()));

        // A writer inside `d` holds back moving `f` or `d`, not `g`.
        fx.grant(fx.f, 2, Mode::Exclusive);
        assert_eq!(change(1, &[fx.f], &[fx.root]), Err(Refusal::Conflict));
        assert_eq!(change(1, &[fx.d], &[fx.root]), Err(Refusal::Conflict));
        assert_eq!(change(1, &[fx.g], &[fx.root]), Ok(()));
        // Nor does it hold back its own holder.
        assert_eq!(change(2, &[fx.d], &[fx.root]), Ok(()));
        // It expires, and holds nothing back after.
        fx.at(TTL.as_millis().try_into().unwrap());
        assert_eq!(change(1, &[fx.d], &[fx.root]), Ok(()));

        // A subtree lease on `d` holds back what is inside it, and adding to
        // it, but not adding next to it.
        fx.grant(fx.d, 2, Mode::Exclusive);
        assert_eq!(change(1, &[fx.f], &[fx.root]), Err(Refusal::Conflict));
        assert_eq!(change(1, &[fx.g], &[fx.d]), Err(Refusal::Conflict));
        assert_eq!(change(1, &[], &[fx.d]), Err(Refusal::Conflict));
        assert_eq!(change(1, &[fx.g], &[fx.root]), Ok(()));
        assert_eq!(change(1, &[], &[fx.root]), Ok(()));
    }

    #[test]
    fn test_leases_expire_without_renewal() {
        let fx = Fixture::new();
        let first = fx.grant(fx.f, 1, Mode::Exclusive);
        fx.at(59_999);
        assert_eq!(fx.refused(fx.f, 2, Mode::Exclusive), Refusal::Conflict);
        let renewed = fx.leases.renew("s", first.id, 1).unwrap().unwrap();
        assert_eq!(renewed.fencing_token, first.fencing_token);
        fx.at(119_998);
        fx.leases
            .check_write("s", fx.f, first.id, 1, 1)
            .unwrap()
            .unwrap();

        fx.at(119_999);
        assert_eq!(
            fx.leases.check_write("s", fx.f, first.id, 1, 1).unwrap(),
            Err(Refusal::Gone)
        );
        assert_eq!(
            fx.leases.renew("s", first.id, 1).unwrap(),
            Err(Refusal::Gone)
        );
        let second = fx.grant(fx.f, 2, Mode::Exclusive);
        assert_eq!(second.fencing_token, Some(2));
    }

    #[test]
    fn test_a_write_check_waiting_on_the_store_past_expiry_is_refused() {
        let fx = Arc::new(Fixture::new());
        let lease = fx.grant(fx.f, 1, Mode::Exclusive);
        let (locked, wait_locked) = std::sync::mpsc::channel();
        let (unlock, wait_unlock) = std::sync::mpsc::channel::<()>();
        let store = fx.store.clone();
        let holder = std::thread::spawn(move || {
            store
                .transaction(|_| {
                    locked.send(()).unwrap();
                    wait_unlock.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });
        wait_locked.recv().unwrap();
        let checker = {
            let fx = fx.clone();
            std::thread::spawn(move || fx.leases.check_write("s", fx.f, lease.id, 1, 1).unwrap())
        };
        // Let the check reach the store's lock; were the clock read before
        // the lock, it would read the lease as live.
        std::thread::sleep(Duration::from_millis(50));
        fx.at(TTL.as_millis().try_into().unwrap());
        unlock.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(checker.join().unwrap(), Err(Refusal::Gone));
    }

    #[test]
    fn test_older_tokens_and_other_holders_are_refused() {
        let fx = Fixture::new();
        let lease = fx.grant(fx.f, 1, Mode::Exclusive);
        fx.leases.release("s", lease.id, 1).unwrap().unwrap();
        let lease = fx.grant(fx.f, 1, Mode::Exclusive);
        assert_eq!(lease.fencing_token, Some(2));
        let write = |holder, token| fx.leases.check_write("s", fx.f, lease.id, holder, token);
        assert_eq!(write(1, 1).unwrap(), Err(Refusal::Fenced));
        assert_eq!(write(1, 3).unwrap(), Err(Refusal::Fenced));
        assert_eq!(write(2, 2).unwrap(), Err(Refusal::Gone));
        write(1, 2).unwrap().unwrap();
        // The lease is on `f`, not on anything else.
        assert_eq!(
            fx.leases.check_write("s", fx.g, lease.id, 1, 2).unwrap(),
            Err(Refusal::Gone)
        );
        // Nor may another user renew or release it.
        assert_eq!(
            fx.leases.renew("s", lease.id, 2).unwrap(),
            Err(Refusal::Gone)
        );
        assert_eq!(
            fx.leases.release("s", lease.id, 2).unwrap(),
            Err(Refusal::Gone)
        );
        write(1, 2).unwrap().unwrap();
        // A shared lease writes nothing.
        let reader = fx.grant(fx.g, 2, Mode::Shared);
        assert_eq!(
            fx.leases.check_write("s", fx.g, reader.id, 2, 0).unwrap(),
            Err(Refusal::Gone)
        );
    }

    #[test]
    fn test_a_restart_voids_every_lease_and_tokens_keep_growing() {
        let fx = Fixture::new();
        let before = fx.grant(fx.f, 1, Mode::Exclusive);
        assert_eq!(before.fencing_token, Some(1));

        // The new process's clock starts again from zero.
        let clock = Arc::new(Fixed(AtomicU64::new(0)));
        let after = Leases::with_clock(fx.store.clone(), clock, TTL);
        assert_eq!(
            after.check_write("s", fx.f, before.id, 1, 1).unwrap(),
            Err(Refusal::Gone)
        );
        assert_eq!(after.renew("s", before.id, 1).unwrap(), Err(Refusal::Gone));
        let next = after
            .acquire("s", fx.f, 2, Mode::Exclusive)
            .unwrap()
            .unwrap();
        assert_eq!(next.fencing_token, Some(2));
    }

    #[test]
    fn test_unknown_nodes_and_retired_ids() {
        let fx = Fixture::new();
        assert_eq!(
            fx.refused(NodeId::random(), 1, Mode::Shared),
            Refusal::StaleNode
        );
        // An ID is known only in its own share.
        assert_eq!(
            fx.leases
                .acquire("t", fx.f, 1, Mode::Shared)
                .unwrap()
                .unwrap_err(),
            Refusal::StaleNode
        );
        let lease = fx.grant(fx.f, 1, Mode::Exclusive);
        // Retiring the directory retires the file and its lease.
        fx.store
            .transaction(|tx| index::retire(tx, "s", fx.d))
            .unwrap();
        assert_eq!(
            fx.leases.renew("s", lease.id, 1).unwrap(),
            Err(Refusal::Gone)
        );
    }

    #[test]
    fn test_lease_ids_round_trip() {
        let id = LeaseId::random();
        assert_eq!(id.to_string().parse::<LeaseId>(), Ok(id));
        assert!("nope".parse::<LeaseId>().is_err());
    }
}
