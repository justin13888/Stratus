//! The trash: deleting an entry moves it into its volume's trash folder
//! (`<volume>/.stratus/trash`, `vfs::beneath::Trash`) and records it in the
//! state store's `trash` table, from where it can be restored until it is
//! purged after the configured retention (#8).
//!
//! A trashed entry is kept as ordinary files, under a random name, exactly
//! as it was in the share: deleting only renames it. Each tree of the node
//! index has a trash of its own, by its index key, so a home's trash is its
//! owner's alone. A volume that is not adopted has no reserved folder and so
//! no trash: nothing on it can be deleted. Nor can anything on a filesystem
//! mounted under the volume (a share's folder, or a folder in one, mounted
//! as a filesystem of its own), since a rename cannot cross into the trash:
//! such a filesystem has to be configured as a volume of its own.
//!
//! Deleting, like moving, needs `write`, and runs as an exclusive subtree
//! lease its caller takes and releases at once (`tree`). The deleted entry's
//! ID is retired, with every ID under it; a restored entry is given new IDs.
//! Listing the trash needs `read`; restoring needs `write`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kynos::prelude::*;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::index::{self, NodeId};
use super::tree::{Stop, TreeError, checked_name, refused};
use super::{Node, NodeError, NodePath, Share, blocking, parse_id};
use crate::auth::AccessToken;
use crate::errors::ShareError;
use crate::leases::Leases;
use crate::shares::authz::Access;
use crate::shares::directory::EntryKind;
use crate::shares::{LocalShares, ShareRoot, record_share_request};
use crate::vfs::beneath::{Kind, Root, Trash};

/// The most items one page of the trash lists, and how many it lists when
/// not asked.
pub const MAX_PAGE: u32 = 1000;

/// How often the trash is purged of what outlived the retention.
const PURGE_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// What a trash operation answers when it cannot do what was asked.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum TrashError {
    /// The share's volume is not adopted, so it has no trash, and nothing
    /// on it can be deleted.
    #[error("the share's volume has no trash: it is not adopted")]
    #[problem(
        status = 503,
        title = "Trash unavailable",
        type = "urn:stratus:problem:trash-unavailable"
    )]
    Unavailable,

    /// The entry, or the directory to restore into, is on another
    /// filesystem than its volume's trash (`<volume>/.stratus/trash`): the
    /// share's folder, or a folder in it, is a filesystem of its own mounted
    /// under the volume. An entry there cannot be deleted into the trash, nor
    /// an item restored there; the server's operator has to mount it as a
    /// volume of its own.
    #[error("the entry and its volume's trash are on different filesystems")]
    #[problem(
        status = 409,
        title = "Trash on another filesystem",
        type = "urn:stratus:problem:trash-other-filesystem"
    )]
    OtherFilesystem,

    /// The share's trash holds no item by that ID: it was restored, purged,
    /// or never there.
    #[error("the trash holds no such item")]
    #[problem(status = 404, title = "Not found")]
    NoSuchItem,

    /// The directory the item was deleted from is gone. Restore it into a
    /// directory you choose.
    #[error(
        "the directory the item was deleted from is gone; restore it into a directory you choose"
    )]
    #[problem(
        status = 409,
        title = "Original location gone",
        type = "urn:stratus:problem:original-location-gone"
    )]
    OriginalGone,

    /// The trash item ID is not a positive integer.
    #[error("a trash item ID is a positive integer")]
    #[problem(status = 400, title = "Bad trash item ID")]
    BadId,

    #[error(transparent)]
    #[problem(include)]
    Tree(TreeError),
}

impl From<TrashError> for Stop<TrashError> {
    fn from(e: TrashError) -> Self {
        Self::Refused(e)
    }
}

impl From<Stop> for Stop<TrashError> {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Store(e) => Self::Store(e),
            Stop::Refused(e) => Self::Refused(e.into()),
        }
    }
}

impl From<NodeError> for Stop<TrashError> {
    fn from(e: NodeError) -> Self {
        Self::Refused(e.into())
    }
}

impl From<ShareError> for Stop<TrashError> {
    fn from(e: ShareError) -> Self {
        Self::Refused(e.into())
    }
}

impl From<TreeError> for Stop<TrashError> {
    fn from(e: TreeError) -> Self {
        Self::Refused(e.into())
    }
}

/// An entry in a share's trash.
#[derive(Debug, Schema, Serialize)]
pub struct TrashItem {
    /// The item's ID in the share's trash.
    pub id: u64,
    /// The name it had, and is restored under unless another is asked for.
    pub name: String,
    /// The ID of the directory now where it was deleted from, which it is
    /// restored into unless another is asked for; absent where no directory
    /// is there any more (it was deleted or moved away), and a restore then
    /// needs a directory chosen. Both read the filesystem: as of the listing,
    /// it is present exactly when a restore with no directory chosen would
    /// not answer `original-location-gone`.
    pub parent: Option<String>,
    /// Whether it is a file or a directory.
    pub kind: EntryKind,
    /// A file's size in bytes when it was deleted; absent for a directory.
    pub size: Option<u64>,
    /// When it was deleted, in seconds since the Unix epoch.
    pub deleted_at: u64,
}

/// One page of a share's trash, newest first.
#[derive(Debug, Schema, Serialize)]
pub struct TrashPage {
    /// The items on this page.
    pub items: Vec<TrashItem>,
    /// Where the next page starts, to send back as `cursor`; absent on the
    /// last page.
    pub next_cursor: Option<u64>,
}

/// Which page of the trash to list.
#[derive(QueryParams)]
pub struct TrashQuery {
    /// The `next_cursor` of the previous page; absent for the first.
    pub cursor: Option<u64>,
    /// How many items to list at most.
    #[param(default = MAX_PAGE)]
    #[schema(minimum = 1, maximum = 1000)]
    pub limit: u32,
}

/// What a trash item's path captures.
#[derive(Schema, PathParams)]
pub struct TrashPath {
    /// The share's configured name.
    pub share: String,
    /// The item's ID in the share's trash.
    pub item: String,
}

/// Where to restore a trash item.
#[derive(Debug, Schema, Deserialize)]
pub struct RestoreRequest {
    /// The ID of the directory to restore it into; absent to put it back in
    /// the directory it was deleted from.
    #[serde(default)]
    pub parent: Option<String>,
    /// Its name there; absent to keep the name it had. A name already taken
    /// is refused, never replaced: choose another.
    #[serde(default)]
    pub name: Option<String>,
}

/// Deletes an entry, moving it into the share's trash.
///
/// A directory goes with everything in it. Its ID, and every ID under it, is
/// retired; the entry can be restored from the trash until it is purged. The
/// share's root cannot be deleted.
#[kynos::delete("/shares/{share}/nodes/{id}")]
pub async fn delete_node(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
) -> Result<Json<TrashItem>, TrashError> {
    let result = async {
        let share = Share::authorize_for(&state, &caller.user, &node.share, Access::Write).await?;
        let id = parse_id(&node.id)?;
        let leases = state.leases.clone();
        let holder = caller.user.id;
        let item = blocking(move || share.trash(&leases, holder, id)).await?;
        info!(
            "User {:?} deleted node {} of share '{}' into its trash as item {}",
            caller.user.username, id, node.share, item.id
        );
        Ok::<_, TrashError>(item)
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(Json)
}

/// Lists a page of the share's trash, newest first.
#[kynos::get("/shares/{share}/trash")]
pub async fn list_trash(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(root): Path<ShareRoot>,
    Query(page): Query<TrashQuery>,
) -> Result<Json<TrashPage>, TrashError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &root.share).await?;
        blocking(move || share.list_trash(page.cursor, page.limit)).await
    }
    .await;
    record_share_request(&state, &root.share, 0, result.is_ok());
    result.map(Json)
}

/// Restores an item from the share's trash, and gives its new ID.
///
/// It goes back where it was deleted from unless another directory or name
/// is asked for. Nothing is ever replaced: where the name is taken, restore
/// it under another.
#[kynos::post("/shares/{share}/trash/{item}/restore")]
pub async fn restore_trash_item(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(path): Path<TrashPath>,
    Json(request): Json<RestoreRequest>,
) -> Result<Json<Node>, TrashError> {
    let result = async {
        let share = Share::authorize_for(&state, &caller.user, &path.share, Access::Write).await?;
        let item = path
            .item
            .parse::<i64>()
            .ok()
            .filter(|id| *id > 0)
            .ok_or(TrashError::BadId)?;
        let parent = request.parent.as_deref().map(parse_id).transpose()?;
        let name = request.name.as_deref().map(checked_name).transpose()?;
        let leases = state.leases.clone();
        let holder = caller.user.id;
        let restored = blocking(move || share.restore(&leases, holder, item, parent, name)).await?;
        info!(
            "User {:?} restored trash item {} of share '{}' as node {}",
            caller.user.username, item, path.share, restored.id
        );
        Ok::<_, TrashError>(restored)
    }
    .await;
    record_share_request(&state, &path.share, 0, result.is_ok());
    result.map(Json)
}

/// The time now, in seconds since the Unix epoch.
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A trash item's record.
struct Deleted<'a> {
    item: i64,
    /// Its names from the share's root, joined by `/`: kept in the record
    /// only, to restore it where it was, and never given out.
    original: &'a [u8],
    is_dir: bool,
    size: u64,
    deleted_at: i64,
}

/// The directory of the tree `key` reached by `names` from its root, the one
/// a trash item was deleted from, where the filesystem holds a directory
/// there now: its ID, indexing it and the directories leading to it if they
/// are not yet. `None` where nothing, or no directory, is there.
///
/// The trash listing's `parent` and a restore with no directory asked for
/// both come from here, so an item lists a `parent` exactly when such a
/// restore finds where it was. The filesystem decides, as everywhere else
/// an entry is reached by name: the index mints IDs for what is there, it
/// does not decide what is.
fn original_dir_in(
    tx: &Transaction<'_>,
    key: &str,
    root: &Root,
    names: &[Vec<u8>],
) -> rusqlite::Result<Option<NodeId>> {
    match root.stat(names) {
        Ok(meta) if meta.kind == Kind::Directory => {}
        _ => return Ok(None),
    }
    let mut dir = index::root(tx, key)?;
    for component in names {
        dir = index::child(tx, key, dir, component)?;
    }
    Ok(Some(dir))
}

/// The trash item `deleted` of the tree `key`, as the API describes it.
fn item_in(
    tx: &Transaction<'_>,
    key: &str,
    root: &Root,
    deleted: Deleted<'_>,
) -> rusqlite::Result<TrashItem> {
    let mut names: Vec<Vec<u8>> = deleted
        .original
        .split(|b| *b == b'/')
        .map(<[u8]>::to_vec)
        .collect();
    let name = names.pop().unwrap_or_default();
    let parent = original_dir_in(tx, key, root, &names)?;
    Ok(TrashItem {
        id: u64::try_from(deleted.item).unwrap_or_default(),
        name: String::from_utf8_lossy(&name).into_owned(),
        parent: parent.map(|id| id.to_string()),
        kind: if deleted.is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size: (!deleted.is_dir).then_some(deleted.size),
        deleted_at: u64::try_from(deleted.deleted_at).unwrap_or_default(),
    })
}

/// Whether `error`, from moving an entry into or out of the trash, is the
/// kernel refusing a rename across filesystems.
fn across_filesystems(error: &std::io::Error) -> bool {
    rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::XDEV)
}

impl Share {
    /// What `error`, from moving an entry into or out of the trash, answers.
    /// Unlike a move, which a client can turn into a copy, nothing the
    /// client can do clears a rename across filesystems here, so it is not a
    /// `cross-volume` refusal.
    fn trash_failed(&self, error: &std::io::Error) -> Stop<TrashError> {
        if across_filesystems(error) {
            warn!(
                "Share '{}' has an entry on another filesystem than its volume's trash {:?}: {}",
                self.name, self.volume, error
            );
            return TrashError::OtherFilesystem.into();
        }
        self.failed(error).into()
    }

    /// The trash of the share's volume.
    fn open_trash(&self) -> Result<Trash, TrashError> {
        match Trash::open(&self.volume) {
            Ok(Some(trash)) => Ok(trash),
            Ok(None) => {
                warn!(
                    "Share '{}' has no trash: its volume {:?} is not adopted",
                    self.name, self.volume
                );
                Err(TrashError::Unavailable)
            }
            Err(e) => {
                error!("Failed to open the trash of share '{}': {}", self.name, e);
                Err(ShareError::Internal.into())
            }
        }
    }

    /// Move the entry `id` into the trash.
    fn trash(&self, leases: &Leases, holder: i64, id: NodeId) -> Result<TrashItem, TrashError> {
        let root = self.open_root()?;
        let trash = self.open_trash()?;
        let deleted_at = now_secs();
        self.change(|tx| {
            let (names, meta) = self.reach_in(tx, &root, id)?;
            if names.is_empty() {
                return Err(ShareError::WrongKind("the share's root cannot be deleted").into());
            }
            leases
                .check_change_in(tx, &self.key, holder, (&[id], &[]))?
                .map_err(refused)?;
            let trash_name = NodeId::random().to_string();
            root.rename_into(&names, &trash, trash_name.as_bytes())
                .map_err(|e| self.trash_failed(&e))?;
            // Were the store to fail from here, the entry would stay in the
            // trash folder with no record: kept, never purged, and logged.
            let original = names.join(&b'/');
            let is_dir = meta.kind == Kind::Directory;
            let size = if is_dir { 0 } else { meta.size };
            tx.execute(
                "INSERT INTO trash (share, original_path, trash_name, is_dir, size, deleted_by, deleted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    self.key,
                    original,
                    trash_name.as_bytes(),
                    is_dir,
                    i64::try_from(size).unwrap_or(i64::MAX),
                    holder,
                    deleted_at
                ],
            )
            .inspect_err(|e| {
                error!(
                    "Failed to record trash entry {} of share '{}', left unrecorded: {}",
                    trash_name, self.name, e
                );
            })?;
            let item = tx.last_insert_rowid();
            index::retire(tx, &self.key, id)?;
            Ok(item_in(
                tx,
                &self.key,
                &root,
                Deleted {
                    item,
                    original: &original,
                    is_dir,
                    size,
                    deleted_at,
                },
            )?)
        })
    }

    /// The page of the trash after `cursor`, newest first.
    fn list_trash(&self, cursor: Option<u64>, limit: u32) -> Result<TrashPage, TrashError> {
        let limit = limit.clamp(1, MAX_PAGE);
        let cursor = cursor.map_or(i64::MAX, |c| i64::try_from(c).unwrap_or(i64::MAX));
        let root = self.open_root()?;
        let mut items = self
            .store
            .transaction(|tx| {
                let mut stmt = tx.prepare(
                    "SELECT id, original_path, is_dir, size, deleted_at FROM trash
                     WHERE share = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3",
                )?;
                let rows = stmt
                    .query_map(params![self.key, cursor, i64::from(limit) + 1], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, bool>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.into_iter()
                    .map(|(item, original, is_dir, size, deleted_at)| {
                        item_in(
                            tx,
                            &self.key,
                            &root,
                            Deleted {
                                item,
                                original: &original,
                                is_dir,
                                size: u64::try_from(size).unwrap_or_default(),
                                deleted_at,
                            },
                        )
                    })
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(ShareError::from)?;
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        let next_cursor = if more {
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(TrashPage { items, next_cursor })
    }

    /// Restore the trash item `item` into the directory `parent`, or the one
    /// it was deleted from, as `name`, or the name it had.
    fn restore(
        &self,
        leases: &Leases,
        holder: i64,
        item: i64,
        parent: Option<NodeId>,
        name: Option<Vec<u8>>,
    ) -> Result<Node, TrashError> {
        let root = self.open_root()?;
        let trash = self.open_trash()?;
        self.change(|tx| {
            let found = tx
                .query_row(
                    "SELECT original_path, trash_name FROM trash WHERE id = ?1 AND share = ?2",
                    params![item, self.key],
                    |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            let Some((original, trash_name)) = found else {
                return Err(TrashError::NoSuchItem.into());
            };
            match trash.stat(&trash_name) {
                Ok(_) => {}
                Err(e) if crate::vfs::beneath::is_gone(&e) => {
                    // Gone from the trash folder: the record names nothing.
                    tx.execute("DELETE FROM trash WHERE id = ?1", [item])?;
                    return Err(TrashError::NoSuchItem.into());
                }
                Err(e) => {
                    // Kept, record and files, so a purge can still remove
                    // them once the trash folder can be read again.
                    error!(
                        "Failed to reach trash item {} of share '{}': {}",
                        item, self.name, e
                    );
                    return Err(ShareError::Internal.into());
                }
            }
            let original: Vec<Vec<u8>> =
                original.split(|b| *b == b'/').map(<[u8]>::to_vec).collect();
            let (old_name, old_dir) = original.split_last().ok_or(ShareError::Internal)?;
            let name = name.unwrap_or_else(|| old_name.clone());
            let (parent, to) = match parent {
                Some(parent) => (parent, self.directory_in(tx, &root, parent)?),
                None => match original_dir_in(tx, &self.key, &root, old_dir)? {
                    Some(parent) => (parent, old_dir.to_vec()),
                    None => return Err(TrashError::OriginalGone.into()),
                },
            };
            leases
                .check_change_in(tx, &self.key, holder, (&[], &[parent]))?
                .map_err(refused)?;
            root.rename_from(&trash, &trash_name, &to, &name)
                .map_err(|e| self.trash_failed(&e))?;
            tx.execute("DELETE FROM trash WHERE id = ?1", [item])?;
            if let Some(stale) = index::find_child(tx, parent, &name)? {
                index::retire(tx, &self.key, stale)?;
            }
            let id = index::child(tx, &self.key, parent, &name)?;
            let mut names = to;
            names.push(name);
            Ok(self.describe_in(tx, &root, id, &names)?)
        })
    }
}

/// Purge every trash item of `state`'s shares deleted at least `retention`
/// ago, returning how many were purged. An item of a tree no configured
/// share serves now is kept.
///
/// Each item's record is deleted before its files, so a restore racing the
/// purge finds no record rather than half an entry. Files that fail to be
/// removed stay in the trash folder, logged, with no record.
pub fn purge(state: &LocalShares, retention: Duration) -> usize {
    let cutoff = now_secs().saturating_sub(i64::try_from(retention.as_secs()).unwrap_or(i64::MAX));
    let due = state.store.transaction(|tx| {
        let mut stmt = tx.prepare(
            "SELECT id, share, trash_name FROM trash WHERE deleted_at <= ?1 ORDER BY id",
        )?;
        stmt.query_map([cutoff], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    });
    let due = match due {
        Ok(due) => due,
        Err(e) => {
            error!("Failed to read the trash to purge it: {}", e);
            return 0;
        }
    };
    let mut purged = 0;
    for (item, key, trash_name) in due {
        // A tree's key is its share's name, or for a home `home/` and the
        // home's name.
        let name = key.split('/').next().unwrap_or_default();
        let Some(share) = state.shares.get(name) else {
            continue;
        };
        let trash = match Trash::open(&share.volume) {
            Ok(Some(trash)) => trash,
            Ok(None) => continue,
            Err(e) => {
                error!("Failed to open the trash of share '{}': {}", name, e);
                continue;
            }
        };
        match claim(&state.store, item) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                error!("Failed to purge trash item {}: {}", item, e);
                continue;
            }
        }
        match trash.remove(&trash_name) {
            Ok(()) => purged += 1,
            Err(e) if crate::vfs::beneath::is_gone(&e) => purged += 1,
            Err(e) => error!(
                "Failed to remove trash item {} of share '{}', left in the trash folder: {}",
                item, name, e
            ),
        }
    }
    purged
}

/// Delete the record of trash item `item`, if it is still there.
fn claim(store: &crate::db::Store, item: i64) -> Result<bool, crate::db::DbError> {
    store.transaction(|tx: &Transaction<'_>| {
        Ok(tx.execute("DELETE FROM trash WHERE id = ?1", [item])? > 0)
    })
}

/// Purge the trash now and every [`PURGE_INTERVAL`] after, for as long as
/// the server runs. Without a retention the trash is kept forever, and
/// nothing is spawned.
pub fn purge_periodically(state: LocalShares, retention: Option<Duration>) {
    let Some(retention) = retention else {
        info!("Trash retention is 0: the trash is kept forever");
        return;
    };
    tokio::spawn(async move {
        let mut every = tokio::time::interval(PURGE_INTERVAL);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            let state = state.clone();
            match tokio::task::spawn_blocking(move || purge(&state, retention)).await {
                Ok(0) => {}
                Ok(purged) => info!("Purged {} items from the trash", purged),
                Err(e) => error!("The trash purge failed to run: {}", e),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path as FsPath;
    use std::sync::Arc;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};
    use serde::Deserialize;
    use serde_json::json;

    use super::*;
    use crate::config;
    use crate::middleware::MiddlewareConfig;
    use crate::shares::authz;
    use crate::test_utils::{adopted_share_at, share_at};

    #[derive(Debug, Deserialize)]
    struct Got {
        id: String,
        name: String,
    }

    #[derive(Debug, Deserialize)]
    struct Item {
        id: u64,
        name: String,
        parent: Option<String>,
        kind: String,
        size: Option<u64>,
    }

    struct Server {
        client: TestClient<crate::App>,
        tokens: HashMap<String, String>,
        store: Arc<crate::db::Store>,
        shares: HashMap<String, config::Share>,
    }

    /// A server over the share `s`, where each of `grants` holds the access
    /// given.
    fn server(share: config::Share, grants: &[(&str, Access)]) -> Server {
        let auth = crate::auth::testing::service(None, None);
        let mut tokens = HashMap::new();
        for (user, level) in grants {
            tokens.insert(user.to_string(), auth.sign_in_as(user, &[]));
            let target = authz::TargetName::parse(&format!("user:{user}")).unwrap();
            authz::change_grants(auth.store(), |tx, audit| {
                authz::set(
                    tx,
                    audit,
                    &authz::Actor::Cli { uid: 0 },
                    "s",
                    &target,
                    *level,
                    0,
                )
            })
            .unwrap()
            .unwrap();
        }
        let store = auth.store().clone();
        let shares = HashMap::from([("s".to_string(), share)]);
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        Server {
            client: TestClient::new(router.build(app).unwrap()),
            tokens,
            store,
            shares,
        }
    }

    impl Server {
        async fn root(&self, token: &str) -> String {
            let response = self.client.get("/shares/s/root").bearer(token).send().await;
            response.assert_status(StatusCode::OK);
            response.json_at("/id")
        }

        async fn lookup(&self, token: &str, parent: &str, name: &str) -> String {
            let response = self
                .client
                .get(&format!("/shares/s/nodes/{parent}/children/{name}"))
                .bearer(token)
                .send()
                .await;
            response.assert_status(StatusCode::OK);
            response.json_at("/id")
        }

        async fn delete(&self, token: &str, id: &str) -> TestResponse {
            self.client
                .delete(&format!("/shares/s/nodes/{id}"))
                .bearer(token)
                .send()
                .await
        }

        async fn restore(&self, token: &str, item: u64, body: serde_json::Value) -> TestResponse {
            self.client
                .post(&format!("/shares/s/trash/{item}/restore"))
                .bearer(token)
                .json(&body)
                .send()
                .await
        }

        async fn list(&self, token: &str, query: &str) -> TestResponse {
            self.client
                .get(&format!("/shares/s/trash{query}"))
                .bearer(token)
                .send()
                .await
        }
    }

    fn problem(response: &TestResponse, status: StatusCode, kind: &str) {
        response.assert_status(status);
        assert_eq!(response.json_at::<String>("/type"), kind);
    }

    /// The names in the volume's trash folder.
    fn trash_folder(volume: &FsPath) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(volume.join(".stratus/trash"))
            .map(|dir| {
                dir.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[tokio::test]
    async fn test_delete_moves_into_the_trash_and_restore_puts_back() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        let files = share.path.clone();
        std::fs::create_dir_all(files.join("docs/inner")).unwrap();
        std::fs::write(files.join("docs/inner/f.txt"), "f").unwrap();
        std::fs::write(files.join("note.txt"), "note").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let docs = server.lookup(alice, &root, "docs").await;
        let inner = server.lookup(alice, &docs, "inner").await;
        let f = server.lookup(alice, &inner, "f.txt").await;
        let note = server.lookup(alice, &root, "note.txt").await;

        let deleted = server.delete(alice, &docs).await;
        deleted.assert_status(StatusCode::OK);
        let docs_item: Item = deleted.json();
        assert_eq!(
            (
                docs_item.name.as_str(),
                docs_item.parent.as_deref(),
                docs_item.kind.as_str()
            ),
            ("docs", Some(root.as_str()), "directory")
        );
        assert_eq!(docs_item.size, None);
        assert!(!files.join("docs").exists());
        // Kept as it was, as ordinary files.
        let kept = trash_folder(volume.path());
        assert_eq!(kept.len(), 1);
        assert_eq!(
            std::fs::read_to_string(
                volume
                    .path()
                    .join(".stratus/trash")
                    .join(&kept[0])
                    .join("inner/f.txt")
            )
            .unwrap(),
            "f"
        );
        // The IDs went with it.
        for id in [&docs, &f] {
            problem(
                &server
                    .client
                    .get(&format!("/shares/s/nodes/{id}"))
                    .bearer(alice)
                    .send()
                    .await,
                StatusCode::GONE,
                "urn:stratus:problem:stale-node",
            );
        }
        let note_item: Item = server.delete(alice, &note).await.json();
        assert_eq!((note_item.kind.as_str(), note_item.size), ("file", Some(4)));

        // Newest first, a page at a time.
        let first = server.list(alice, "?limit=1").await;
        first.assert_status(StatusCode::OK);
        let page: Vec<Item> = first.json_at("/items");
        assert_eq!(page[0].id, note_item.id);
        let cursor: u64 = first.json_at("/next_cursor");
        let second = server
            .list(alice, &format!("?limit=1&cursor={cursor}"))
            .await;
        let page: Vec<Item> = second.json_at("/items");
        assert_eq!(page[0].id, docs_item.id);
        assert_eq!(second.json_at::<Option<u64>>("/next_cursor"), None);

        // Restored where it was, with new IDs and what was in it.
        let restored = server.restore(alice, docs_item.id, json!({})).await;
        restored.assert_status(StatusCode::OK);
        let restored: Got = restored.json();
        assert_eq!(restored.name, "docs");
        assert_ne!(restored.id, docs);
        assert_eq!(
            std::fs::read_to_string(files.join("docs/inner/f.txt")).unwrap(),
            "f"
        );
        assert_eq!(server.lookup(alice, &root, "docs").await, restored.id);
        server
            .restore(alice, docs_item.id, json!({}))
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let left: Vec<Item> = server.list(alice, "").await.json_at("/items");
        assert_eq!(left.len(), 1);
        assert_eq!(trash_folder(volume.path()).len(), 1);
        server.client.assert_conformance();
    }

    #[tokio::test]
    async fn test_restore_never_replaces_and_takes_a_chosen_place() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        let files = share.path.clone();
        std::fs::create_dir(files.join("d")).unwrap();
        std::fs::create_dir(files.join("other")).unwrap();
        std::fs::write(files.join("d/f.txt"), "old").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let d = server.lookup(alice, &root, "d").await;
        let other = server.lookup(alice, &root, "other").await;
        let f = server.lookup(alice, &d, "f.txt").await;

        let item: Item = server.delete(alice, &f).await.json();
        std::fs::write(files.join("d/f.txt"), "new").unwrap();
        problem(
            &server.restore(alice, item.id, json!({})).await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:name-taken",
        );
        assert_eq!(
            std::fs::read_to_string(files.join("d/f.txt")).unwrap(),
            "new"
        );
        let renamed = server
            .restore(alice, item.id, json!({ "name": "f (restored).txt" }))
            .await;
        renamed.assert_status(StatusCode::OK);
        assert_eq!(
            std::fs::read_to_string(files.join("d/f (restored).txt")).unwrap(),
            "old"
        );

        // Its directory gone, it goes where it is told.
        let g = server.lookup(alice, &d, "f.txt").await;
        let item: Item = server.delete(alice, &g).await.json();
        std::fs::remove_dir_all(files.join("d")).unwrap();
        problem(
            &server.restore(alice, item.id, json!({})).await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:original-location-gone",
        );
        server
            .restore(alice, item.id, json!({ "parent": other }))
            .await
            .assert_status(StatusCode::OK);
        assert_eq!(
            std::fs::read_to_string(files.join("other/f.txt")).unwrap(),
            "new"
        );

        for bad in ["0", "-1", "x"] {
            server
                .client
                .post(&format!("/shares/s/trash/{bad}/restore"))
                .bearer(alice)
                .json(&json!({}))
                .send()
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        server
            .restore(alice, 999, json!({ "name": ".." }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        server.client.assert_conformance();
    }

    #[tokio::test]
    async fn test_deleting_needs_write_an_adopted_volume_and_no_other_lease() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        std::fs::create_dir(share.path.join("d")).unwrap();
        std::fs::write(share.path.join("d/f.txt"), "f").unwrap();
        let server = server(
            share,
            &[
                ("alice", Access::Write),
                ("bob", Access::Write),
                ("carol", Access::Read),
            ],
        );
        let (alice, bob, carol) = (
            &server.tokens["alice"],
            &server.tokens["bob"],
            &server.tokens["carol"],
        );
        let root = server.root(alice).await;
        let d = server.lookup(alice, &root, "d").await;
        let f = server.lookup(alice, &d, "f.txt").await;

        server
            .delete(carol, &f)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .delete(alice, &root)
            .await
            .assert_status(StatusCode::CONFLICT);
        let lease: String = server
            .client
            .post(&format!("/shares/s/nodes/{f}/leases"))
            .bearer(bob)
            .json(&json!({ "mode": "exclusive" }))
            .send()
            .await
            .json_at("/id");
        problem(
            &server.delete(alice, &d).await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:lease-conflict",
        );
        assert!(server.shares["s"].path.join("d/f.txt").is_file());
        server
            .client
            .delete(&format!("/shares/s/leases/{lease}"))
            .bearer(bob)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        let item: Item = server.delete(alice, &d).await.json();

        // Reading may list the trash; restoring needs write.
        server.list(carol, "").await.assert_status(StatusCode::OK);
        server
            .restore(carol, item.id, json!({}))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server.client.assert_conformance();
    }

    #[tokio::test]
    async fn test_a_volume_not_adopted_has_no_trash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let server = server(share_at(dir.path()), &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let f = server.lookup(alice, &root, "f.txt").await;
        problem(
            &server.delete(alice, &f).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:stratus:problem:trash-unavailable",
        );
        assert!(dir.path().join("f.txt").is_file());
        assert!(!dir.path().join(".stratus").exists(), "nothing was adopted");
        server.client.assert_conformance();
    }

    #[tokio::test]
    async fn test_an_item_names_its_directory_by_id_while_it_is_there() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        std::fs::create_dir_all(share.path.join("d/e")).unwrap();
        std::fs::write(share.path.join("d/e/f.txt"), "f").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let d = server.lookup(alice, &root, "d").await;
        let e = server.lookup(alice, &d, "e").await;
        let f = server.lookup(alice, &e, "f.txt").await;

        let f_item: Item = server.delete(alice, &f).await.json();
        assert_eq!(
            (f_item.name.as_str(), f_item.parent.as_deref()),
            ("f.txt", Some(e.as_str()))
        );
        // Its directory deleted after it, nothing is where it was.
        server.delete(alice, &d).await.assert_status(StatusCode::OK);
        let listed: Vec<Item> = server.list(alice, "").await.json_at("/items");
        let f_listed = listed.iter().find(|i| i.id == f_item.id).unwrap();
        assert_eq!(
            (f_listed.name.as_str(), f_listed.parent.as_deref()),
            ("f.txt", None)
        );
        problem(
            &server.restore(alice, f_item.id, json!({})).await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:original-location-gone",
        );
        server.client.assert_conformance();
    }

    /// Changes made outside the server, which the index has not caught up
    /// with, move the listing's `parent` and a restore's answer together.
    #[tokio::test]
    async fn test_listed_parent_and_restore_agree_after_outside_changes() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        let files = share.path.clone();
        std::fs::create_dir_all(files.join("a")).unwrap();
        std::fs::create_dir_all(files.join("b")).unwrap();
        std::fs::write(files.join("a/f.txt"), "f").unwrap();
        std::fs::write(files.join("b/g.txt"), "g").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let a = server.lookup(alice, &root, "a").await;
        let b = server.lookup(alice, &root, "b").await;
        let f = server.lookup(alice, &a, "f.txt").await;
        let g = server.lookup(alice, &b, "g.txt").await;
        let f_item: Item = server.delete(alice, &f).await.json();
        let g_item: Item = server.delete(alice, &g).await.json();
        assert_eq!(f_item.parent.as_deref(), Some(a.as_str()));

        // `a` removed outside the server, still indexed: no `parent`, and
        // the restore agrees.
        std::fs::remove_dir(files.join("a")).unwrap();
        // `b` deleted through the server, so retired, then made again
        // outside it, not yet indexed: a `parent`, and the restore agrees.
        server.delete(alice, &b).await.assert_status(StatusCode::OK);
        std::fs::create_dir(files.join("b")).unwrap();

        let listed: Vec<Item> = server.list(alice, "").await.json_at("/items");
        let parent_of = |id| listed.iter().find(|i| i.id == id).unwrap().parent.clone();
        assert_eq!(parent_of(f_item.id), None);
        let new_b = parent_of(g_item.id).expect("b is there again");
        assert_ne!(new_b, b);
        assert_eq!(server.lookup(alice, &root, "b").await, new_b);

        problem(
            &server.restore(alice, f_item.id, json!({})).await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:original-location-gone",
        );
        server
            .restore(alice, g_item.id, json!({}))
            .await
            .assert_status(StatusCode::OK);
        assert_eq!(std::fs::read_to_string(files.join("b/g.txt")).unwrap(), "g");
        server.client.assert_conformance();
    }

    /// A share folder mounted as a filesystem of its own needs a mount, which
    /// a test cannot make unprivileged: the kernel's EXDEV is fed to the
    /// answer instead.
    #[test]
    fn test_a_trash_on_another_filesystem_is_its_own_refusal() {
        let volume = tempfile::tempdir().unwrap();
        let configured = adopted_share_at(volume.path());
        let share = Share {
            name: "s".to_string(),
            key: "s".to_string(),
            path: configured.path,
            volume: configured.volume,
            journals: configured.journals,
            store: crate::auth::testing::service(None, None).store().clone(),
        };
        let answer = |errno: rustix::io::Errno| share.trash_failed(&std::io::Error::from(errno));
        assert!(matches!(
            answer(rustix::io::Errno::XDEV),
            Stop::Refused(TrashError::OtherFilesystem)
        ));
        assert!(matches!(
            answer(rustix::io::Errno::EXIST),
            Stop::Refused(TrashError::Tree(TreeError::NameTaken))
        ));
    }

    #[tokio::test]
    async fn test_restore_forgets_an_item_only_once_its_files_are_gone() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        std::fs::write(share.path.join("kept.txt"), "k").unwrap();
        std::fs::write(share.path.join("gone.txt"), "g").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let kept = server.lookup(alice, &root, "kept.txt").await;
        let gone = server.lookup(alice, &root, "gone.txt").await;
        let kept: Item = server.delete(alice, &kept).await.json();
        let gone: Item = server.delete(alice, &gone).await.json();

        // A trash folder entry that cannot be reached for any reason but its
        // absence (here ENAMETOOLONG) keeps its record.
        let unreachable = vec![b'x'; 300];
        server
            .store
            .transaction(|tx| {
                tx.execute(
                    "UPDATE trash SET trash_name = ?2 WHERE id = ?1",
                    params![i64::try_from(kept.id).unwrap(), unreachable],
                )
            })
            .unwrap();
        server
            .restore(alice, kept.id, json!({}))
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);

        // One whose files are gone is forgotten.
        let gone_name = server
            .store
            .transaction(|tx| {
                tx.query_row(
                    "SELECT trash_name FROM trash WHERE id = ?1",
                    [i64::try_from(gone.id).unwrap()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
            })
            .unwrap();
        std::fs::remove_file(
            volume
                .path()
                .join(".stratus/trash")
                .join(String::from_utf8(gone_name).unwrap()),
        )
        .unwrap();
        server
            .restore(alice, gone.id, json!({}))
            .await
            .assert_status(StatusCode::NOT_FOUND);

        let left: Vec<Item> = server.list(alice, "").await.json_at("/items");
        assert_eq!(left.iter().map(|i| i.id).collect::<Vec<_>>(), [kept.id]);
    }

    #[tokio::test]
    async fn test_purge_removes_what_outlived_the_retention() {
        let volume = tempfile::tempdir().unwrap();
        let share = adopted_share_at(volume.path());
        std::fs::create_dir_all(share.path.join("old/inner")).unwrap();
        std::fs::write(share.path.join("old/inner/f"), "f").unwrap();
        std::fs::write(share.path.join("new.txt"), "n").unwrap();
        let server = server(share, &[("alice", Access::Write)]);
        let alice = &server.tokens["alice"];
        let root = server.root(alice).await;
        let old = server.lookup(alice, &root, "old").await;
        let new = server.lookup(alice, &root, "new.txt").await;
        let old: Item = server.delete(alice, &old).await.json();
        let new: Item = server.delete(alice, &new).await.json();
        let day = 24 * 60 * 60;
        server
            .store
            .transaction(|tx| {
                tx.execute(
                    "UPDATE trash SET deleted_at = deleted_at - ?2 WHERE id = ?1",
                    params![i64::try_from(old.id).unwrap(), 31 * day],
                )
            })
            .unwrap();

        let state = LocalShares::new(
            server.shares.clone(),
            crate::vfs::backend::LocalFs::new(),
            server.store.clone(),
        );
        let retention = config::TrashConfig { retention_days: 30 }
            .retention()
            .unwrap();
        assert_eq!(purge(&state, retention), 1);
        assert_eq!(purge(&state, retention), 0);
        let left: Vec<Item> = server.list(alice, "").await.json_at("/items");
        assert_eq!(left.iter().map(|i| i.id).collect::<Vec<_>>(), [new.id]);
        assert_eq!(trash_folder(volume.path()).len(), 1);
        assert_eq!(config::TrashConfig { retention_days: 0 }.retention(), None);
    }
}
