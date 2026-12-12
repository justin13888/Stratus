//! The file API: a share's entries addressed by node ID (#19).
//!
//! No operation takes a path. A client starts at a share's root
//! (`/shares/{share}/root`), lists a directory's children a page at a time,
//! or looks one child up by a single name, and every entry it reaches this
//! way comes with an opaque ID it addresses the entry by afterwards. The IDs
//! live in the node index (`index`, in the state store), which holds each
//! reached entry's parent and name; what an entry holds is always read from
//! the filesystem.
//!
//! An entry moved or renamed through the API (`tree`) keeps its ID, and so
//! does everything in it. Otherwise, once the filesystem no longer holds an
//! entry under the parent and name its ID was given for, the ID is retired,
//! with every ID under it, and the share's index epoch moves forward. An
//! unknown or retired ID answers a distinct 410 problem carrying the current
//! epoch, so a client re-resolves what it held from the root, by name.
//!
//! Every response describing an entry carries the share's epoch and the
//! entry's version, which changes whenever its contents or metadata do.
//!
//! Entries are created, and files written, through `writes`; directories are
//! made and entries moved through `tree`, and deleted into the trash through
//! `trash`.

pub mod feed;
pub mod index;
pub mod leases;
pub mod trash;
pub mod tree;
pub mod writes;

use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use kynos::http::etag::ETag;
use kynos::prelude::*;
use kynos::response::range::served::{Conditions, Delivery};
use serde::Serialize;
use tracing::{error, warn};

use super::directory::EntryKind;
use super::file::{AnyMedia, deliver};
use super::{LocalShares, ShareRoot, authorized_share, record_share_request};
use crate::auth::{AccessToken, User};
use crate::db::{DbError, Store};
use crate::errors::ShareError;
use crate::shares::authz::Access;
use crate::vfs::beneath::{self, Kind, Meta, Root};
use index::NodeId;

/// The most children one page lists, and how many it lists when not asked.
pub const MAX_PAGE: u32 = 1000;

/// What a node operation answers when it cannot do what was asked.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum NodeError {
    /// The ID is unknown in the share: it was never issued there, or the
    /// entry it named is gone and it was retired. Resolve the entry again
    /// from the share's root.
    #[error(
        "the node ID is unknown or no longer names an entry; resolve it again from the share's root"
    )]
    #[problem(
        status = 410,
        title = "Stale node ID",
        type = "urn:stratus:problem:stale-node"
    )]
    Stale {
        /// The share's index epoch now.
        #[problem(extension)]
        epoch: u64,
    },

    /// The share's tree is not being watched, so its changes cannot be
    /// streamed.
    #[error("the share's changes cannot be streamed now")]
    #[problem(status = 503, title = "Change feed unavailable")]
    FeedUnavailable,

    /// The ID is not 32 lowercase hexadecimal digits.
    #[error("a node ID is 32 lowercase hexadecimal digits")]
    #[problem(status = 400, title = "Bad node ID")]
    BadId,

    #[error(transparent)]
    #[problem(include)]
    Share(ShareError),
}

impl From<DbError> for ShareError {
    fn from(e: DbError) -> Self {
        error!("The node index failed: {}", e);
        ShareError::Internal
    }
}

/// An entry of a share, as the filesystem describes it now.
#[derive(Debug, Schema, Serialize)]
pub struct Node {
    /// The entry's ID: 32 lowercase hexadecimal digits.
    pub id: String,
    /// The entry's name in its directory; empty for the share's root.
    pub name: String,
    /// Whether it is a file or a directory.
    pub kind: EntryKind,
    /// Its size in bytes, as the filesystem reports it.
    pub size: u64,
    /// When its contents last changed, in seconds since the Unix epoch.
    pub modified: Option<u64>,
    /// Changes whenever the entry's contents or metadata change, or another
    /// entry takes its name. Opaque: compare it, never parse it.
    pub version: String,
    /// The share's index epoch when this was read.
    pub epoch: u64,
}

/// One page of a directory's children, in the byte order of their names.
#[derive(Debug, Schema, Serialize)]
pub struct Children {
    /// The directory itself.
    pub directory: Node,
    /// Its children on this page. Symlinks, special files, and entries whose
    /// name is not UTF-8 are never served, so they are left out.
    pub entries: Vec<Node>,
    /// Where the next page starts, to send back as `cursor`; absent on the
    /// last page.
    pub next_cursor: Option<String>,
}

/// What a node's path captures.
#[derive(Schema, PathParams)]
pub struct NodePath {
    /// The share's configured name.
    pub share: String,
    /// The node's ID.
    pub id: String,
}

/// What a child's path captures.
#[derive(Schema, PathParams)]
pub struct ChildPath {
    /// The share's configured name.
    pub share: String,
    /// The directory's node ID.
    pub id: String,
    /// One name in that directory.
    pub name: String,
}

/// Which page of children to list.
#[derive(QueryParams)]
pub struct Page {
    /// The `next_cursor` of the previous page; absent for the first.
    pub cursor: Option<String>,
    /// How many children to list at most.
    #[param(default = MAX_PAGE)]
    #[schema(minimum = 1, maximum = 1000)]
    pub limit: u32,
}

/// Describes the root directory of a share, and gives its ID.
#[kynos::get("/shares/{share}/root")]
pub async fn get_root(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(root): Path<ShareRoot>,
) -> Result<Json<Node>, NodeError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &root.share).await?;
        blocking(move || {
            let id = share.store.transaction(|tx| index::root(tx, &share.key))?;
            share.describe(id, &[])
        })
        .await
    }
    .await;
    record_share_request(&state, &root.share, 0, result.is_ok());
    result.map(Json)
}

/// Describes an entry of a share.
#[kynos::get("/shares/{share}/nodes/{id}")]
pub async fn get_node(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
) -> Result<Json<Node>, NodeError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &node.share).await?;
        let id = parse_id(&node.id)?;
        blocking(move || {
            let names = share.names(id)?;
            share.describe(id, &names)
        })
        .await
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(Json)
}

/// Lists a page of a directory's children.
#[kynos::get("/shares/{share}/nodes/{id}/children")]
pub async fn list_children(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
    Query(page): Query<Page>,
) -> Result<Json<Children>, NodeError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &node.share).await?;
        let id = parse_id(&node.id)?;
        blocking(move || share.children(id, page.cursor.as_deref(), page.limit)).await
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(Json)
}

/// Looks up one child of a directory by its name, and gives its ID.
///
/// The name is compared byte for byte: case and Unicode normalization
/// matter.
#[kynos::get("/shares/{share}/nodes/{id}/children/{name}")]
pub async fn lookup_child(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(child): Path<ChildPath>,
) -> Result<Json<Node>, NodeError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &child.share).await?;
        let id = parse_id(&child.id)?;
        crate::names::check(OsStr::new(&child.name))
            .map_err(|invalid| ShareError::BadPath(invalid.reason()))?;
        let name = child.name.clone().into_bytes();
        blocking(move || share.lookup(id, name)).await
    }
    .await;
    record_share_request(&state, &child.share, 0, result.is_ok());
    result.map(Json)
}

/// Reads a file's contents.
///
/// Honours `Range` for a single range, and the conditional request fields;
/// the `ETag` is the file's version. A `HEAD` is answered by this operation
/// without its content.
#[kynos::get("/shares/{share}/nodes/{id}/content")]
pub async fn read_content(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
    conditions: Conditions,
) -> Result<Delivery<AnyMedia>, NodeError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &node.share).await?;
        let id = parse_id(&node.id)?;
        let (file, meta, name) = blocking(move || share.open_file(id)).await?;
        let modified = meta
            .modified
            .map(|secs| UNIX_EPOCH + Duration::from_secs(secs));
        let delivery = deliver(
            tokio::fs::File::from_std(file),
            meta.size,
            &name,
            Some(ETag::strong(meta.version)),
            modified,
            &conditions,
        )
        .await
        .map_err(|e| {
            warn!("Failed to read node {}: {}", id, e);
            ShareError::Internal
        })?;
        Ok::<_, NodeError>((meta.size, delivery))
    }
    .await;
    let bytes_served = result.as_ref().map_or(0, |(len, _)| *len);
    record_share_request(&state, &node.share, bytes_served, result.is_ok());
    result.map(|(_, delivery)| delivery)
}

fn parse_id(text: &str) -> Result<NodeId, NodeError> {
    text.parse().map_err(|_| NodeError::BadId)
}

/// Run the blocking `f`, which reads the filesystem and the state store, off
/// the async runtime's workers.
async fn blocking<T: Send + 'static, E: From<ShareError> + Send + 'static>(
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        error!("A node operation failed to run: {}", e);
        E::from(ShareError::Internal)
    })?
}

/// A share the caller may read, with what a node operation needs of it.
struct Share {
    /// The share's configured name.
    name: String,
    /// What the node index keys this share's entries by ([`index_key`]).
    key: String,
    path: PathBuf,
    /// The root of the share's volume, whose reserved folder holds its trash.
    volume: PathBuf,
    /// Where the share's write journals are kept.
    journals: PathBuf,
    store: Arc<Store>,
}

/// What the node index keys the entries of the share `name`, served from
/// `path`, by: its name, or for the home share, `home/` and the caller's
/// home, so no two homes share a root, an ID or an epoch.
///
/// No configured share's name holds a `/`, so no key of a home is a share's.
pub(crate) fn index_key(state: &LocalShares, name: &str, path: &std::path::Path) -> String {
    match state.shares.get(name) {
        Some(share) if share.homes => {
            // A home is named by its file name, which the name policy
            // accepted and the homes table holds as text.
            home_key(
                name,
                &path.file_name().unwrap_or_default().to_string_lossy(),
            )
        }
        _ => name.to_string(),
    }
}

/// The index key of the home `home` in the home share `name`.
fn home_key(name: &str, home: &str) -> String {
    format!("{name}/{home}")
}

impl Share {
    async fn authorize(state: &LocalShares, user: &User, name: &str) -> Result<Self, ShareError> {
        Self::authorize_for(state, user, name, Access::Read).await
    }

    /// The share `name`, where `user` holds `access` on it.
    async fn authorize_for(
        state: &LocalShares,
        user: &User,
        name: &str,
        access: Access,
    ) -> Result<Self, ShareError> {
        let share = authorized_share(state, user, name, access).await?;
        Ok(Self {
            name: name.to_string(),
            key: index_key(state, name, &share.path),
            path: share.path,
            volume: share.volume,
            journals: share.journals,
            store: state.store.clone(),
        })
    }

    fn open_root(&self) -> Result<Root, NodeError> {
        Root::open(&self.path).map_err(|e| {
            error!(
                "Failed to open share '{}' at {:?}: {}",
                self.name, self.path, e
            );
            NodeError::Share(ShareError::Internal)
        })
    }

    /// The names leading to `id` from the root, or the stale-ID error.
    fn names(&self, id: NodeId) -> Result<Vec<Vec<u8>>, NodeError> {
        let found = self.store.transaction(|tx| {
            Ok(match index::path(tx, &self.key, id)? {
                Some(names) => Ok(names),
                None => Err(index::epoch(tx, &self.key)?),
            })
        });
        found
            .map_err(ShareError::from)?
            .map_err(|epoch| NodeError::Stale { epoch })
    }

    /// Retire `id`, whose entry the filesystem no longer serves, and answer
    /// with the stale-ID error.
    fn retire(&self, id: NodeId) -> NodeError {
        let retired = self.store.transaction(|tx| {
            index::retire(tx, &self.key, id)?;
            index::epoch(tx, &self.key)
        });
        match retired {
            Ok(epoch) => NodeError::Stale { epoch },
            Err(e) => ShareError::from(e).into(),
        }
    }

    /// What `error`, from reaching the entry of `id`, answers: the stale-ID
    /// error where the filesystem no longer holds it, else a server failure.
    fn unreachable(&self, id: NodeId, error: &std::io::Error) -> NodeError {
        if beneath::is_gone(error) {
            self.retire(id)
        } else {
            error!(
                "Failed to reach node {} of share '{}': {}",
                id, self.name, error
            );
            ShareError::Internal.into()
        }
    }

    fn epoch(&self) -> Result<u64, NodeError> {
        Ok(self
            .store
            .transaction(|tx| index::epoch(tx, &self.key))
            .map_err(ShareError::from)?)
    }

    /// Describe the entry of `id`, which `names` lead to.
    fn describe(&self, id: NodeId, names: &[Vec<u8>]) -> Result<Node, NodeError> {
        let meta = match self.open_root()?.stat(names) {
            Ok(meta) => meta,
            Err(e) => return Err(self.unreachable(id, &e)),
        };
        let name = names.last().map(Vec::as_slice).unwrap_or_default();
        match node(id, name, meta, self.epoch()?) {
            Some(node) => Ok(node),
            None => Err(self.retire(id)),
        }
    }

    /// Open the file of `id` for reading, with what the filesystem says of
    /// it and its name.
    fn open_file(&self, id: NodeId) -> Result<(std::fs::File, Meta, String), NodeError> {
        let names = self.names(id)?;
        match self.open_root()?.open_file(&names) {
            Ok(Ok((file, meta))) => {
                let name = names.last().map(Vec::as_slice).unwrap_or_default();
                Ok((file, meta, String::from_utf8_lossy(name).into_owned()))
            }
            Ok(Err(meta)) if meta.kind == Kind::Directory => {
                Err(ShareError::WrongKind("the node is a directory, not a file").into())
            }
            Ok(Err(_)) => Err(self.retire(id)),
            Err(e) => Err(self.unreachable(id, &e)),
        }
    }

    /// The page of the children of `id` after `cursor`, indexing every child
    /// the directory holds and retiring every indexed one it does not.
    fn children(
        &self,
        id: NodeId,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<Children, NodeError> {
        let names = self.names(id)?;
        let (meta, mut entries) = match self.open_root()?.read_dir(&names) {
            Ok(Ok(listed)) => listed,
            Ok(Err(meta)) if meta.kind == Kind::File => {
                return Err(ShareError::WrongKind("the node is a file, not a directory").into());
            }
            Ok(Err(_)) => return Err(self.retire(id)),
            Err(e) => return Err(self.unreachable(id, &e)),
        };
        entries.retain(|e| e.meta.kind != Kind::Other && std::str::from_utf8(&e.name).is_ok());
        entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

        let served: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
        let (ids, epoch) = self
            .store
            .transaction(|tx| {
                let ids = index::sync_children(tx, &self.key, id, &served)?;
                Ok((ids, index::epoch(tx, &self.key)?))
            })
            .map_err(ShareError::from)?;

        let start = cursor.map_or(0, |cursor| {
            entries.partition_point(|e| e.name.as_slice() <= cursor.as_bytes())
        });
        let limit = usize::try_from(limit.clamp(1, MAX_PAGE)).unwrap_or(usize::MAX);
        let end = start.saturating_add(limit).min(entries.len());
        let page = entries[start..end]
            .iter()
            .zip(&ids[start..end])
            .filter_map(|(entry, id)| node(*id, &entry.name, entry.meta.clone(), epoch))
            .collect();
        let next_cursor = (end < entries.len())
            .then(|| String::from_utf8_lossy(&entries[end - 1].name).into_owned());

        let name = names.last().map(Vec::as_slice).unwrap_or_default();
        let directory = node(id, name, meta, epoch).ok_or(ShareError::Internal)?;
        Ok(Children {
            directory,
            entries: page,
            next_cursor,
        })
    }

    /// The child `name` of the directory `id`, indexing it.
    fn lookup(&self, id: NodeId, name: Vec<u8>) -> Result<Node, NodeError> {
        let mut names = self.names(id)?;
        let root = self.open_root()?;
        match root.stat(&names) {
            Ok(meta) if meta.kind == Kind::Directory => {}
            Ok(meta) if meta.kind == Kind::File => {
                return Err(ShareError::WrongKind("the node is a file, not a directory").into());
            }
            Ok(_) => return Err(self.retire(id)),
            Err(e) => return Err(self.unreachable(id, &e)),
        }
        names.push(name);
        let name = names.last().expect("a name was just pushed");
        let not_found = || -> Result<Node, NodeError> {
            // An entry the filesystem no longer holds keeps no ID.
            self.store
                .transaction(|tx| {
                    if let Some(gone) = index::find_child(tx, id, name)? {
                        index::retire(tx, &self.key, gone)?;
                    }
                    Ok(())
                })
                .map_err(ShareError::from)?;
            Err(ShareError::PathNotFound.into())
        };
        let meta = match root.stat(&names) {
            Ok(meta) if meta.kind != Kind::Other => meta,
            Ok(_) => return not_found(),
            Err(e) if beneath::is_gone(&e) => return not_found(),
            Err(e) => {
                error!("Failed to look up a child of node {}: {}", id, e);
                return Err(ShareError::Internal.into());
            }
        };
        let (child, epoch) = self
            .store
            .transaction(|tx| {
                let child = index::child(tx, &self.key, id, name)?;
                Ok((child, index::epoch(tx, &self.key)?))
            })
            .map_err(ShareError::from)?;
        node(child, name, meta, epoch).ok_or_else(|| ShareError::Internal.into())
    }
}

/// `id`'s entry as the API describes it, or none where it is not one the API
/// serves.
fn node(id: NodeId, name: &[u8], meta: Meta, epoch: u64) -> Option<Node> {
    let kind = match meta.kind {
        Kind::File => EntryKind::File,
        Kind::Directory => EntryKind::Directory,
        Kind::Other => return None,
    };
    Some(Node {
        id: id.to_string(),
        name: std::str::from_utf8(name).ok()?.to_string(),
        kind,
        size: meta.size,
        modified: meta.modified,
        version: meta.version,
        epoch,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};
    use serde::Deserialize;

    use super::*;
    use crate::config;
    use crate::middleware::MiddlewareConfig;
    use crate::shares::authz;
    use crate::test_utils::share_at;

    #[derive(Debug, Clone, Deserialize)]
    struct Got {
        id: String,
        name: String,
        kind: String,
        size: u64,
        version: String,
        epoch: u64,
    }

    /// A server over `shares`, and a client signed in as alice, who may read
    /// every share named in `granted`.
    fn client(shares: HashMap<String, config::Share>, granted: &[&str]) -> TestClient<crate::App> {
        let auth = crate::auth::testing::service(None, None);
        let token = auth.sign_in_as("alice", &[]);
        for share in granted {
            let target = authz::TargetName::parse("user:alice").unwrap();
            authz::change_grants(auth.store(), |tx, audit| {
                authz::set(
                    tx,
                    audit,
                    &authz::Actor::Cli { uid: 0 },
                    share,
                    &target,
                    Access::Read,
                    0,
                )
            })
            .unwrap()
            .unwrap();
        }
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        TestClient::new(router.build(app).unwrap())
            .with_default_header("authorization", &format!("Bearer {token}"))
    }

    /// A client of one share `s` over `dir`, which alice may read.
    fn one(dir: &std::path::Path) -> TestClient<crate::App> {
        client(HashMap::from([("s".to_string(), share_at(dir))]), &["s"])
    }

    async fn get(client: &TestClient<crate::App>, uri: &str) -> TestResponse {
        client.get(uri).send().await
    }

    async fn root(client: &TestClient<crate::App>) -> Got {
        let response = get(client, "/shares/s/root").await;
        response.assert_status(StatusCode::OK);
        response.json()
    }

    async fn lookup(client: &TestClient<crate::App>, parent: &str, name: &str) -> Got {
        let response = get(client, &format!("/shares/s/nodes/{parent}/children/{name}")).await;
        response.assert_status(StatusCode::OK);
        response.json()
    }

    fn names(response: &TestResponse) -> Vec<String> {
        response
            .json_at::<Vec<Got>>("/entries")
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    /// The epoch a stale-ID answer carries, checking it is one.
    fn stale_epoch(response: &TestResponse) -> u64 {
        response.assert_status(StatusCode::GONE);
        assert_eq!(
            response.json_at::<String>("/type"),
            "urn:stratus:problem:stale-node"
        );
        response.json_at("/epoch")
    }

    #[tokio::test]
    async fn test_walks_a_share_by_ids() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "guide").unwrap();
        std::fs::write(dir.path().join("readme.md"), "# hi").unwrap();
        std::fs::write(dir.path().join("Zeta"), "z").unwrap();
        let client = one(dir.path());

        let share = root(&client).await;
        assert_eq!(
            (share.name.as_str(), share.kind.as_str()),
            ("", "directory")
        );
        assert_eq!(share.id.len(), 32);
        assert_eq!(root(&client).await.id, share.id, "the root keeps its ID");

        let listing = get(&client, &format!("/shares/s/nodes/{}/children", share.id)).await;
        listing
            .assert_status(StatusCode::OK)
            .assert_content_type("application/json");
        // Byte order: uppercase before lowercase, directories not first.
        assert_eq!(names(&listing), ["Zeta", "docs", "readme.md"]);
        assert_eq!(listing.json_at::<String>("/directory/id"), share.id);
        assert_eq!(listing.json_at::<Option<String>>("/next_cursor"), None);
        let entries: Vec<Got> = listing.json_at("/entries");
        assert_eq!(entries[1].kind, "directory");
        assert_eq!((entries[2].kind.as_str(), entries[2].size), ("file", 4));
        assert!(entries.iter().all(|e| e.epoch == share.epoch));

        // A lookup and a listing give one entry the same ID.
        let docs = lookup(&client, &share.id, "docs").await;
        assert_eq!(docs.id, entries[1].id);
        let guide = lookup(&client, &docs.id, "guide.md").await;
        let described = get(&client, &format!("/shares/s/nodes/{}", guide.id)).await;
        described.assert_status(StatusCode::OK);
        assert_eq!(described.json::<Got>().version, guide.version);

        let content = get(&client, &format!("/shares/s/nodes/{}/content", guide.id)).await;
        content
            .assert_status(StatusCode::OK)
            .assert_content_type("text/markdown")
            .assert_header("etag", &format!("\"{}\"", guide.version));
        assert_eq!(content.text(), "guide");

        // Names are compared byte for byte.
        get(
            &client,
            &format!("/shares/s/nodes/{}/children/README.md", share.id),
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_lists_children_a_page_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c", "d", "e"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let client = one(dir.path());
        let share = root(&client).await;
        let base = format!("/shares/s/nodes/{}/children", share.id);

        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..3 {
            let uri = match &cursor {
                Some(cursor) => format!("{base}?limit=2&cursor={cursor}"),
                None => format!("{base}?limit=2"),
            };
            let page = get(&client, &uri).await;
            page.assert_status(StatusCode::OK);
            seen.extend(names(&page));
            cursor = page.json_at("/next_cursor");
        }
        assert_eq!(seen, ["a", "b", "c", "d", "e"]);
        assert_eq!(cursor, None);

        for limit in ["0", "1001", "x"] {
            get(&client, &format!("{base}?limit={limit}"))
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        client.assert_conformance();
    }

    /// An ID whose entry is gone is retired, with everything under it, and
    /// answers the stale-ID problem with an epoch past the one it was issued
    /// in; the entry can be found again by name.
    #[tokio::test]
    async fn test_stale_ids_answer_with_the_current_epoch() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("old")).unwrap();
        std::fs::write(dir.path().join("old/f.txt"), "f").unwrap();
        let client = one(dir.path());
        let share = root(&client).await;
        let old = lookup(&client, &share.id, "old").await;
        let file = lookup(&client, &old.id, "f.txt").await;

        std::fs::rename(dir.path().join("old"), dir.path().join("new")).unwrap();
        let epoch = stale_epoch(&get(&client, &format!("/shares/s/nodes/{}", old.id)).await);
        assert!(epoch > old.epoch);
        // Retiring the directory retired what was under it.
        assert_eq!(
            stale_epoch(&get(&client, &format!("/shares/s/nodes/{}/content", file.id)).await),
            epoch
        );

        let new = lookup(&client, &share.id, "new").await;
        assert_ne!(new.id, old.id);
        assert_eq!(new.epoch, epoch);
        let again = lookup(&client, &new.id, "f.txt").await;
        assert_eq!(
            again.version, file.version,
            "the file itself did not change"
        );

        // An ID never issued is stale too; one that is not an ID is refused.
        stale_epoch(
            &get(
                &client,
                &format!("/shares/s/nodes/{}", index::NodeId::random()),
            )
            .await,
        );
        get(&client, "/shares/s/nodes/not-an-id")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
    }

    /// A listing retires the IDs of children the directory no longer holds.
    #[tokio::test]
    async fn test_listing_retires_what_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("gone.txt"), "x").unwrap();
        let client = one(dir.path());
        let share = root(&client).await;
        let gone = lookup(&client, &share.id, "gone.txt").await;
        std::fs::remove_file(dir.path().join("gone.txt")).unwrap();

        let listing = get(&client, &format!("/shares/s/nodes/{}/children", share.id)).await;
        assert!(names(&listing).is_empty());
        let epoch: u64 = listing.json_at("/directory/epoch");
        assert!(epoch > gone.epoch);
        assert_eq!(
            stale_epoch(&get(&client, &format!("/shares/s/nodes/{}", gone.id)).await),
            epoch
        );
    }

    /// An ID is known only in the share that issued it.
    #[tokio::test]
    async fn test_ids_do_not_cross_shares() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::write(a.path().join("f"), "a").unwrap();
        let shares = HashMap::from([
            ("s".to_string(), share_at(a.path())),
            ("t".to_string(), share_at(b.path())),
        ]);
        let client = client(shares, &["s", "t"]);
        let share = root(&client).await;
        let f = lookup(&client, &share.id, "f").await;
        stale_epoch(&get(&client, &format!("/shares/t/nodes/{}", f.id)).await);
        stale_epoch(&get(&client, &format!("/shares/t/nodes/{}/content", f.id)).await);
    }

    #[tokio::test]
    async fn test_ranged_and_conditional_reads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("data.txt"), "abcdefghij").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        let client = one(dir.path());
        let share = root(&client).await;
        let data = lookup(&client, &share.id, "data.txt").await;
        let dir_node = lookup(&client, &share.id, "dir").await;
        let content = format!("/shares/s/nodes/{}/content", data.id);

        let part = client
            .get(&content)
            .header("range", "bytes=0-4")
            .send()
            .await;
        part.assert_status(StatusCode::PARTIAL_CONTENT)
            .assert_part(0, 4, 10);
        assert_eq!(part.text(), "abcde");
        client
            .get(&content)
            .header("range", "bytes=100-200")
            .send()
            .await
            .assert_status(StatusCode::RANGE_NOT_SATISFIABLE);
        client
            .get(&content)
            .header("if-none-match", &format!("\"{}\"", data.version))
            .send()
            .await
            .assert_status(StatusCode::NOT_MODIFIED);
        client
            .head(&content)
            .send()
            .await
            .assert_status(StatusCode::OK)
            .assert_header("content-length", "10");

        // Contents of a directory, and children of a file, are the wrong kind.
        get(&client, &format!("/shares/s/nodes/{}/content", dir_node.id))
            .await
            .assert_status(StatusCode::CONFLICT);
        get(&client, &format!("/shares/s/nodes/{}/children", data.id))
            .await
            .assert_status(StatusCode::CONFLICT);
        get(&client, &format!("/shares/s/nodes/{}/children/x", data.id))
            .await
            .assert_status(StatusCode::CONFLICT);
        client.assert_conformance();
    }

    /// Symlinks, wherever they point, and names that are not UTF-8 are never
    /// served; a name the policy refuses is refused before anything is read.
    #[tokio::test]
    async fn test_serves_nothing_the_policy_does_not() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "outside").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("ok.txt"), "ok").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        std::os::unix::fs::symlink("sub", dir.path().join("inner")).unwrap();
        std::fs::write(
            dir.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9")),
            "latin-1",
        )
        .unwrap();
        let client = one(dir.path());
        let share = root(&client).await;

        let listing = get(&client, &format!("/shares/s/nodes/{}/children", share.id)).await;
        assert_eq!(names(&listing), ["ok.txt", "sub"]);
        for name in ["escape", "inner"] {
            get(
                &client,
                &format!("/shares/s/nodes/{}/children/{name}", share.id),
            )
            .await
            .assert_status(StatusCode::NOT_FOUND);
        }
        for name in ["..", ".", "sub%2Fx", "a%00b"] {
            get(
                &client,
                &format!("/shares/s/nodes/{}/children/{name}", share.id),
            )
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        }
        client.assert_conformance();
    }

    /// The node API is the share's like every other: a share alice holds no
    /// grant on is one that does not exist.
    #[tokio::test]
    async fn test_ungranted_shares_are_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let client = client(
            HashMap::from([("s".to_string(), share_at(dir.path()))]),
            &[],
        );
        get(&client, "/shares/s/root")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        get(
            &client,
            &format!("/shares/s/nodes/{}", index::NodeId::random()),
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
        client
            .get("/shares/s/root")
            .bearer("stratus_at_not-a-token")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client.assert_conformance();
    }

    /// Each user's home is its own tree in the node index: its own root, IDs
    /// nobody else's home knows, and an epoch no other home moves.
    #[tokio::test]
    async fn test_each_home_is_its_own_tree() {
        let dir = tempfile::tempdir().unwrap();
        let shares = HashMap::from([(
            config::HOME_SHARE.to_string(),
            crate::test_utils::homes_at(dir.path()),
        )]);
        let auth = crate::auth::testing::service(None, None);
        let alice = auth.sign_in_as("alice", &[]);
        let bob = auth.sign_in_as("bob", &[]);
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        let client = TestClient::new(router.build(app).unwrap());
        let get_as = |token: &str, uri: String| {
            let request = client.get(&uri).bearer(token);
            async move { request.send().await }
        };
        let root_of = |token: &str| {
            let request = client.get("/shares/home/root").bearer(token);
            async move {
                let response = request.send().await;
                response.assert_status(StatusCode::OK);
                response.json::<Got>()
            }
        };

        let alice_root = root_of(&alice).await;
        let bob_root = root_of(&bob).await;
        assert_ne!(alice_root.id, bob_root.id);
        std::fs::write(dir.path().join("alice/notes.txt"), "mine").unwrap();
        let notes = get_as(
            &alice,
            format!("/shares/home/nodes/{}/children/notes.txt", alice_root.id),
        )
        .await;
        notes.assert_status(StatusCode::OK);
        let notes: Got = notes.json();

        // Bob's home knows none of alice's IDs, her root included.
        for id in [&alice_root.id, &notes.id] {
            stale_epoch(&get_as(&bob, format!("/shares/home/nodes/{id}")).await);
            stale_epoch(&get_as(&bob, format!("/shares/home/nodes/{id}/content")).await);
        }
        // Retiring one of bob's IDs moves his epoch, not alice's, and leaves
        // her IDs known.
        std::fs::write(dir.path().join("bob/gone.txt"), "x").unwrap();
        let gone: Got = get_as(
            &bob,
            format!("/shares/home/nodes/{}/children/gone.txt", bob_root.id),
        )
        .await
        .json();
        std::fs::remove_file(dir.path().join("bob/gone.txt")).unwrap();
        let bob_epoch = stale_epoch(&get_as(&bob, format!("/shares/home/nodes/{}", gone.id)).await);
        assert!(bob_epoch > gone.epoch);
        let still = get_as(&alice, format!("/shares/home/nodes/{}", notes.id)).await;
        still.assert_status(StatusCode::OK);
        assert_eq!(still.json::<Got>().epoch, notes.epoch);
        client.assert_conformance();
    }
}
