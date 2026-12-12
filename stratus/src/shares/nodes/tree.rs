//! Changing a share's tree by node ID: creating directories, and moving or
//! renaming entries (#8).
//!
//! Every change needs `write` on the share and never replaces anything: a
//! name already taken where it would put an entry is refused, atomically,
//! by the filesystem (`RENAME_NOREPLACE`, `mkdirat`). An entry is moved only
//! within its share, and only within one filesystem: the share's volume.
//!
//! A change runs as an exclusive subtree lease its caller takes and releases
//! at once (`Leases::check_change_in`): it is refused while another user's
//! live exclusive lease covers what it moves, or the directory it adds to.
//! The check, the change on the filesystem, and the index update it implies
//! are one transaction on the state store, so no lease is granted between
//! the check and the change. A moved entry keeps its ID, and so does
//! everything in it.

use std::ffi::OsStr;

use kynos::prelude::*;
use rusqlite::Transaction;
use serde::Deserialize;
use tracing::{error, info};

use super::index::{self, NodeId};
use super::{Node, NodeError, NodePath, Share, blocking, node, parse_id};
use crate::auth::AccessToken;
use crate::errors::ShareError;
use crate::leases::{Leases, Refusal};
use crate::shares::authz::Access;
use crate::shares::{LocalShares, record_share_request};
use crate::vfs::beneath::{self, Kind, Meta, Root};

/// What a change to a share's tree answers when it cannot make it.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum TreeError {
    /// Something already has the name in the destination directory. Nothing
    /// is ever replaced: choose another name, or move what is there first.
    #[error("the name is already taken in that directory")]
    #[problem(
        status = 409,
        title = "Name taken",
        type = "urn:stratus:problem:name-taken"
    )]
    NameTaken,

    /// The entry and the directory it would move to are on different
    /// filesystems, which a move cannot cross.
    #[error("the entry and its destination are on different volumes; copy it instead")]
    #[problem(
        status = 409,
        title = "Cross-volume move",
        type = "urn:stratus:problem:cross-volume"
    )]
    CrossVolume,

    /// Another user's live exclusive lease covers what the change would
    /// move, or the directory it would add to.
    #[error(
        "another user's live lease covers what this would change; try again once it is released or expires"
    )]
    #[problem(
        status = 409,
        title = "Lease conflict",
        type = "urn:stratus:problem:lease-conflict"
    )]
    LeaseConflict,

    #[error(transparent)]
    #[problem(include)]
    Node(NodeError),
}

/// What creating a directory takes.
#[derive(Debug, Schema, Deserialize)]
pub struct NewDirectory {
    /// The new directory's name: one name the name policy accepts.
    pub name: String,
}

/// What moving or renaming an entry takes.
#[derive(Debug, Schema, Deserialize)]
pub struct Destination {
    /// The ID of the directory to move the entry into: the one it is in, to
    /// rename it in place.
    pub parent: String,
    /// Its name there: one name the name policy accepts.
    pub name: String,
}

/// What creating a directory answers with.
#[derive(Reply)]
pub enum DirectoryCreated {
    /// The directory was created.
    #[reply(status = 201, description = "the directory was created")]
    Created(Node),
}

/// Creates a directory in a directory.
#[kynos::post("/shares/{share}/nodes/{id}/children")]
pub async fn create_directory(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
    Json(request): Json<NewDirectory>,
) -> Result<DirectoryCreated, TreeError> {
    let result = async {
        let share = Share::authorize_for(&state, &caller.user, &node.share, Access::Write).await?;
        let parent = parse_id(&node.id)?;
        let name = checked_name(&request.name)?;
        let leases = state.leases.clone();
        let holder = caller.user.id;
        let created = blocking(move || share.mkdir(&leases, holder, parent, name)).await?;
        info!(
            "User {:?} created directory {} in share '{}'",
            caller.user.username, created.id, node.share
        );
        Ok::<_, TreeError>(created)
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(DirectoryCreated::Created)
}

/// Moves or renames an entry, keeping its ID.
///
/// A directory moves with everything in it, which keeps its IDs too. The
/// share's root cannot be moved, and a directory cannot be moved into itself.
#[kynos::post("/shares/{share}/nodes/{id}/move")]
pub async fn move_node(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
    Json(request): Json<Destination>,
) -> Result<Json<Node>, TreeError> {
    let result = async {
        let share = Share::authorize_for(&state, &caller.user, &node.share, Access::Write).await?;
        let id = parse_id(&node.id)?;
        let parent = parse_id(&request.parent)?;
        let name = checked_name(&request.name)?;
        let leases = state.leases.clone();
        let holder = caller.user.id;
        let moved = blocking(move || share.move_to(&leases, holder, id, parent, name)).await?;
        info!(
            "User {:?} moved node {} in share '{}'",
            caller.user.username, moved.id, node.share
        );
        Ok::<_, TreeError>(moved)
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(Json)
}

/// `name`, where it is one name the policy accepts.
pub(super) fn checked_name(name: &str) -> Result<Vec<u8>, ShareError> {
    crate::names::check(OsStr::new(name))
        .map_err(|invalid| ShareError::BadPath(invalid.reason()))?;
    Ok(name.as_bytes().to_vec())
}

/// Why a change inside the state store's transaction stopped: the store
/// failed, which rolls the transaction back, or the change was refused with
/// `E`, which commits what the refusal found (an ID retired as stale).
pub(super) enum Stop<E = TreeError> {
    Store(rusqlite::Error),
    Refused(E),
}

impl<E> From<rusqlite::Error> for Stop<E> {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(e)
    }
}

impl From<TreeError> for Stop {
    fn from(e: TreeError) -> Self {
        Self::Refused(e)
    }
}

impl From<NodeError> for Stop {
    fn from(e: NodeError) -> Self {
        Self::Refused(e.into())
    }
}

impl From<ShareError> for Stop {
    fn from(e: ShareError) -> Self {
        Self::Refused(e.into())
    }
}

/// What a refusal of the lease check answers.
pub(super) fn refused(refusal: Refusal) -> TreeError {
    match refusal {
        Refusal::Conflict => TreeError::LeaseConflict,
        other => {
            error!("A tree change was refused unexpectedly: {}", other);
            ShareError::Internal.into()
        }
    }
}

/// The refusal `error`, from changing the filesystem, answers, where it is
/// one the caller can act on rather than a failure of the server.
fn refusal_of(error: &std::io::Error) -> Option<TreeError> {
    match rustix::io::Errno::from_io_error(error)? {
        rustix::io::Errno::EXIST | rustix::io::Errno::NOTEMPTY => Some(TreeError::NameTaken),
        rustix::io::Errno::XDEV => Some(TreeError::CrossVolume),
        _ => None,
    }
}

impl Share {
    /// Run `f` in one transaction on the state store.
    pub(super) fn change<T, E: From<ShareError>>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, Stop<E>>,
    ) -> Result<T, E> {
        let mut stopped = None;
        let done = self.store.transaction(|tx| match f(tx) {
            Ok(value) => Ok(Some(value)),
            Err(Stop::Refused(e)) => {
                stopped = Some(e);
                Ok(None)
            }
            Err(Stop::Store(e)) => Err(e),
        });
        match done {
            Ok(Some(value)) => Ok(value),
            Ok(None) => Err(stopped.unwrap_or_else(|| ShareError::Internal.into())),
            Err(e) => Err(ShareError::from(e).into()),
        }
    }

    /// The stale-ID error for `id`, retiring it.
    pub(super) fn stale_in(&self, tx: &Transaction<'_>, id: NodeId) -> Result<TreeError, Stop> {
        index::retire(tx, &self.key, id)?;
        Ok(NodeError::Stale {
            epoch: index::epoch(tx, &self.key)?,
        }
        .into())
    }

    /// The names leading to `id` and what the filesystem says of its entry,
    /// or the stale-ID error, retiring `id`, where the share no longer serves
    /// it.
    pub(super) fn reach_in(
        &self,
        tx: &Transaction<'_>,
        root: &Root,
        id: NodeId,
    ) -> Result<(Vec<Vec<u8>>, Meta), Stop> {
        let Some(names) = index::path(tx, &self.key, id)? else {
            return Err(NodeError::Stale {
                epoch: index::epoch(tx, &self.key)?,
            }
            .into());
        };
        match root.stat(&names) {
            Ok(meta) if meta.kind != Kind::Other => Ok((names, meta)),
            Ok(_) => Err(Stop::Refused(self.stale_in(tx, id)?)),
            Err(e) if beneath::is_gone(&e) => Err(Stop::Refused(self.stale_in(tx, id)?)),
            Err(e) => {
                error!(
                    "Failed to reach node {} of share '{}': {}",
                    id, self.name, e
                );
                Err(ShareError::Internal.into())
            }
        }
    }

    /// The names leading to the directory `id`, refusing anything else.
    pub(super) fn directory_in(
        &self,
        tx: &Transaction<'_>,
        root: &Root,
        id: NodeId,
    ) -> Result<Vec<Vec<u8>>, Stop> {
        match self.reach_in(tx, root, id)? {
            (names, meta) if meta.kind == Kind::Directory => Ok(names),
            _ => Err(ShareError::WrongKind("the node is a file, not a directory").into()),
        }
    }

    /// The entry `id`, reached by `names`, as the API describes it now.
    pub(super) fn describe_in(
        &self,
        tx: &Transaction<'_>,
        root: &Root,
        id: NodeId,
        names: &[Vec<u8>],
    ) -> Result<Node, Stop> {
        let meta = match root.stat(names) {
            Ok(meta) => meta,
            Err(e) => {
                error!(
                    "Failed to describe node {} of share '{}': {}",
                    id, self.name, e
                );
                return Err(ShareError::Internal.into());
            }
        };
        let name = names.last().map(Vec::as_slice).unwrap_or_default();
        node(id, name, meta, index::epoch(tx, &self.key)?)
            .ok_or_else(|| ShareError::Internal.into())
    }

    /// What `error`, from changing the filesystem, answers.
    pub(super) fn failed(&self, error: &std::io::Error) -> Stop {
        match refusal_of(error) {
            Some(refusal) => refusal.into(),
            None => {
                error!("Failed to change share '{}': {}", self.name, error);
                ShareError::Internal.into()
            }
        }
    }

    /// Create the directory `name` in the directory `parent`.
    fn mkdir(
        &self,
        leases: &Leases,
        holder: i64,
        parent: NodeId,
        name: Vec<u8>,
    ) -> Result<Node, TreeError> {
        let root = self.open_root()?;
        self.change(|tx| {
            let mut names = self.directory_in(tx, &root, parent)?;
            leases
                .check_change_in(tx, &self.key, holder, (&[], &[parent]))?
                .map_err(refused)?;
            root.mkdir(&names, &name).map_err(|e| self.failed(&e))?;
            // An ID left indexed under the name named an entry gone before
            // this one was made: it is not this directory's.
            if let Some(stale) = index::find_child(tx, parent, &name)? {
                index::retire(tx, &self.key, stale)?;
            }
            let id = index::child(tx, &self.key, parent, &name)?;
            names.push(name);
            self.describe_in(tx, &root, id, &names)
        })
    }

    /// Move the entry `id` into the directory `parent` as `name`.
    fn move_to(
        &self,
        leases: &Leases,
        holder: i64,
        id: NodeId,
        parent: NodeId,
        name: Vec<u8>,
    ) -> Result<Node, TreeError> {
        let root = self.open_root()?;
        self.change(|tx| {
            let (from, _) = self.reach_in(tx, &root, id)?;
            if from.is_empty() {
                return Err(
                    ShareError::WrongKind("the share's root cannot be moved or renamed").into(),
                );
            }
            let mut to = self.directory_in(tx, &root, parent)?;
            if to.starts_with(&from) {
                return Err(ShareError::BadPath("a directory cannot be moved into itself").into());
            }
            to.push(name);
            if to == from {
                // Already there: nothing to do.
                return self.describe_in(tx, &root, id, &to);
            }
            let name = to.pop().expect("a name was just pushed");
            leases
                .check_change_in(tx, &self.key, holder, (&[id], &[parent]))?
                .map_err(refused)?;
            root.rename(&from, &to, &name)
                .map_err(|e| self.failed(&e))?;
            index::rename(tx, &self.key, id, parent, &name)?;
            to.push(name);
            self.describe_in(tx, &root, id, &to)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};
    use serde::Deserialize;
    use serde_json::json;

    use crate::middleware::MiddlewareConfig;
    use crate::shares::authz::{self, Access};
    use crate::test_utils::share_at;

    #[derive(Debug, Deserialize)]
    struct Got {
        id: String,
        name: String,
        kind: String,
        epoch: u64,
    }

    /// A server over the share `s` at `dir`, where each of `grants` holds the
    /// access given, and each one's token.
    fn server(
        dir: &std::path::Path,
        grants: &[(&str, Access)],
    ) -> (TestClient<crate::App>, HashMap<String, String>) {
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
        let shares = HashMap::from([("s".to_string(), share_at(dir))]);
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default(), 1024).unwrap();
        (TestClient::new(router.build(app).unwrap()), tokens)
    }

    async fn root(client: &TestClient<crate::App>, token: &str) -> Got {
        let response = client.get("/shares/s/root").bearer(token).send().await;
        response.assert_status(StatusCode::OK);
        response.json()
    }

    async fn lookup(client: &TestClient<crate::App>, token: &str, parent: &str, name: &str) -> Got {
        let response = client
            .get(&format!("/shares/s/nodes/{parent}/children/{name}"))
            .bearer(token)
            .send()
            .await;
        response.assert_status(StatusCode::OK);
        response.json()
    }

    async fn mkdir(
        client: &TestClient<crate::App>,
        token: &str,
        parent: &str,
        name: &str,
    ) -> TestResponse {
        client
            .post(&format!("/shares/s/nodes/{parent}/children"))
            .bearer(token)
            .json(&json!({ "name": name }))
            .send()
            .await
    }

    async fn mv(
        client: &TestClient<crate::App>,
        token: &str,
        id: &str,
        parent: &str,
        name: &str,
    ) -> TestResponse {
        client
            .post(&format!("/shares/s/nodes/{id}/move"))
            .bearer(token)
            .json(&json!({ "parent": parent, "name": name }))
            .send()
            .await
    }

    fn problem(response: &TestResponse, status: StatusCode, kind: &str) {
        response.assert_status(status);
        assert_eq!(response.json_at::<String>("/type"), kind);
    }

    #[tokio::test]
    async fn test_mkdir_creates_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let share = root(&client, alice).await;

        let made = mkdir(&client, alice, &share.id, "docs").await;
        made.assert_status(StatusCode::CREATED);
        let made: Got = made.json();
        assert_eq!(
            (made.name.as_str(), made.kind.as_str()),
            ("docs", "directory")
        );
        assert!(dir.path().join("docs").is_dir());
        assert_eq!(lookup(&client, alice, &share.id, "docs").await.id, made.id);
        let inner = mkdir(&client, alice, &made.id, "inner").await;
        inner.assert_status(StatusCode::CREATED);
        assert!(dir.path().join("docs/inner").is_dir());

        for taken in ["docs", "f.txt"] {
            problem(
                &mkdir(&client, alice, &share.id, taken).await,
                StatusCode::CONFLICT,
                "urn:stratus:problem:name-taken",
            );
        }
        assert_eq!(
            std::fs::read_to_string(dir.path().join("f.txt")).unwrap(),
            "f"
        );
        // Names are checked, and a file holds no children.
        for bad in ["..", ".", "a/b", "a\u{0}b", ""] {
            mkdir(&client, alice, &share.id, bad)
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        let f = lookup(&client, alice, &share.id, "f.txt").await;
        mkdir(&client, alice, &f.id, "x")
            .await
            .assert_status(StatusCode::CONFLICT);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_writing_the_tree_needs_write_access() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(dir.path(), &[("bob", Access::Read)]);
        let bob = &tokens["bob"];
        let share = root(&client, bob).await;
        let f = lookup(&client, bob, &share.id, "f.txt").await;
        mkdir(&client, bob, &share.id, "new")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        mv(&client, bob, &f.id, &share.id, "g.txt")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(dir.path().join("f.txt").is_file());
        assert!(!dir.path().join("new").exists());
        client.assert_conformance();
    }

    /// A moved entry keeps its ID, and so does everything in it; nothing
    /// was retired, so the epoch stands.
    #[tokio::test]
    async fn test_move_and_rename_keep_ids() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/sub")).unwrap();
        std::fs::write(dir.path().join("a/sub/f.txt"), "f").unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let share = root(&client, alice).await;
        let a = lookup(&client, alice, &share.id, "a").await;
        let b = lookup(&client, alice, &share.id, "b").await;
        let sub = lookup(&client, alice, &a.id, "sub").await;
        let f = lookup(&client, alice, &sub.id, "f.txt").await;

        // Rename in place.
        let renamed = mv(&client, alice, &f.id, &sub.id, "g.txt").await;
        renamed.assert_status(StatusCode::OK);
        let renamed: Got = renamed.json();
        assert_eq!(
            (renamed.id.as_str(), renamed.name.as_str()),
            (f.id.as_str(), "g.txt")
        );
        assert!(dir.path().join("a/sub/g.txt").is_file());

        // Move a directory, with what is in it.
        let moved = mv(&client, alice, &sub.id, &b.id, "sub").await;
        moved.assert_status(StatusCode::OK);
        let moved: Got = moved.json();
        assert_eq!(moved.id, sub.id);
        assert_eq!(moved.epoch, share.epoch, "nothing was retired");
        assert!(dir.path().join("b/sub/g.txt").is_file());
        assert!(!dir.path().join("a/sub").exists());
        let content = client
            .get(&format!("/shares/s/nodes/{}/content", f.id))
            .bearer(alice)
            .send()
            .await;
        content.assert_status(StatusCode::OK);
        assert_eq!(content.text(), "f");
        assert_eq!(lookup(&client, alice, &b.id, "sub").await.id, sub.id);

        // Moving to where it is already changes nothing.
        mv(&client, alice, &sub.id, &b.id, "sub")
            .await
            .assert_status(StatusCode::OK);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_moves_never_replace_and_stay_in_bounds() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("d/inner")).unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        std::fs::write(dir.path().join("g.txt"), "g").unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let share = root(&client, alice).await;
        let d = lookup(&client, alice, &share.id, "d").await;
        let inner = lookup(&client, alice, &d.id, "inner").await;
        let f = lookup(&client, alice, &share.id, "f.txt").await;

        problem(
            &mv(&client, alice, &f.id, &share.id, "g.txt").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:name-taken",
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("g.txt")).unwrap(),
            "g"
        );
        problem(
            &mv(&client, alice, &f.id, &share.id, "d").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:name-taken",
        );
        // Not into itself, nor below itself; not the root.
        for into in [&d.id, &inner.id] {
            mv(&client, alice, &d.id, into, "d")
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        mv(&client, alice, &share.id, &d.id, "root")
            .await
            .assert_status(StatusCode::CONFLICT);
        // Not into a file, nor under a name the policy refuses.
        mv(&client, alice, &d.id, &f.id, "d")
            .await
            .assert_status(StatusCode::CONFLICT);
        mv(&client, alice, &f.id, &share.id, "..")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        mv(&client, alice, &f.id, "not-an-id", "x")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        assert!(dir.path().join("d/inner").is_dir() && dir.path().join("f.txt").is_file());

        // Gone from the filesystem: the ID is stale.
        std::fs::remove_file(dir.path().join("f.txt")).unwrap();
        problem(
            &mv(&client, alice, &f.id, &share.id, "h.txt").await,
            StatusCode::GONE,
            "urn:stratus:problem:stale-node",
        );
        client.assert_conformance();
    }

    /// Another user's exclusive lease on, in or around what moves, or on
    /// where it moves to, holds the move back; the mover's own does not.
    #[tokio::test]
    async fn test_moves_wait_for_other_users_exclusive_leases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::create_dir(dir.path().join("e")).unwrap();
        std::fs::write(dir.path().join("d/f.txt"), "f").unwrap();
        let (client, tokens) = server(
            dir.path(),
            &[("alice", Access::Write), ("bob", Access::Write)],
        );
        let (alice, bob) = (&tokens["alice"], &tokens["bob"]);
        let share = root(&client, alice).await;
        let d = lookup(&client, alice, &share.id, "d").await;
        let e = lookup(&client, alice, &share.id, "e").await;
        let f = lookup(&client, alice, &d.id, "f.txt").await;
        let lease = |token: &str, node: &str| {
            client
                .post(&format!("/shares/s/nodes/{node}/leases"))
                .bearer(token)
                .json(&json!({ "mode": "exclusive" }))
                .send()
        };
        let release = |token: &str, lease: &str| {
            client
                .delete(&format!("/shares/s/leases/{lease}"))
                .bearer(token)
                .send()
        };

        // Bob writes `f`: alice cannot move it, nor the directory around it.
        let writer: String = lease(bob, &f.id).await.json_at("/id");
        for (id, parent, name) in [(&f.id, &share.id, "f.txt"), (&d.id, &e.id, "d")] {
            problem(
                &mv(&client, alice, id, parent, name).await,
                StatusCode::CONFLICT,
                "urn:stratus:problem:lease-conflict",
            );
        }
        // Bob may: the lease is his.
        mv(&client, bob, &f.id, &d.id, "g.txt")
            .await
            .assert_status(StatusCode::OK);
        release(bob, &writer)
            .await
            .assert_status(StatusCode::NO_CONTENT);

        // Bob moves `e`: alice can neither add to it nor move into it.
        let mover: String = lease(bob, &e.id).await.json_at("/id");
        problem(
            &mkdir(&client, alice, &e.id, "x").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:lease-conflict",
        );
        problem(
            &mv(&client, alice, &f.id, &e.id, "f.txt").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:lease-conflict",
        );
        // Beside it is free.
        mv(&client, alice, &d.id, &share.id, "renamed")
            .await
            .assert_status(StatusCode::OK);
        release(bob, &mover)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        mkdir(&client, alice, &e.id, "x")
            .await
            .assert_status(StatusCode::CREATED);
        client.assert_conformance();
    }

    /// A move across filesystems needs a mount inside the share, which a test
    /// cannot make unprivileged: the kernel's EXDEV is fed to the mapping
    /// instead.
    #[test]
    fn test_a_rename_across_filesystems_is_refused_as_cross_volume() {
        use super::{TreeError, refusal_of};
        use rustix::io::Errno;
        let answer = |errno: Errno| refusal_of(&std::io::Error::from(errno));
        assert!(matches!(answer(Errno::XDEV), Some(TreeError::CrossVolume)));
        assert!(matches!(answer(Errno::EXIST), Some(TreeError::NameTaken)));
        assert!(matches!(
            answer(Errno::NOTEMPTY),
            Some(TreeError::NameTaken)
        ));
        assert!(answer(Errno::IO).is_none());
    }
}
