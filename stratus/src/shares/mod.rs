//! The share endpoints.
//!
//! A share-relative path travels as one path parameter, so a `/` inside it is
//! sent as `%2F`: kynos routes no catch-all, and one parameter is a path
//! template the API document can state truthfully. The file API addressed by
//! node IDs (`nodes`, #19) reads without paths, and is the only way to write
//! (`nodes::writes`, #2); these path endpoints read and delete.

pub use directory::Listing;
pub use file::AnyMedia;
pub use state::ShareState;

use std::path::{Path as FsPath, PathBuf};

use kynos::prelude::*;
use kynos::response::range::served::{Conditions, Delivery};
use tracing::{debug, error, info, warn};

use crate::auth::user::{Home, claim_home};
use crate::auth::{AccessToken, User};
use crate::config::Share;
use crate::errors::ShareError;
use crate::vfs::backend::LocalFs;
use crate::vfs::{Vfs, VfsMetadata};
use authz::Access;

pub mod authz;
mod directory;
mod file;
pub mod grants;
pub mod nodes;
mod state;

pub use grants::{list_grants, revoke_grant, set_grant};

/// The share state handlers are given: shares on the local filesystem.
pub type LocalShares = ShareState<LocalFs>;

/// What `/shares/{share}/listing` captures.
#[derive(Schema, PathParams)]
pub struct ShareRoot {
    /// The share's configured name.
    pub share: String,
}

/// What a share entry's path captures.
#[derive(Schema, PathParams)]
pub struct SharedPath {
    /// The share's configured name.
    pub share: String,
    /// The entry's path relative to the share root, with each `/` sent as
    /// `%2F`.
    pub path: String,
}

/// Lists the root directory of a share.
#[kynos::get("/shares/{share}/listing")]
pub async fn list_share_root(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(root): Path<ShareRoot>,
) -> Result<Json<Listing>, ShareError> {
    let result = list(&state, &caller.user, &root.share, "").await;
    record_share_request(&state, &root.share, 0, result.is_ok());
    result.map(Json)
}

/// Lists a directory inside a share.
#[kynos::get("/shares/{share}/listing/{path}")]
pub async fn list_share_directory(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(entry): Path<SharedPath>,
) -> Result<Json<Listing>, ShareError> {
    let result = list(&state, &caller.user, &entry.share, &entry.path).await;
    record_share_request(&state, &entry.share, 0, result.is_ok());
    result.map(Json)
}

/// Downloads a file from a share.
///
/// Honours `Range` for a single range, and the conditional request fields.
/// A `HEAD` is answered by this operation without its content.
// No separate `head` operation is declared: kynos describes a derived HEAD
// with no content at all, while the answer still names its `Content-Type`.
#[kynos::get("/shares/{share}/entries/{path}")]
pub async fn get_entry(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(entry): Path<SharedPath>,
    conditions: Conditions,
) -> Result<Delivery<AnyMedia>, ShareError> {
    let result = read(&state, &caller.user, &entry.share, &entry.path, &conditions).await;
    let bytes_served = match &result {
        Ok((len, _)) => *len,
        Err(_) => 0,
    };
    record_share_request(&state, &entry.share, bytes_served, result.is_ok());
    result.map(|(_, delivery)| delivery)
}

/// Deletes a file, or a directory and everything in it, from a share.
#[kynos::delete("/shares/{share}/entries/{path}")]
pub async fn delete_entry(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(entry): Path<SharedPath>,
) -> Result<NoContent, ShareError> {
    let result = delete(&state, &caller.user, &entry.share, &entry.path).await;
    record_share_request(&state, &entry.share, 0, result.is_ok());
    result.map(|()| NoContent)
}

/// The share label a request is counted under: the configured name it
/// addressed, or none where it addressed no configured share.
///
/// Share names come from the URL, and any caller may send one, so labelling
/// an unknown name would let a client grow the label set without bound.
fn share_label<'a, V: Vfs>(state: &'a ShareState<V>, share_name: &str) -> Option<&'a str> {
    state
        .shares
        .get_key_value(share_name)
        .map(|(name, _)| name.as_str())
}

/// Count a request against the share it addressed, if that share is configured.
fn record_share_request<V: Vfs>(
    state: &ShareState<V>,
    share_name: &str,
    bytes_served: u64,
    success: bool,
) {
    if let Some(label) = share_label(state, share_name) {
        crate::metrics::record_share_request(label, bytes_served, success);
    }
}

/// Look up a share and check the caller holds `required` on it.
///
/// A share the caller holds no grant on answers exactly as a share that does
/// not exist, so its name is not revealed; one they may read but not do
/// `required` on answers 403. The home share answers with the caller's own
/// home.
async fn authorized_share<V: Vfs>(
    state: &ShareState<V>,
    user: &User,
    share_name: &str,
    required: Access,
) -> Result<Share, ShareError> {
    let not_found = || ShareError::NotFound(share_name.to_string());
    let Some(share) = state.shares.get(share_name) else {
        warn!("Share '{}' not found", share_name);
        return Err(not_found());
    };
    if share.homes {
        return own_home(state, share, user, required).await;
    }

    let held = state
        .store
        .transaction(|tx| authz::access(tx, user, share_name))
        .map_err(|e| {
            error!("Failed to read the grants on share '{}': {}", share_name, e);
            ShareError::Internal
        })?;
    match held {
        None => {
            warn!(
                "User {:?} holds no grant on share '{}'",
                user.username, share_name
            );
            Err(not_found())
        }
        Some(held) if held < required => {
            warn!(
                "User {:?} holds {} on share '{}', not {}",
                user.username, held, share_name, required
            );
            Err(ShareError::Forbidden(match required {
                Access::Read => "the share does not grant you read access",
                Access::Write => "the share does not grant you write access",
                Access::Manage => "the share does not grant you manage access",
            }))
        }
        Some(_) => Ok(share.clone()),
    }
}

/// The caller's own home in the home share `homes`, which they hold `write`
/// on and nothing more.
///
/// The first time a user opens it, a home named by their username is bound
/// to them ([`claim_home`]) and its folder is created in the homes' folder.
/// A user whose username names no home, or another account's, is refused.
async fn own_home<V: Vfs>(
    state: &ShareState<V>,
    homes: &Share,
    user: &User,
    required: Access,
) -> Result<Share, ShareError> {
    if required > Access::Write {
        warn!(
            "User {:?} asked for {} on the home share",
            user.username, required
        );
        return Err(ShareError::Forbidden(
            "the home share serves your own home and takes no grants",
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let home = state
        .store
        .transaction(|tx| claim_home(tx, user, now))
        .map_err(|e| {
            error!("Failed to claim the home of user {}: {}", user.id, e);
            ShareError::Internal
        })?;
    let name = match home {
        Home::Named(name) => name,
        Home::BadUsername(invalid) => {
            warn!(
                "User {} has no home: username {:?} is not a file name: {}",
                user.id, user.username, invalid
            );
            return Err(ShareError::Forbidden(
                "your username cannot name a home folder",
            ));
        }
        Home::Taken => {
            warn!(
                "User {} has no home: the home named {:?} is another account's",
                user.id, user.username
            );
            return Err(ShareError::Forbidden(
                "the home your username names belongs to another account",
            ));
        }
    };

    // Create only the home itself: a homes folder gone missing (an unmounted
    // volume) is not recreated.
    let path = canonical_root(&state.vfs, homes).await?.join(&name);
    if let Err(e) = state.vfs.create_dir_all(&path).await {
        error!("Failed to create the home of user {}: {}", user.id, e);
        return Err(ShareError::Internal);
    }
    match state.vfs.metadata(&path).await {
        Ok(metadata) if metadata.is_dir && !metadata.is_symlink => Ok(Share {
            path,
            homes: false,
            journals: homes.journals.clone(),
        }),
        Ok(_) => {
            error!(
                "The home of user {} is not a directory: {:?}",
                user.id, path
            );
            Err(ShareError::Internal)
        }
        Err(e) => {
            error!("Failed to read the home of user {}: {}", user.id, e);
            Err(ShareError::Internal)
        }
    }
}

/// The share root with every symlink in it resolved.
async fn canonical_root<V: Vfs>(vfs: &V, share: &Share) -> Result<PathBuf, ShareError> {
    vfs.canonicalize(&share.path).await.map_err(|e| {
        warn!("Failed to canonicalize share path: {}", e);
        ShareError::Internal
    })
}

/// An existing entry of a share, resolved and checked to lie inside it.
struct Resolved {
    /// The entry with every symlink in its parents resolved.
    path: PathBuf,
    /// What the entry is: never a symlink.
    metadata: VfsMetadata,
}

/// Resolve `file_path` inside the share, refusing anything that escapes it.
async fn resolve_existing<V: Vfs>(
    vfs: &V,
    share: &Share,
    file_path: &str,
) -> Result<Resolved, ShareError> {
    let requested_path = vfs.join(&share.path, file_path);
    let canonical_share_path = canonical_root(vfs, share).await?;

    let metadata = vfs.metadata(&requested_path).await.map_err(|e| {
        warn!("Failed to get metadata for {:?}: {}", requested_path, e);
        ShareError::PathNotFound
    })?;

    // A symlink is never served: adoption reports and refuses them (#18).
    if metadata.is_symlink {
        warn!("Symlink access denied: {:?}", requested_path);
        return Err(ShareError::Forbidden("the path is a symlink"));
    }

    // A symlinked directory earlier in the path must still resolve inside
    // the share.
    let is_within_base = vfs
        .validate_path_within_base(&requested_path, &canonical_share_path)
        .await
        .map_err(|e| {
            warn!("Failed to validate path {:?}: {}", requested_path, e);
            ShareError::Internal
        })?;
    if !is_within_base {
        warn!(
            "Path traversal attempt detected: {:?} escapes {:?}",
            requested_path, canonical_share_path
        );
        return Err(ShareError::Forbidden("the path leaves the share"));
    }

    let path = vfs.canonicalize(&requested_path).await.map_err(|e| {
        warn!("Failed to canonicalize {:?}: {}", requested_path, e);
        ShareError::PathNotFound
    })?;

    Ok(Resolved { path, metadata })
}

/// List the directory at `file_path` in the share.
async fn list<V: Vfs>(
    state: &ShareState<V>,
    user: &User,
    share_name: &str,
    file_path: &str,
) -> Result<Listing, ShareError> {
    debug!("Listing share '{}' path '{}'", share_name, file_path);
    let share = &authorized_share(state, user, share_name, Access::Read).await?;

    let start = std::time::Instant::now();
    let resolved = resolve_existing(&state.vfs, share, file_path).await?;
    crate::metrics::record_file_operation("metadata", start.elapsed());

    if !resolved.metadata.is_dir {
        return Err(ShareError::WrongKind(
            "the path names a file, not a directory",
        ));
    }
    directory::list_directory(&resolved.path, &state.vfs).await
}

/// Read the file at `file_path` in the share, returning its length too.
async fn read<V: Vfs>(
    state: &ShareState<V>,
    user: &User,
    share_name: &str,
    file_path: &str,
    conditions: &Conditions,
) -> Result<(u64, Delivery<AnyMedia>), ShareError> {
    debug!("Serving share '{}' path '{}'", share_name, file_path);
    let share = &authorized_share(state, user, share_name, Access::Read).await?;

    let start = std::time::Instant::now();
    let resolved = resolve_existing(&state.vfs, share, file_path).await?;
    crate::metrics::record_file_operation("metadata", start.elapsed());

    if resolved.metadata.is_dir {
        return Err(ShareError::WrongKind(
            "the path names a directory, not a file",
        ));
    }
    let delivery = file::serve_file(&resolved.path, conditions, &state.vfs).await?;
    Ok((resolved.metadata.len, delivery))
}

/// Delete the file or directory at `file_path` in the share.
async fn delete<V: Vfs>(
    state: &ShareState<V>,
    user: &User,
    share_name: &str,
    file_path: &str,
) -> Result<(), ShareError> {
    let share = &authorized_share(state, user, share_name, Access::Write).await?;

    // Only plain names may address what is deleted. A `.` or `..` segment can
    // name the share root itself, and a trailing `/` makes `metadata` follow a
    // final symlink, hiding it from the symlink check; rebuilding the path
    // from its components drops the trailing `/` and lets the rest be refused.
    let mut requested_path = share.path.clone();
    let mut components = 0;
    for component in FsPath::new(file_path).components() {
        match component {
            std::path::Component::Normal(name) => {
                requested_path.push(name);
                components += 1;
            }
            _ => {
                return Err(ShareError::BadPath(
                    "the path must not contain '.', '..', or a leading '/'",
                ));
            }
        }
    }
    if components == 0 {
        return Err(ShareError::BadPath("cannot delete the share root"));
    }

    let canonical_share_path = canonical_root(&state.vfs, share).await?;

    let metadata = state
        .vfs
        .metadata(&requested_path)
        .await
        .map_err(|_| ShareError::PathNotFound)?;

    if metadata.is_symlink {
        return Err(ShareError::Forbidden("the path is a symlink"));
    }

    let is_within_base = state
        .vfs
        .validate_path_within_base(&requested_path, &canonical_share_path)
        .await
        .map_err(|e| {
            warn!("Path validation error: {}", e);
            ShareError::Internal
        })?;
    if !is_within_base {
        warn!(
            "Delete path traversal attempt: {:?} escapes {:?}",
            requested_path, canonical_share_path
        );
        return Err(ShareError::Forbidden("the path leaves the share"));
    }

    // A real directory reached through an intermediate symlink (`up/share`
    // with `up -> ..`) can still be the share root.
    if let Ok(resolved) = state.vfs.canonicalize(&requested_path).await
        && resolved == canonical_share_path
    {
        return Err(ShareError::BadPath("cannot delete the share root"));
    }

    let result = if metadata.is_dir {
        state.vfs.remove_dir_all(&requested_path).await
    } else {
        state.vfs.remove_file(&requested_path).await
    };

    result.map_err(|e| {
        warn!("Failed to delete {:?}: {}", requested_path, e);
        ShareError::Internal
    })?;
    info!(
        "User {:?} deleted {:?} from share '{}'",
        user.username, requested_path, share_name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};

    use super::*;
    use crate::middleware::MiddlewareConfig;
    use crate::test_utils::share_at;

    /// A client of a server with a user `username` signed in and granted
    /// write on every share, sending their access token on every request, or
    /// no token where `username` is none.
    fn client_as(shares: HashMap<String, Share>, username: Option<&str>) -> TestClient<crate::App> {
        let auth = crate::auth::testing::service(None, None);
        let token = username.map(|username| auth.sign_in_as(username, &[]));
        if let Some(username) = username {
            for share in shares.keys() {
                grant(&auth, share, &format!("user:{username}"), Access::Write);
            }
        }
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        let client = TestClient::new(router.build(app).unwrap());
        match token {
            Some(token) => client.with_default_header("authorization", &format!("Bearer {token}")),
            None => client,
        }
    }

    /// Give `target` `access` on `share`, as the admin CLI would.
    fn grant(auth: &crate::auth::AuthService, share: &str, target: &str, access: Access) {
        let target = authz::TargetName::parse(target).unwrap();
        authz::change_grants(auth.store(), |tx, audit| {
            authz::set(
                tx,
                audit,
                &authz::Actor::Cli { uid: 0 },
                share,
                &target,
                access,
                0,
            )
        })
        .unwrap()
        .unwrap();
    }

    /// A server over `shares` with no grants, and a client for it that
    /// signs in as each user it is asked for.
    struct Server {
        auth: crate::auth::AuthService,
        client: TestClient<crate::App>,
    }

    impl Server {
        fn new(shares: HashMap<String, Share>) -> Self {
            let auth = crate::auth::testing::service(None, None);
            let app = crate::App::new(
                &shares,
                crate::metrics::MetricsHandle::detached(),
                auth.clone(),
            );
            let router = crate::router(&MiddlewareConfig::default()).unwrap();
            Self {
                auth,
                client: TestClient::new(router.build(app).unwrap()),
            }
        }

        /// The access token of `username`, signed in with `groups`.
        fn sign_in(&self, username: &str, groups: &[&str]) -> String {
            self.auth.sign_in_as(username, groups)
        }
    }

    fn anonymous(shares: HashMap<String, Share>) -> TestClient<crate::App> {
        client_as(shares, None)
    }

    fn alice(shares: HashMap<String, Share>) -> TestClient<crate::App> {
        client_as(shares, Some("alice"))
    }

    /// One share named `name` over `dir`.
    fn one_share(name: &str, dir: &std::path::Path) -> HashMap<String, Share> {
        HashMap::from([(name.to_string(), share_at(dir))])
    }

    #[derive(serde::Deserialize)]
    struct Named {
        name: String,
    }

    fn listed_names(response: &TestResponse) -> Vec<String> {
        response
            .json_at::<Vec<Named>>("/entries")
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    // ---- Unknown shares, and callers without a token ----

    #[tokio::test]
    async fn test_unknown_share_is_not_found() {
        let client = alice(HashMap::new());
        client
            .get("/shares/noexist/entries/file.txt")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    /// Only a configured share's name is ever a metric label: a request for
    /// an unknown share records nothing, so a client cannot grow the label set.
    #[test]
    fn test_share_metrics_label_only_configured_shares() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let client = alice(one_share("known", dir.path()));
                for uri in [
                    "/shares/known/listing",
                    "/shares/unknown-a/listing",
                    "/shares/unknown-b/entries/f.txt",
                ] {
                    client.get(uri).send().await;
                }
            });
        });
        let rendered = handle.render();
        assert!(rendered.contains("share=\"known\""), "{rendered}");
        assert!(!rendered.contains("unknown"), "{rendered}");
    }

    /// No share admits a caller without a token: there is no guest access.
    #[tokio::test]
    async fn test_anonymous_callers_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), "data").unwrap();
        let client = anonymous(one_share("private", dir.path()));
        client
            .get("/shares/private/listing")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED)
            .assert_header("www-authenticate", "Bearer");
        client
            .get("/shares/private/entries/secret.txt")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        // An unknown share is not revealed either.
        client
            .get("/shares/noexist/listing")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client
            .get("/shares/private/listing")
            .bearer("stratus_at_not-a-token")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_anonymous_callers_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "kept").unwrap();
        let client = anonymous(one_share("pub", dir.path()));
        client
            .delete("/shares/pub/entries/keep.txt")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        assert!(dir.path().join("keep.txt").exists());
        client.assert_conformance();
    }

    // ---- Homes ----

    /// The home share over `dir`, as a volume declaring homes there gives.
    fn homes_at(dir: &std::path::Path) -> HashMap<String, Share> {
        HashMap::from([(
            crate::config::HOME_SHARE.to_string(),
            crate::test_utils::homes_at(dir),
        )])
    }

    /// Every user reaches their own home through the home share, created
    /// the first time they open it, with no grant; nobody, an administrator
    /// included, reaches another's.
    #[tokio::test]
    async fn test_home_share_serves_each_user_their_own_home() {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::new(homes_at(dir.path()));
        let alice = server.sign_in("alice", &[]);
        let bob = server.sign_in("bob", &[]);
        let root = server.sign_in("root", &["admins"]);
        let client = &server.client;

        let listing = client
            .get("/shares/home/listing")
            .bearer(&alice)
            .send()
            .await;
        listing.assert_status(StatusCode::OK);
        assert!(listed_names(&listing).is_empty());
        assert!(dir.path().join("alice").is_dir());
        std::fs::write(dir.path().join("alice/notes.txt"), "mine").unwrap();
        let read = client
            .get("/shares/home/entries/notes.txt")
            .bearer(&alice)
            .send()
            .await;
        read.assert_status(StatusCode::OK);
        assert_eq!(read.text(), "mine");

        for other in [&bob, &root] {
            client
                .get("/shares/home/entries/notes.txt")
                .bearer(other)
                .send()
                .await
                .assert_status(StatusCode::NOT_FOUND);
            client
                .delete("/shares/home/entries/notes.txt")
                .bearer(other)
                .send()
                .await
                .assert_status(StatusCode::NOT_FOUND);
            client
                .get("/shares/home/entries/..%2Falice%2Fnotes.txt")
                .bearer(other)
                .send()
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        assert!(dir.path().join("alice/notes.txt").exists());
        assert!(dir.path().join("bob").is_dir());
        assert!(dir.path().join("root").is_dir());

        // The share takes no grants, not even from an administrator.
        for caller in [&alice, &root] {
            client
                .get("/shares/home/grants")
                .bearer(caller)
                .send()
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        client
            .put("/shares/home/grants")
            .bearer(&root)
            .json(&serde_json::json!({"target": "everyone", "access": "read"}))
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client.assert_conformance();
    }

    /// A username that is not one file name gets no home, and creates
    /// nothing.
    #[tokio::test]
    async fn test_home_share_refuses_usernames_that_name_no_folder() {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::new(homes_at(dir.path()));
        for username in ["..", "a/b", "."] {
            let token = server.sign_in(username, &[]);
            server
                .client
                .get("/shares/home/listing")
                .bearer(&token)
                .send()
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        server.client.assert_conformance();
    }

    /// A home that is not a real directory, such as a symlink planted where
    /// it would be created, is never served or written through.
    #[tokio::test]
    async fn test_home_share_refuses_a_home_that_is_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("eve")).unwrap();
        let server = Server::new(homes_at(dir.path()));
        let eve = server.sign_in("eve", &[]);
        server
            .client
            .get("/shares/home/listing")
            .bearer(&eve)
            .send()
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    /// A homes folder gone missing, as on an unmounted volume, is not
    /// recreated.
    #[tokio::test]
    async fn test_home_share_does_not_recreate_a_missing_homes_folder() {
        let dir = tempfile::tempdir().unwrap();
        let homes = dir.path().join("users");
        let server = Server::new(homes_at(&homes));
        let alice = server.sign_in("alice", &[]);
        server
            .client
            .get("/shares/home/listing")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!homes.exists());
    }

    // ---- Grants ----

    /// A share with no grants answers 404 to a signed-in user, exactly as a
    /// share that does not exist, for every operation; an administrator
    /// still reaches it.
    #[tokio::test]
    async fn test_share_without_grants_is_not_found_but_to_admins() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), "data").unwrap();
        let server = Server::new(one_share("private", dir.path()));
        let alice = server.sign_in("alice", &["staff"]);
        let root = server.sign_in("root", &["admins"]);
        let client = &server.client;

        let unknown = client
            .get("/shares/noexist/listing")
            .bearer(&alice)
            .send()
            .await;
        unknown.assert_status(StatusCode::NOT_FOUND);
        let hidden = client
            .get("/shares/private/listing")
            .bearer(&alice)
            .send()
            .await;
        hidden.assert_status(StatusCode::NOT_FOUND);
        assert_eq!(
            hidden.text().replace("private", "noexist"),
            unknown.text(),
            "an ungranted share is told apart from an unknown one"
        );
        client
            .get("/shares/private/entries/secret.txt")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client
            .delete("/shares/private/entries/secret.txt")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        assert!(dir.path().join("secret.txt").exists());

        let as_admin = client
            .get("/shares/private/entries/secret.txt")
            .bearer(&root)
            .send()
            .await;
        as_admin.assert_status(StatusCode::OK);
        assert_eq!(as_admin.text(), "data");
        client.assert_conformance();
    }

    /// Read lets a caller list and download, and nothing more.
    #[tokio::test]
    async fn test_read_grant_reads_and_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "kept").unwrap();
        let server = Server::new(one_share("docs", dir.path()));
        let alice = server.sign_in("alice", &[]);
        grant(&server.auth, "docs", "user:alice", Access::Read);
        let client = &server.client;

        client
            .get("/shares/docs/listing")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::OK);
        client
            .get("/shares/docs/entries/keep.txt")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::OK);
        client
            .delete("/shares/docs/entries/keep.txt")
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(dir.path().join("keep.txt").exists());
        client.assert_conformance();
    }

    /// Group and everyone grants reach their members, and a revoked grant
    /// stops working at once.
    #[tokio::test]
    async fn test_group_and_everyone_grants() {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::new(one_share("docs", dir.path()));
        let alice = server.sign_in("alice", &["staff"]);
        let bob = server.sign_in("bob", &[]);
        let client = &server.client;
        let status = |token: String| {
            let request = client.get("/shares/docs/listing").bearer(&token);
            async move { request.send().await.status() }
        };

        grant(&server.auth, "docs", "group:staff", Access::Read);
        assert_eq!(status(alice.clone()).await, StatusCode::OK);
        assert_eq!(status(bob.clone()).await, StatusCode::NOT_FOUND);

        grant(&server.auth, "docs", "everyone", Access::Read);
        assert_eq!(status(bob.clone()).await, StatusCode::OK);

        authz::change_grants(server.auth.store(), |tx, audit| {
            authz::revoke_target(
                tx,
                audit,
                &authz::Actor::Cli { uid: 0 },
                "docs",
                &authz::TargetName::Everyone,
                0,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(status(bob).await, StatusCode::NOT_FOUND);
        assert_eq!(status(alice).await, StatusCode::OK);
    }

    // ---- Reads ----

    #[tokio::test]
    async fn test_listing_is_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readme.md"), "# hi").unwrap();
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "guide").unwrap();
        let client = alice(one_share("docs", dir.path()));

        let root = client.get("/shares/docs/listing").send().await;
        root.assert_status(StatusCode::OK)
            .assert_content_type("application/json");
        assert_eq!(listed_names(&root), ["docs", "readme.md"]);
        assert_eq!(root.json_at::<String>("/entries/0/kind"), "directory");
        assert_eq!(root.json_at::<u64>("/entries/1/size"), 4);

        let nested = client.get("/shares/docs/listing/docs").send().await;
        nested.assert_status(StatusCode::OK);
        assert_eq!(listed_names(&nested), ["guide.md"]);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_wrong_kind_of_entry_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file.txt"), "f").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        let client = alice(one_share("s", dir.path()));
        client
            .get("/shares/s/entries/dir")
            .send()
            .await
            .assert_status(StatusCode::CONFLICT);
        client
            .get("/shares/s/listing/file.txt")
            .send()
            .await
            .assert_status(StatusCode::CONFLICT);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_encoded_separator_reaches_nested_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/nested.txt"), "nested").unwrap();
        let client = alice(one_share("s", dir.path()));
        let response = client
            .get("/shares/s/entries/sub%2Fnested.txt")
            .send()
            .await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.text(), "nested");
        // A literal `/` is no part of one path parameter: no route matches.
        client
            .get("/shares/s/entries/sub/nested.txt")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_file_download_headers_and_ranges() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("data.txt"), "abcdefghij").unwrap();
        std::fs::write(dir.path().join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(dir.path().join("blob.unknownext123"), "blob").unwrap();
        let client = alice(one_share("s", dir.path()));

        let whole = client.get("/shares/s/entries/data.txt").send().await;
        whole
            .assert_status(StatusCode::OK)
            .assert_header("accept-ranges", "bytes")
            .assert_header("content-length", "10")
            .assert_content_type("text/plain")
            .assert_has_header("etag")
            .assert_has_header("last-modified");
        let etag = whole.header("etag").unwrap().to_string();

        let part = client
            .get("/shares/s/entries/data.txt")
            .header("range", "bytes=0-4")
            .send()
            .await;
        part.assert_status(StatusCode::PARTIAL_CONTENT)
            .assert_part(0, 4, 10);
        assert_eq!(part.text(), "abcde");

        client
            .get("/shares/s/entries/data.txt")
            .header("range", "bytes=100-200")
            .send()
            .await
            .assert_status(StatusCode::RANGE_NOT_SATISFIABLE);

        client
            .get("/shares/s/entries/data.txt")
            .header("if-none-match", &etag)
            .send()
            .await
            .assert_status(StatusCode::NOT_MODIFIED);

        client
            .get("/shares/s/entries/index.html")
            .send()
            .await
            .assert_content_type("text/html");
        client
            .get("/shares/s/entries/blob.unknownext123")
            .send()
            .await
            .assert_content_type("application/octet-stream");

        client
            .head("/shares/s/entries/data.txt")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .assert_header("content-length", "10");

        client
            .get("/shares/s/entries/missing.txt")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_symlink_outside_share_denied() {
        let share_dir = tempfile::tempdir().unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        std::fs::write(target_dir.path().join("secret.txt"), "outside").unwrap();
        std::os::unix::fs::symlink(target_dir.path(), share_dir.path().join("link")).unwrap();

        let client = alice(one_share("share", share_dir.path()));
        client
            .get("/shares/share/entries/link%2Fsecret.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    // ---- Deletes ----

    #[tokio::test]
    async fn test_delete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("to_delete.txt"), "gone").unwrap();
        std::fs::create_dir_all(dir.path().join("tree/inner")).unwrap();
        std::fs::write(dir.path().join("tree/inner/f"), "f").unwrap();
        let client = alice(one_share("rw", dir.path()));

        client
            .delete("/shares/rw/entries/to_delete.txt")
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(!dir.path().join("to_delete.txt").exists());
        client
            .delete("/shares/rw/entries/tree")
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(!dir.path().join("tree").exists());
        client
            .delete("/shares/rw/entries/phantom.txt")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    // ---- Regressions found by the path properties below ----

    /// Send `method uri` as alice to a writable share over `fx.share`.
    async fn send_to_fixture(
        fx: &crate::path_props::Fixture,
        method: &str,
        uri: &str,
    ) -> StatusCode {
        let client = alice(one_share("s", &fx.share));
        let request = match method {
            "GET" => client.get(uri),
            _ => client.delete(uri),
        };
        let status = request.send().await.status();
        client.assert_conformance();
        status
    }

    #[tokio::test]
    async fn test_delete_dot_segments_cannot_reach_share_root() {
        for uri in [
            "/shares/s/entries/.",
            "/shares/s/entries/sub%2F..",
            "/shares/s/entries/%2e",
            "/shares/s/entries/up%2Fshare",
        ] {
            let fx = crate::path_props::Fixture::new();
            let before = crate::path_props::snapshot(&fx.share);
            let status = send_to_fixture(&fx, "DELETE", uri).await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
                "{uri}: {status}"
            );
            assert_eq!(crate::path_props::snapshot(&fx.share), before, "{uri}");
        }
    }

    #[tokio::test]
    async fn test_delete_trailing_slash_does_not_hide_symlink() {
        let fx = crate::path_props::Fixture::new();
        let before = crate::path_props::snapshot(&fx.share);
        let status = send_to_fixture(&fx, "DELETE", "/shares/s/entries/inner_link%2F").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(crate::path_props::snapshot(&fx.share), before);
    }

    #[tokio::test]
    async fn test_get_escaping_symlinks_denied() {
        for uri in [
            "/shares/s/entries/escape_file",
            "/shares/s/entries/escape%2Foutside-secret.txt",
            "/shares/s/listing/escape",
            "/shares/s/entries/up%2Foutside%2Foutside-secret.txt",
            "/shares/s/entries/inner_link%2F..%2F..%2Foutside%2Foutside-secret.txt",
        ] {
            let fx = crate::path_props::Fixture::new();
            let status = send_to_fixture(&fx, "GET", uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
    }

    /// A symlink is never served, even one that stays inside the share.
    #[tokio::test]
    async fn test_get_symlink_inside_share_denied() {
        for uri in [
            "/shares/s/listing/inner_link",
            "/shares/s/entries/inner_link",
        ] {
            let fx = crate::path_props::Fixture::new();
            let status = send_to_fixture(&fx, "GET", uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
    }

    // ---- Property tests: path parsing and resolution ----

    mod path_properties {
        use proptest::prelude::*;

        use super::*;
        use crate::path_props::{
            Fixture, OUTSIDE_CONTENT, OUTSIDE_NAME, UriSpelling, encode_uri_path, segments,
            snapshot, uri_spelling,
        };

        /// The same spelling with every separator encoded: one path
        /// parameter carries the whole share-relative path, so a literal `/`
        /// would only reach no route at all.
        fn in_one_parameter(spelling: &UriSpelling) -> UriSpelling {
            UriSpelling {
                separators: spelling
                    .separators
                    .iter()
                    .map(|s| if *s == "/" { "%2F" } else { *s })
                    .collect(),
                ..spelling.clone()
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 512,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Whatever path a writer sends, with any spelling of separators
            /// and dots: nothing outside the share is read or deleted; a
            /// request that fails leaves the share as it was; the share root
            /// survives every delete; and every response is one the API
            /// document declares.
            #[test]
            fn requests_never_escape_the_share(
                method in 0u8..3,
                segs in segments(),
                spelling in uri_spelling(),
            ) {
                let fx = Fixture::new();
                let outside_before = snapshot(&fx.outside);
                let share_before = snapshot(&fx.share);
                let root_before = fx.root_entries();

                let client = alice(one_share("s", &fx.share));
                let encoded = encode_uri_path(&segs, &in_one_parameter(&spelling));
                let (status, body) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let response = match method {
                            0 => client.get(&format!("/shares/s/entries/{encoded}")).send().await,
                            1 => client.get(&format!("/shares/s/listing/{encoded}")).send().await,
                            _ => client.delete(&format!("/shares/s/entries/{encoded}")).send().await,
                        };
                        (response.status(), String::from_utf8_lossy(response.bytes()).into_owned())
                    });
                // An empty path matches no route; the router's own 404
                // describes no operation to conform to.
                if !encoded.is_empty() {
                    client.assert_conformance();
                }

                prop_assert_eq!(snapshot(&fx.outside), outside_before, "outside changed ({})", status);
                prop_assert_eq!(fx.root_entries(), root_before, "entry created beside the share ({})", status);
                prop_assert!(fx.share.is_dir(), "share root removed ({})", status);
                if status.is_success() {
                    prop_assert!(!body.contains(OUTSIDE_CONTENT), "outside file served ({})", status);
                    prop_assert!(!body.contains(OUTSIDE_NAME), "outside directory listed ({})", status);
                }
                match method {
                    0 | 1 => prop_assert_eq!(snapshot(&fx.share), share_before, "read changed the share"),
                    _ => {
                        if !status.is_success() {
                            prop_assert_eq!(
                                snapshot(&fx.share), share_before,
                                "failed delete ({}) changed the share", status
                            );
                        }
                    }
                }
            }
        }
    }
}
