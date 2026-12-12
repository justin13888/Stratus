//! The share endpoints.
//!
//! A share-relative path travels as one path parameter, so a `/` inside it is
//! sent as `%2F`: kynos routes no catch-all, and one parameter is a path
//! template the API document can state truthfully. The file API addressed by
//! node IDs (#19) replaces these endpoints.

pub use directory::Listing;
pub use file::AnyMedia;
pub use state::ShareState;

use std::path::{Path as FsPath, PathBuf};

use kynos::extract::body::binary::Binary;
use kynos::http::media::OctetStream;
use kynos::middleware::{Continued, Interceptor, Next};
use kynos::prelude::*;
use kynos::response::range::served::{Conditions, Delivery};
use tracing::{debug, info, warn};

use crate::auth::Identity;
use crate::config::ShareConfig;
use crate::errors::{ShareError, TooLarge, UploadError};
use crate::vfs::backend::LocalFs;
use crate::vfs::{Vfs, VfsMetadata};

mod authz;
mod directory;
mod file;
mod state;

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

/// What an upload answers with.
#[derive(Reply)]
pub enum Uploaded {
    /// A new file was created.
    #[reply(status = 201, description = "the file was created")]
    Created,
    /// An existing file was replaced.
    #[reply(status = 204, description = "the file was replaced")]
    Replaced,
}

/// The refusal of a write from a caller who has not signed in.
#[derive(Debug, thiserror::Error, ApiError)]
#[error("writing to a share needs a signed-in caller")]
#[problem(status = 403, title = "Sign-in required")]
pub struct SignInRequired;

/// Refuses an anonymous write before its body is read.
///
/// No access list grants an anonymous caller a write, so the handler would
/// refuse it anyway, but only after buffering up to
/// `network.max_request_size` of body.
pub struct RequireCaller;

impl Interceptor<crate::App> for RequireCaller {
    type Reads = ();
    type Adds = ();
    type Short = SignInRequired;

    const READS_BODY: bool = false;

    async fn intercept(
        &self,
        request: kynos::http::Request,
        reads: (),
        context: &crate::App,
        next: Next<'_, crate::App>,
    ) -> Result<Continued<()>, SignInRequired> {
        let () = reads;
        if context.identity.caller().is_none() {
            return Err(SignInRequired);
        }
        Ok(next.run(request).await)
    }
}

/// Lists the root directory of a share.
#[kynos::get("/shares/{share}/listing")]
pub async fn list_share_root(
    Inject(state): Inject<LocalShares>,
    Inject(identity): Inject<Identity>,
    Path(root): Path<ShareRoot>,
) -> Result<Json<Listing>, ShareError> {
    let result = list(&state, &identity, &root.share, "").await;
    record_share_request(&state, &root.share, 0, result.is_ok());
    result.map(Json)
}

/// Lists a directory inside a share.
#[kynos::get("/shares/{share}/listing/{path}")]
pub async fn list_share_directory(
    Inject(state): Inject<LocalShares>,
    Inject(identity): Inject<Identity>,
    Path(entry): Path<SharedPath>,
) -> Result<Json<Listing>, ShareError> {
    let result = list(&state, &identity, &entry.share, &entry.path).await;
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
    Inject(state): Inject<LocalShares>,
    Inject(identity): Inject<Identity>,
    Path(entry): Path<SharedPath>,
    conditions: Conditions,
) -> Result<Delivery<AnyMedia>, ShareError> {
    let result = read(&state, &identity, &entry.share, &entry.path, &conditions).await;
    let bytes_served = match &result {
        Ok((len, _)) => *len,
        Err(_) => 0,
    };
    record_share_request(&state, &entry.share, bytes_served, result.is_ok());
    result.map(|(_, delivery)| delivery)
}

/// Uploads a file to a share, creating or replacing it.
///
/// Missing parent directories are created.
#[kynos::put("/shares/{share}/entries/{path}")]
pub async fn put_entry(
    Inject(state): Inject<LocalShares>,
    Inject(identity): Inject<Identity>,
    Path(entry): Path<SharedPath>,
    body: Binary<OctetStream>,
) -> Result<Uploaded, UploadError> {
    let body = body.into_inner();
    let result = upload(&state, &identity, &entry.share, &entry.path, &body).await;
    record_share_request(&state, &entry.share, body.len() as u64, result.is_ok());
    result
}

/// Deletes a file, or a directory and everything in it, from a share.
#[kynos::delete("/shares/{share}/entries/{path}")]
pub async fn delete_entry(
    Inject(state): Inject<LocalShares>,
    Inject(identity): Inject<Identity>,
    Path(entry): Path<SharedPath>,
) -> Result<NoContent, ShareError> {
    let result = delete(&state, &identity, &entry.share, &entry.path).await;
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

/// Look up an enabled share and check the caller holds `permission` on it.
fn authorized_share<'a, V: Vfs>(
    state: &'a ShareState<V>,
    identity: &Identity,
    share_name: &str,
    permission: authz::Permission,
) -> Result<&'a ShareConfig, ShareError> {
    let user = identity.caller();
    let share_config = state.shares.get(share_name).ok_or_else(|| {
        warn!("Share '{}' not found", share_name);
        ShareError::NotFound(share_name.to_string())
    })?;

    if !share_config.enabled {
        warn!("Share '{}' is disabled", share_name);
        return Err(ShareError::Forbidden("the share is disabled"));
    }

    if permission >= authz::Permission::Write && share_config.read_only {
        return Err(ShareError::Forbidden("the share is read-only"));
    }

    if !authz::check_permission(user, share_config, permission) {
        warn!(
            "User {:?} denied {:?} access to share '{}'",
            user.map(|u| &u.username),
            permission,
            share_name
        );
        return Err(ShareError::Forbidden("access to the share is denied"));
    }
    Ok(share_config)
}

/// The share root with every symlink in it resolved.
async fn canonical_root<V: Vfs>(
    vfs: &V,
    share_config: &ShareConfig,
) -> Result<PathBuf, ShareError> {
    vfs.canonicalize(&share_config.path).await.map_err(|e| {
        warn!("Failed to canonicalize share path: {}", e);
        ShareError::Internal
    })
}

/// An existing entry of a share, resolved and checked to lie inside it.
struct Resolved {
    canonical_share_path: PathBuf,
    /// The entry with every symlink resolved.
    path: PathBuf,
    /// What the entry is; for a followed symlink, what it points at.
    metadata: VfsMetadata,
}

/// Resolve `file_path` inside the share, refusing anything that escapes it.
async fn resolve_existing<V: Vfs>(
    vfs: &V,
    share_config: &ShareConfig,
    file_path: &str,
) -> Result<Resolved, ShareError> {
    let requested_path = vfs.join(&share_config.path, file_path);
    let canonical_share_path = canonical_root(vfs, share_config).await?;

    let metadata = vfs.metadata(&requested_path).await.map_err(|e| {
        warn!("Failed to get metadata for {:?}: {}", requested_path, e);
        ShareError::PathNotFound
    })?;

    if metadata.is_symlink && !share_config.follow_symlinks {
        warn!(
            "Symlink access denied (follow_symlinks=false): {:?}",
            requested_path
        );
        return Err(ShareError::Forbidden("the path is a symlink"));
    }

    // Validate that the path, including symlink targets, stays within bounds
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

    // A followed symlink is served as what it points at: a link to a
    // directory is listed, not streamed as a file.
    let metadata = if metadata.is_symlink {
        vfs.metadata(&path).await.map_err(|e| {
            warn!(
                "Failed to get metadata for symlink target {:?}: {}",
                path, e
            );
            ShareError::PathNotFound
        })?
    } else {
        metadata
    };

    Ok(Resolved {
        canonical_share_path,
        path,
        metadata,
    })
}

/// List the directory at `file_path` in the share.
async fn list<V: Vfs>(
    state: &ShareState<V>,
    identity: &Identity,
    share_name: &str,
    file_path: &str,
) -> Result<Listing, ShareError> {
    debug!("Listing share '{}' path '{}'", share_name, file_path);
    let share_config = authorized_share(state, identity, share_name, authz::Permission::Read)?;
    let _permit = state.admit(share_name).await;

    let start = std::time::Instant::now();
    let resolved = resolve_existing(&state.vfs, share_config, file_path).await?;
    crate::metrics::record_file_operation("metadata", start.elapsed());

    if !resolved.metadata.is_dir {
        return Err(ShareError::WrongKind(
            "the path names a file, not a directory",
        ));
    }
    if !share_config.browseable {
        return Err(ShareError::Forbidden("directory listing is disabled"));
    }
    directory::list_directory(
        &resolved.path,
        share_config,
        &resolved.canonical_share_path,
        &state.vfs,
    )
    .await
}

/// Read the file at `file_path` in the share, returning its length too.
async fn read<V: Vfs>(
    state: &ShareState<V>,
    identity: &Identity,
    share_name: &str,
    file_path: &str,
    conditions: &Conditions,
) -> Result<(u64, Delivery<AnyMedia>), ShareError> {
    debug!("Serving share '{}' path '{}'", share_name, file_path);
    let share_config = authorized_share(state, identity, share_name, authz::Permission::Read)?;
    let _permit = state.admit(share_name).await;

    let start = std::time::Instant::now();
    let resolved = resolve_existing(&state.vfs, share_config, file_path).await?;
    crate::metrics::record_file_operation("metadata", start.elapsed());

    if resolved.metadata.is_dir {
        return Err(ShareError::WrongKind(
            "the path names a directory, not a file",
        ));
    }
    let delivery = file::serve_file(&resolved.path, conditions, &state.vfs).await?;
    Ok((resolved.metadata.len, delivery))
}

/// Lexically normalize a path by resolving `.` and `..` components without
/// touching the filesystem. This is used to detect path-traversal in write
/// operations where the target file does not yet exist.
fn normalize_path(path: &FsPath) -> PathBuf {
    use std::path::Component;
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            c => result.push(c),
        }
    }
    result
}

/// Write `body` to `file_path` in the share.
async fn upload<V: Vfs>(
    state: &ShareState<V>,
    identity: &Identity,
    share_name: &str,
    file_path: &str,
    body: &[u8],
) -> Result<Uploaded, UploadError> {
    let share_config = authorized_share(state, identity, share_name, authz::Permission::Write)?;
    let _permit = state.admit(share_name).await;

    // Enforce per-share max_file_size (0 = unlimited)
    if share_config.max_file_size > 0 && body.len() as u64 > share_config.max_file_size {
        return Err(TooLarge {
            limit: share_config.max_file_size,
        }
        .into());
    }

    let canonical_share_path = canonical_root(&state.vfs, share_config).await?;

    // Build the target path and lexically normalize to catch `..` traversal
    let target = normalize_path(&canonical_share_path.join(file_path));
    if target == canonical_share_path {
        return Err(ShareError::BadPath("cannot upload to the share root").into());
    }
    if !target.starts_with(&canonical_share_path) {
        warn!(
            "Upload path traversal attempt: {:?} escapes {:?}",
            target, canonical_share_path
        );
        return Err(ShareError::Forbidden("the path leaves the share").into());
    }

    let parent = target
        .parent()
        .map(FsPath::to_path_buf)
        .ok_or(ShareError::BadPath("the path names no file"))?;

    // Before creating anything, resolve the deepest existing ancestor of the
    // parent: a symlink there would make `create_dir_all` build directories
    // outside the share before the check after it could refuse.
    let mut ancestor = parent.clone();
    loop {
        match state.vfs.canonicalize(&ancestor).await {
            Ok(resolved) if resolved.starts_with(&canonical_share_path) => break,
            Ok(resolved) => {
                warn!(
                    "Upload ancestor {:?} resolves outside share {:?}",
                    resolved, canonical_share_path
                );
                return Err(ShareError::Forbidden("the path leaves the share").into());
            }
            Err(_) => {
                if !ancestor.pop() || !ancestor.starts_with(&canonical_share_path) {
                    return Err(ShareError::BadPath("the path cannot be created").into());
                }
            }
        }
    }

    // Ensure parent directory exists (create if needed) then re-validate via
    // canonicalize to catch any symlink-based escape in intermediate dirs.
    if let Err(e) = state.vfs.create_dir_all(&parent).await {
        warn!(
            "Failed to create parent directories for {:?}: {}",
            target, e
        );
        return Err(ShareError::Internal.into());
    }
    match state.vfs.canonicalize(&parent).await {
        Ok(canonical_parent) if canonical_parent.starts_with(&canonical_share_path) => {}
        Ok(canonical_parent) => {
            warn!(
                "Upload parent {:?} resolves outside share {:?}",
                canonical_parent, canonical_share_path
            );
            return Err(ShareError::Forbidden("the path leaves the share").into());
        }
        Err(e) => {
            warn!("Failed to canonicalize parent {:?}: {}", parent, e);
            return Err(ShareError::Internal.into());
        }
    }

    // Check if file already exists (determines response code)
    let existing = state.vfs.metadata(&target).await.ok();
    let file_exists = existing.is_some();

    if existing.as_ref().is_some_and(|m| m.is_dir) {
        return Err(ShareError::WrongKind("the path names a directory, not a file").into());
    }

    // `write` follows a symlink at the target, so writing through one must
    // honour `follow_symlinks` and land inside the share, as reads do.
    if existing.is_some_and(|m| m.is_symlink) {
        if !share_config.follow_symlinks {
            warn!(
                "Upload to symlink denied (follow_symlinks=false): {:?}",
                target
            );
            return Err(ShareError::Forbidden("the path is a symlink").into());
        }
        match state
            .vfs
            .validate_path_within_base(&target, &canonical_share_path)
            .await
        {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                warn!(
                    "Upload symlink {:?} resolves outside share {:?}",
                    target, canonical_share_path
                );
                return Err(ShareError::Forbidden("the path leaves the share").into());
            }
        }
    }

    if let Err(e) = state.vfs.write(&target, body).await {
        warn!("Failed to write {:?}: {}", target, e);
        return Err(ShareError::Internal.into());
    }

    info!(
        "User {:?} uploaded {} bytes to share '{}' path {:?}",
        identity.caller().map(|u| &u.username),
        body.len(),
        share_name,
        target
    );

    Ok(if file_exists {
        Uploaded::Replaced
    } else {
        Uploaded::Created
    })
}

/// Delete the file or directory at `file_path` in the share.
async fn delete<V: Vfs>(
    state: &ShareState<V>,
    identity: &Identity,
    share_name: &str,
    file_path: &str,
) -> Result<(), ShareError> {
    let share_config = authorized_share(state, identity, share_name, authz::Permission::Write)?;
    let _permit = state.admit(share_name).await;

    // Only plain names may address what is deleted. A `.` or `..` segment can
    // name the share root itself, and a trailing `/` makes `metadata` follow a
    // final symlink, hiding it from the `follow_symlinks` check; rebuilding
    // the path from its components drops the trailing `/` and lets the rest be
    // refused.
    let mut requested_path = share_config.path.clone();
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

    let canonical_share_path = canonical_root(&state.vfs, share_config).await?;

    let metadata = state
        .vfs
        .metadata(&requested_path)
        .await
        .map_err(|_| ShareError::PathNotFound)?;

    if metadata.is_symlink && !share_config.follow_symlinks {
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
    if !metadata.is_symlink
        && let Ok(resolved) = state.vfs.canonicalize(&requested_path).await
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
        identity.caller().map(|u| &u.username),
        requested_path,
        share_name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};

    use super::*;
    use crate::auth::User;
    use crate::config::ShareConfig;
    use crate::middleware::MiddlewareConfig;
    use crate::test_utils::ShareConfigBuilder;

    /// A client whose every request comes from `identity`.
    fn client_as(
        shares: HashMap<String, ShareConfig>,
        identity: Identity,
    ) -> TestClient<crate::App> {
        let mut app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached());
        app.identity = identity;
        let router = crate::router(&MiddlewareConfig::default(), 1024 * 1024).unwrap();
        TestClient::new(router.build(app).unwrap())
    }

    fn anonymous(shares: HashMap<String, ShareConfig>) -> TestClient<crate::App> {
        client_as(shares, Identity::Anonymous)
    }

    fn alice(shares: HashMap<String, ShareConfig>) -> TestClient<crate::App> {
        client_as(shares, Identity::Fixed(User::new("alice")))
    }

    fn one_share(name: &str, config: ShareConfig) -> HashMap<String, ShareConfig> {
        HashMap::from([(name.to_string(), config)])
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

    // ---- Anonymous callers ----

    #[tokio::test]
    async fn test_unknown_share_is_not_found() {
        let client = anonymous(HashMap::new());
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
                let client = anonymous(one_share(
                    "known",
                    ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
                ));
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

    #[tokio::test]
    async fn test_disabled_share_is_forbidden() {
        let dir = tempfile::tempdir().unwrap();
        let client = alice(one_share(
            "myshare",
            ShareConfigBuilder::new(dir.path()).enabled(false).build(),
        ));
        client
            .get("/shares/myshare/listing")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_guest_ok_share_is_readable_anonymously() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hello").unwrap();
        let client = anonymous(one_share(
            "pub",
            ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
        ));
        let response = client.get("/shares/pub/entries/hello.txt").send().await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.text(), "hello");
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_private_share_refuses_anonymous_reads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), "data").unwrap();
        let client = anonymous(one_share(
            "private",
            ShareConfigBuilder::new(dir.path()).guest_ok(false).build(),
        ));
        client
            .get("/shares/private/listing")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client
            .get("/shares/private/entries/secret.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client.assert_conformance();
    }

    /// With no sign-in, nothing is writable, even a writable guest share.
    #[tokio::test]
    async fn test_anonymous_callers_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "kept").unwrap();
        let client = anonymous(one_share(
            "pub",
            ShareConfigBuilder::new(dir.path())
                .guest_ok(true)
                .read_only(false)
                .build(),
        ));
        client
            .put("/shares/pub/entries/new.txt")
            .body("application/octet-stream", "data")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client
            .delete("/shares/pub/entries/keep.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(!dir.path().join("new.txt").exists());
        assert!(dir.path().join("keep.txt").exists());
        client.assert_conformance();
    }

    /// An anonymous upload is refused from its head: a body that never
    /// arrives is not waited for.
    #[tokio::test]
    async fn test_anonymous_upload_is_refused_before_its_body() {
        let dir = tempfile::tempdir().unwrap();
        let client = anonymous(one_share(
            "pub",
            ShareConfigBuilder::new(dir.path())
                .guest_ok(true)
                .read_only(false)
                .build(),
        ));
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client
                .put("/shares/pub/entries/new.txt")
                .stalled_body("application/octet-stream")
                .send(),
        )
        .await
        .expect("the server waited for the body");
        response.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(
            response.problem().title.as_deref(),
            Some("Sign-in required")
        );
    }

    // ---- Reads ----

    #[tokio::test]
    async fn test_restricted_share_admits_listed_user() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), "data").unwrap();
        let config = ShareConfigBuilder::new(dir.path())
            .guest_ok(false)
            .with_read_access(vec!["alice"])
            .build();
        let client = alice(one_share("restricted", config.clone()));
        client
            .get("/shares/restricted/entries/secret.txt")
            .send()
            .await
            .assert_status(StatusCode::OK);
        let bob = client_as(
            one_share("restricted", config),
            Identity::Fixed(User::new("bob")),
        );
        bob.get("/shares/restricted/entries/secret.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_listing_is_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readme.md"), "# hi").unwrap();
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "guide").unwrap();
        let client = anonymous(one_share(
            "docs",
            ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
        ));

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
        let client = anonymous(one_share(
            "s",
            ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
        ));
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
    async fn test_listing_disabled_when_not_browseable() {
        let dir = tempfile::tempdir().unwrap();
        let client = anonymous(one_share(
            "s",
            ShareConfigBuilder::new(dir.path())
                .guest_ok(true)
                .browseable(false)
                .build(),
        ));
        client
            .get("/shares/s/listing")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_encoded_separator_reaches_nested_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/nested.txt"), "nested").unwrap();
        let client = anonymous(one_share(
            "s",
            ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
        ));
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
        let client = anonymous(one_share(
            "s",
            ShareConfigBuilder::new(dir.path()).guest_ok(true).build(),
        ));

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

        let client = anonymous(one_share(
            "share",
            ShareConfigBuilder::new(share_dir.path())
                .guest_ok(true)
                .follow_symlinks(false)
                .build(),
        ));
        client
            .get("/shares/share/entries/link%2Fsecret.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    // ---- Uploads ----

    fn writable(dir: &std::path::Path) -> ShareConfig {
        ShareConfigBuilder::new(dir)
            .guest_ok(false)
            .read_only(false)
            .build()
    }

    #[tokio::test]
    async fn test_upload_creates_then_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let client = alice(one_share("rw", writable(dir.path())));
        client
            .put("/shares/rw/entries/new_file.txt")
            .body("application/octet-stream", "hello")
            .send()
            .await
            .assert_status(StatusCode::CREATED);
        assert_eq!(
            std::fs::read(dir.path().join("new_file.txt")).unwrap(),
            b"hello"
        );
        client
            .put("/shares/rw/entries/new_file.txt")
            .body("application/octet-stream", "new content")
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("new_file.txt")).unwrap(),
            "new content"
        );
        // Missing parents are created.
        client
            .put("/shares/rw/entries/a%2Fb%2Fc.txt")
            .body("application/octet-stream", "deep")
            .send()
            .await
            .assert_status(StatusCode::CREATED);
        assert_eq!(
            std::fs::read(dir.path().join("a/b/c.txt")).unwrap(),
            b"deep"
        );
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_upload_refusals() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        let mut limited = writable(dir.path());
        limited.max_file_size = 4;
        let mut shares = one_share("limited", limited);
        shares.insert(
            "ro".to_string(),
            ShareConfigBuilder::new(dir.path()).read_only(true).build(),
        );
        let client = alice(shares);

        let too_large = client
            .put("/shares/limited/entries/file.txt")
            .body("application/octet-stream", "hello")
            .send()
            .await;
        too_large.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large.problem().extension::<u64>("limit"), Some(4));

        client
            .put("/shares/ro/entries/file.txt")
            .body("application/octet-stream", "data")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        client
            .put("/shares/limited/entries/dir")
            .body("application/octet-stream", "x")
            .send()
            .await
            .assert_status(StatusCode::CONFLICT);
        client
            .put("/shares/limited/entries/sub%2F..")
            .body("application/octet-stream", "x")
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client
            .put("/shares/limited/entries/file.txt")
            .body("text/plain", "x")
            .send()
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(!dir.path().join("file.txt").exists());
        client.assert_conformance();
    }

    /// The server-wide cap applies before any share is consulted.
    #[tokio::test]
    async fn test_upload_over_the_server_cap_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = crate::App::new(
            &one_share("rw", writable(dir.path())),
            crate::metrics::MetricsHandle::detached(),
        );
        app.identity = Identity::Fixed(User::new("alice"));
        let router = crate::router(&MiddlewareConfig::default(), 4).unwrap();
        let client = TestClient::new(router.build(app).unwrap());
        client
            .put("/shares/rw/entries/file.txt")
            .body("application/octet-stream", "hello")
            .send()
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!dir.path().join("file.txt").exists());
        client.assert_conformance();
    }

    // ---- Deletes ----

    #[tokio::test]
    async fn test_delete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("to_delete.txt"), "gone").unwrap();
        std::fs::create_dir_all(dir.path().join("tree/inner")).unwrap();
        std::fs::write(dir.path().join("tree/inner/f"), "f").unwrap();
        let mut shares = one_share("rw", writable(dir.path()));
        shares.insert(
            "ro".to_string(),
            ShareConfigBuilder::new(dir.path()).read_only(true).build(),
        );
        let client = alice(shares);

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

        std::fs::write(dir.path().join("file.txt"), "data").unwrap();
        client
            .delete("/shares/ro/entries/file.txt")
            .send()
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(dir.path().join("file.txt").exists());
        client.assert_conformance();
    }

    // ---- Regressions found by the path properties below ----

    /// Send `method uri` as alice to a writable share over `fx.share`.
    async fn send_to_fixture(
        fx: &crate::path_props::Fixture,
        follow_symlinks: bool,
        method: &str,
        uri: &str,
    ) -> StatusCode {
        let client = alice(one_share(
            "s",
            ShareConfigBuilder::new(&fx.share)
                .read_only(false)
                .follow_symlinks(follow_symlinks)
                .build(),
        ));
        let request = match method {
            "GET" => client.get(uri),
            "PUT" => client.put(uri),
            _ => client.delete(uri),
        };
        let request = if method == "PUT" {
            request.body("application/octet-stream", "payload")
        } else {
            request
        };
        let status = request.send().await.status();
        client.assert_conformance();
        status
    }

    #[tokio::test]
    async fn test_upload_through_escaping_dir_symlink_creates_nothing_outside() {
        let fx = crate::path_props::Fixture::new();
        let before = crate::path_props::snapshot(&fx.outside);
        let status =
            send_to_fixture(&fx, true, "PUT", "/shares/s/entries/escape%2Fnewdir%2Fx").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(crate::path_props::snapshot(&fx.outside), before);
    }

    #[tokio::test]
    async fn test_upload_through_escaping_file_symlink_denied() {
        for follow in [false, true] {
            for name in ["escape_file", "dangling"] {
                let fx = crate::path_props::Fixture::new();
                let before = crate::path_props::snapshot(&fx.outside);
                let uri = format!("/shares/s/entries/{name}");
                let status = send_to_fixture(&fx, follow, "PUT", &uri).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{name} follow={follow}");
                assert_eq!(crate::path_props::snapshot(&fx.outside), before);
            }
        }
    }

    #[tokio::test]
    async fn test_upload_through_inside_symlink_allowed_when_following() {
        let fx = crate::path_props::Fixture::new();
        let status =
            send_to_fixture(&fx, true, "PUT", "/shares/s/entries/inner_link%2Fup.txt").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            std::fs::read(fx.share.join("sub/up.txt")).unwrap(),
            b"payload"
        );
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
            let status = send_to_fixture(&fx, true, "DELETE", uri).await;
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
        let status = send_to_fixture(&fx, false, "DELETE", "/shares/s/entries/inner_link%2F").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(crate::path_props::snapshot(&fx.share), before);
    }

    #[tokio::test]
    async fn test_get_escaping_symlinks_denied_when_following() {
        for uri in [
            "/shares/s/entries/escape_file",
            "/shares/s/entries/escape%2Foutside-secret.txt",
            "/shares/s/listing/escape",
            "/shares/s/entries/up%2Foutside%2Foutside-secret.txt",
            "/shares/s/entries/inner_link%2F..%2F..%2Foutside%2Foutside-secret.txt",
        ] {
            let fx = crate::path_props::Fixture::new();
            let status = send_to_fixture(&fx, true, "GET", uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
    }

    #[tokio::test]
    async fn test_get_symlink_to_directory_serves_listing() {
        let fx = crate::path_props::Fixture::new();
        let client = anonymous(one_share(
            "s",
            ShareConfigBuilder::new(&fx.share)
                .guest_ok(true)
                .follow_symlinks(true)
                .build(),
        ));
        let response = client.get("/shares/s/listing/inner_link").send().await;
        response.assert_status(StatusCode::OK);
        assert_eq!(listed_names(&response), ["nested.txt"]);
    }

    // ---- Property tests: path parsing and resolution ----

    mod path_properties {
        use std::path::{Component, Path, PathBuf};

        use proptest::prelude::*;

        use super::*;
        use crate::path_props::{
            Fixture, OUTSIDE_CONTENT, OUTSIDE_NAME, UriSpelling, decoded_path, encode_uri_path,
            segments, snapshot, uri_spelling,
        };

        /// Reference model of `normalize_path(base.join(file_path))`: split on
        /// `/` only, drop empty and `.` segments, pop on `..` but never above
        /// the root, and restart from the root on an absolute `file_path`.
        fn model_normalize(base: &Path, file_path: &str) -> PathBuf {
            let mut stack: Vec<String> = base
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            if file_path.starts_with('/') {
                stack.clear();
            }
            for seg in file_path.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        stack.pop();
                    }
                    s => stack.push(s.to_string()),
                }
            }
            let mut out = PathBuf::from("/");
            out.extend(stack);
            out
        }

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

            /// `normalize_path` matches the reference model: it resolves dot
            /// segments lexically, never climbs above `/`, and does not decode
            /// percent-escapes, so a literal `%2F` stays inside one name.
            #[test]
            fn normalize_path_matches_model(segs in segments(), spelling in uri_spelling()) {
                let base = Path::new("/srv/share");
                let file_path = decoded_path(&segs, &spelling);
                let got = normalize_path(&base.join(&file_path));
                prop_assert_eq!(got, model_normalize(base, &file_path));
            }

            /// The output holds no `.` or `..` component, so a `starts_with`
            /// check on it cannot be fooled by a dot segment, and
            /// normalizing twice changes nothing.
            #[test]
            fn normalize_path_is_dot_free_and_idempotent(
                segs in segments(),
                spelling in uri_spelling(),
            ) {
                let file_path = decoded_path(&segs, &spelling);
                let once = normalize_path(&Path::new("/srv/share").join(&file_path));
                prop_assert!(
                    once.components()
                        .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
                    "dot component left in {:?}", once
                );
                prop_assert_eq!(normalize_path(&once), once);
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 512,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Whatever path a writer sends, with any spelling of separators
            /// and dots, and whether or not the share follows symlinks:
            /// nothing outside the share is read, written, created, or deleted;
            /// a request that fails leaves the share as it was (uploads aside,
            /// which may create parent directories inside the share); the share
            /// root survives every delete; and every response is one the API
            /// document declares.
            #[test]
            fn requests_never_escape_the_share(
                method in 0u8..4,
                follow_symlinks in any::<bool>(),
                segs in segments(),
                spelling in uri_spelling(),
            ) {
                let fx = Fixture::new();
                let outside_before = snapshot(&fx.outside);
                let share_before = snapshot(&fx.share);
                let root_before = fx.root_entries();

                let client = alice(one_share(
                    "s",
                    ShareConfigBuilder::new(&fx.share)
                        .guest_ok(true)
                        .read_only(false)
                        .follow_symlinks(follow_symlinks)
                        .build(),
                ));
                let encoded = encode_uri_path(&segs, &in_one_parameter(&spelling));
                let (status, body) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let response = match method {
                            0 => client.get(&format!("/shares/s/entries/{encoded}")).send().await,
                            1 => client.get(&format!("/shares/s/listing/{encoded}")).send().await,
                            2 => {
                                client
                                    .put(&format!("/shares/s/entries/{encoded}"))
                                    .body("application/octet-stream", "payload")
                                    .send()
                                    .await
                            }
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
                    2 => {
                        if status.is_success() {
                            prop_assert!(
                                snapshot(&fx.share).values().any(|v| v == "file:payload"),
                                "upload reported {} but wrote nothing in the share", status
                            );
                        }
                    }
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
