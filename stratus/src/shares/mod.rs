//! The share endpoints.
//!
//! A share's entries are addressed by node ID only (`nodes`, #19): no
//! operation takes a share-relative path. A client starts at the share's
//! root and looks each entry up by one name at a time; reads, writes
//! (`nodes::writes`, #2), new directories, moves, and deletes into the trash
//! (#8) all name the entry by the ID it was given. What lives here is what
//! every share operation shares: which share a caller may reach, the caller's
//! own home, and the per-share request metrics.

pub use state::ShareState;

use std::path::PathBuf;

use kynos::prelude::*;
use tracing::{error, warn};

use crate::auth::User;
use crate::auth::user::{Home, claim_home};
use crate::config::Share;
use crate::errors::ShareError;
use crate::vfs::Vfs;
use crate::vfs::backend::LocalFs;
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

/// What a path naming only a share, such as `/shares/{share}/root`, captures.
#[derive(Schema, PathParams)]
pub struct ShareRoot {
    /// The share's configured name.
    pub share: String,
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
            volume: homes.volume.clone(),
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

    /// A node as the API describes it, as far as these tests read it.
    #[derive(serde::Deserialize)]
    struct Got {
        id: String,
        name: String,
    }

    fn listed_names(response: &TestResponse) -> Vec<String> {
        response
            .json_at::<Vec<Got>>("/entries")
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    /// Send `GET uri` with `token`, or with the client's own default header
    /// where there is none.
    async fn get(client: &TestClient<crate::App>, uri: &str, token: Option<&str>) -> TestResponse {
        let request = client.get(uri);
        match token {
            Some(token) => request.bearer(token),
            None => request,
        }
        .send()
        .await
    }

    /// The ID of the node `names` lead to from the root of `share`, looked
    /// up one name at a time, or the status of the first request that did
    /// not answer 200.
    async fn resolve(
        client: &TestClient<crate::App>,
        share: &str,
        token: Option<&str>,
        names: &[&str],
    ) -> Result<String, StatusCode> {
        let response = get(client, &format!("/shares/{share}/root"), token).await;
        if response.status() != StatusCode::OK {
            return Err(response.status());
        }
        let mut id = response.json::<Got>().id;
        for name in names {
            let uri = format!("/shares/{share}/nodes/{id}/children/{name}");
            let response = get(client, &uri, token).await;
            if response.status() != StatusCode::OK {
                return Err(response.status());
            }
            id = response.json::<Got>().id;
        }
        Ok(id)
    }

    /// `GET` the node `names` lead to in `share`, with `suffix` (such as
    /// `/content` or `/children`) after its ID.
    async fn get_node(
        client: &TestClient<crate::App>,
        share: &str,
        token: Option<&str>,
        names: &[&str],
        suffix: &str,
    ) -> TestResponse {
        let id = resolve(client, share, token, names).await.unwrap();
        get(
            client,
            &format!("/shares/{share}/nodes/{id}{suffix}"),
            token,
        )
        .await
    }

    /// A node ID no share has issued.
    fn unissued_id() -> String {
        nodes::index::NodeId::random().to_string()
    }

    // ---- Unknown shares, and callers without a token ----

    #[tokio::test]
    async fn test_unknown_share_is_not_found() {
        let client = alice(HashMap::new());
        client
            .get("/shares/noexist/root")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client
            .get(&format!("/shares/noexist/nodes/{}/content", unissued_id()))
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
                    "/shares/known/root".to_string(),
                    "/shares/unknown-a/root".to_string(),
                    format!("/shares/unknown-b/nodes/{}/content", unissued_id()),
                ] {
                    client.get(&uri).send().await;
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
            .get("/shares/private/root")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED)
            .assert_header("www-authenticate", "Bearer");
        client
            .get(&format!("/shares/private/nodes/{}/content", unissued_id()))
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        // An unknown share is not revealed either.
        client
            .get("/shares/noexist/root")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client
            .get("/shares/private/root")
            .bearer("stratus_at_not-a-token")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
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

        let listing = get_node(client, "home", Some(&alice), &[], "/children").await;
        listing.assert_status(StatusCode::OK);
        assert!(listed_names(&listing).is_empty());
        assert!(dir.path().join("alice").is_dir());
        std::fs::write(dir.path().join("alice/notes.txt"), "mine").unwrap();
        let notes = resolve(client, "home", Some(&alice), &["notes.txt"])
            .await
            .unwrap();
        let read = get(
            client,
            &format!("/shares/home/nodes/{notes}/content"),
            Some(&alice),
        )
        .await;
        read.assert_status(StatusCode::OK);
        assert_eq!(read.text(), "mine");

        for other in [&bob, &root] {
            // Their own home holds no such file, a name cannot climb out of
            // it, and alice's ID is unknown in it.
            assert_eq!(
                resolve(client, "home", Some(other), &["notes.txt"]).await,
                Err(StatusCode::NOT_FOUND)
            );
            for climb in ["..", "..%2Falice%2Fnotes.txt"] {
                assert_eq!(
                    resolve(client, "home", Some(other), &[climb]).await,
                    Err(StatusCode::BAD_REQUEST)
                );
            }
            get(
                client,
                &format!("/shares/home/nodes/{notes}/content"),
                Some(other),
            )
            .await
            .assert_status(StatusCode::GONE);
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
                .get("/shares/home/root")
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
            .get("/shares/home/root")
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
            .get("/shares/home/root")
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

        for suffix in [
            "root".to_string(),
            format!("nodes/{}/content", unissued_id()),
        ] {
            let unknown = get(client, &format!("/shares/noexist/{suffix}"), Some(&alice)).await;
            unknown.assert_status(StatusCode::NOT_FOUND);
            let hidden = get(client, &format!("/shares/private/{suffix}"), Some(&alice)).await;
            hidden.assert_status(StatusCode::NOT_FOUND);
            assert_eq!(
                hidden.text().replace("private", "noexist"),
                unknown.text(),
                "an ungranted share is told apart from an unknown one"
            );
        }
        assert!(dir.path().join("secret.txt").exists());

        let as_admin = get_node(client, "private", Some(&root), &["secret.txt"], "/content").await;
        as_admin.assert_status(StatusCode::OK);
        assert_eq!(as_admin.text(), "data");
        client.assert_conformance();
    }

    /// Read lets a caller list and download. That it writes nothing is the
    /// write operations' tests to show (`nodes::writes`).
    #[tokio::test]
    async fn test_read_grant_lists_and_downloads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "kept").unwrap();
        let server = Server::new(one_share("docs", dir.path()));
        let alice = server.sign_in("alice", &[]);
        grant(&server.auth, "docs", "user:alice", Access::Read);
        let client = &server.client;

        let listing = get_node(client, "docs", Some(&alice), &[], "/children").await;
        listing.assert_status(StatusCode::OK);
        assert_eq!(listed_names(&listing), ["keep.txt"]);
        let read = get_node(client, "docs", Some(&alice), &["keep.txt"], "/content").await;
        read.assert_status(StatusCode::OK);
        assert_eq!(read.text(), "kept");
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
            let request = client.get("/shares/docs/root").bearer(&token);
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

    /// A listing is JSON, and names every entry, dot files included: nothing
    /// is filtered by name.
    #[tokio::test]
    async fn test_listing_is_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readme.md"), "# hi").unwrap();
        std::fs::write(dir.path().join(".hidden"), "secret").unwrap();
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "guide").unwrap();
        let client = alice(one_share("docs", dir.path()));

        let root = get_node(&client, "docs", None, &[], "/children").await;
        root.assert_status(StatusCode::OK)
            .assert_content_type("application/json");
        assert_eq!(listed_names(&root), [".hidden", "docs", "readme.md"]);
        assert_eq!(root.json_at::<String>("/entries/1/kind"), "directory");
        assert_eq!(root.json_at::<u64>("/entries/2/size"), 4);

        let nested = get_node(&client, "docs", None, &["docs"], "/children").await;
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
        get_node(&client, "s", None, &["dir"], "/content")
            .await
            .assert_status(StatusCode::CONFLICT);
        get_node(&client, "s", None, &["file.txt"], "/children")
            .await
            .assert_status(StatusCode::CONFLICT);
        client.assert_conformance();
    }

    /// A nested file is reached one name at a time: a name holding an
    /// encoded separator is refused, and a literal one reaches no route.
    #[tokio::test]
    async fn test_nested_file_is_reached_one_name_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/nested.txt"), "nested").unwrap();
        let client = alice(one_share("s", dir.path()));
        let response = get_node(&client, "s", None, &["sub", "nested.txt"], "/content").await;
        response.assert_status(StatusCode::OK);
        assert_eq!(response.text(), "nested");

        let root = resolve(&client, "s", None, &[]).await.unwrap();
        get(
            &client,
            &format!("/shares/s/nodes/{root}/children/sub%2Fnested.txt"),
            None,
        )
        .await
        .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
        get(
            &client,
            &format!("/shares/s/nodes/{root}/children/sub/nested.txt"),
            None,
        )
        .await
        .assert_status(StatusCode::NOT_FOUND);
    }

    /// A download names its type and length and dates itself; ranges and
    /// conditional reads are `nodes::tests::test_ranged_and_conditional_reads`.
    #[tokio::test]
    async fn test_file_download_headers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("data.txt"), "abcdefghij").unwrap();
        std::fs::write(dir.path().join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(dir.path().join("blob.unknownext123"), "blob").unwrap();
        let client = alice(one_share("s", dir.path()));

        get_node(&client, "s", None, &["data.txt"], "/content")
            .await
            .assert_status(StatusCode::OK)
            .assert_header("accept-ranges", "bytes")
            .assert_header("content-length", "10")
            .assert_content_type("text/plain")
            .assert_has_header("etag")
            .assert_has_header("last-modified");
        get_node(&client, "s", None, &["index.html"], "/content")
            .await
            .assert_content_type("text/html");
        get_node(&client, "s", None, &["blob.unknownext123"], "/content")
            .await
            .assert_content_type("application/octet-stream");

        assert_eq!(
            resolve(&client, "s", None, &["missing.txt"]).await,
            Err(StatusCode::NOT_FOUND)
        );
        client.assert_conformance();
    }

    /// No operation takes a share-relative path: the path routes are gone,
    /// for every method, and a delete goes through the node API, into the
    /// trash.
    #[tokio::test]
    async fn test_no_operation_takes_a_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "kept").unwrap();
        let client = alice(one_share("rw", dir.path()));
        for response in [
            client.get("/shares/rw/listing").send().await,
            client.get("/shares/rw/listing/keep.txt").send().await,
            client.get("/shares/rw/entries/keep.txt").send().await,
            client.head("/shares/rw/entries/keep.txt").send().await,
            client.put("/shares/rw/entries/keep.txt").send().await,
            client.delete("/shares/rw/entries/keep.txt").send().await,
        ] {
            assert!(
                response.status() == StatusCode::METHOD_NOT_ALLOWED
                    || response.status() == StatusCode::NOT_FOUND,
                "{}",
                response.status()
            );
        }
        assert_eq!(std::fs::read(dir.path().join("keep.txt")).unwrap(), b"kept");
    }

    // ---- Regressions found by the path properties below ----

    /// No symlink is served, wherever it points: one escaping the share,
    /// one into its parent, and one that stays inside it are all names the
    /// share does not hold.
    #[tokio::test]
    async fn test_symlinks_are_never_reached() {
        let fx = crate::path_props::Fixture::new();
        let client = alice(one_share("s", &fx.share));
        for names in [
            &["escape_file"][..],
            &["escape"],
            &["escape", "outside-secret.txt"],
            &["dangling"],
            &["up"],
            &["inner_link"],
            &["inner_link", "nested.txt"],
        ] {
            assert_eq!(
                resolve(&client, "s", None, names).await,
                Err(StatusCode::NOT_FOUND),
                "{names:?}"
            );
        }
        // Nor is one reached through a name that carries a path.
        let root = resolve(&client, "s", None, &[]).await.unwrap();
        for name in [
            "escape%2Foutside-secret.txt",
            "up%2Foutside%2Foutside-secret.txt",
            "inner_link%2F..%2F..%2Foutside%2Foutside-secret.txt",
        ] {
            get(
                &client,
                &format!("/shares/s/nodes/{root}/children/{name}"),
                None,
            )
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        }
        client.assert_conformance();
    }

    // ---- Property tests: names and resolution ----

    mod path_properties {
        use proptest::prelude::*;

        use super::*;
        use crate::path_props::{
            Fixture, OUTSIDE_CONTENT, OUTSIDE_NAME, UriSpelling, encode_uri_path, segments,
            snapshot, uri_spelling,
        };

        /// The same spelling with every separator encoded, so the whole path
        /// travels as one name parameter: a literal `/` would only reach no
        /// route at all.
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
            // Each case sends several requests, a lookup per name, and each
            // lookup commits to the node index: 128 cases send about as many
            // requests as 512 single-request cases did on the path routes.
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// Whatever names a reader sends, one lookup at a time or a whole
            /// path as one name, with any spelling of separators and dots,
            /// and then reads or lists what they reach: nothing outside the
            /// share is read; a read leaves the share as it was; and every
            /// response is one the API document declares.
            #[test]
            fn requests_never_escape_the_share(
                segs in segments(),
                spelling in uri_spelling(),
            ) {
                let fx = Fixture::new();
                let outside_before = snapshot(&fx.outside);
                let share_before = snapshot(&fx.share);
                let root_before = fx.root_entries();

                let client = alice(one_share("s", &fx.share));
                let whole = encode_uri_path(&segs, &in_one_parameter(&spelling));
                let names: Vec<String> = segs
                    .iter()
                    .map(|seg| encode_uri_path(std::slice::from_ref(seg), &spelling))
                    .collect();
                let answers = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let root = resolve(&client, "s", None, &[]).await.unwrap();
                        let mut sent = vec![
                            get(&client, &format!("/shares/s/nodes/{root}/children/{whole}"), None).await,
                        ];
                        let mut id = root;
                        for name in &names {
                            let response =
                                get(&client, &format!("/shares/s/nodes/{id}/children/{name}"), None).await;
                            let found = response.status() == StatusCode::OK;
                            if found {
                                id = response.json::<Got>().id;
                            }
                            sent.push(response);
                            if !found {
                                break;
                            }
                        }
                        for suffix in ["content", "children"] {
                            sent.push(get(&client, &format!("/shares/s/nodes/{id}/{suffix}"), None).await);
                        }
                        sent.iter()
                            .map(|r| (r.status(), String::from_utf8_lossy(r.bytes()).into_owned()))
                            .collect::<Vec<_>>()
                    });
                // An empty name matches no route; the router's own 404
                // describes no operation to conform to.
                if !whole.is_empty() && names.iter().all(|name| !name.is_empty()) {
                    client.assert_conformance();
                }

                for (status, body) in &answers {
                    if status.is_success() {
                        prop_assert!(!body.contains(OUTSIDE_CONTENT), "outside file served ({})", status);
                        prop_assert!(!body.contains(OUTSIDE_NAME), "outside directory listed ({})", status);
                    }
                }
                prop_assert_eq!(snapshot(&fx.outside), outside_before, "outside changed");
                prop_assert_eq!(fx.root_entries(), root_before, "entry created beside the share");
                prop_assert!(fx.share.is_dir(), "share root removed");
                prop_assert_eq!(snapshot(&fx.share), share_before, "read changed the share");
            }
        }
    }
}
