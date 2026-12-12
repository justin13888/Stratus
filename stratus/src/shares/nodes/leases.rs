//! The lease endpoints: acquire a lease on an entry by its node ID, renew
//! it, and release it (`crate::leases`, #20).
//!
//! A shared lease needs `read` on the share, an exclusive one `write`, and a
//! renewal the same as the lease it renews, so a revoked grant stops the next
//! renewal. A lease is its holder's alone: anyone else's ID is answered as an
//! expired one.

use kynos::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::error;

use super::{NodeError, NodePath, Share, blocking, parse_id};
use crate::auth::AccessToken;
use crate::errors::ShareError;
use crate::leases::{Grant, LeaseId, Mode, Refusal};
use crate::shares::authz::Access;
use crate::shares::{LocalShares, record_share_request};
use crate::vfs::beneath::Kind;

/// What a lease operation answers when it cannot do what was asked.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum LeaseError {
    /// A live lease stands in the way: an exclusive lease on the entry, any
    /// lease on it where an exclusive one was asked for, or an exclusive
    /// lease on a directory around it or an entry inside it.
    #[error("another live lease stands in the way; try again once it is released or expires")]
    #[problem(
        status = 409,
        title = "Lease conflict",
        type = "urn:stratus:problem:lease-conflict"
    )]
    Conflict,

    /// The caller holds no live lease by that ID: it expired, was released,
    /// or was granted before the server restarted. Acquire a new one, and
    /// check the entry's version before relying on what was read under the
    /// old one.
    #[error(
        "the lease expired, was released, or was voided by a restart; acquire a new one and revalidate the entry's version"
    )]
    #[problem(
        status = 410,
        title = "Lease expired",
        type = "urn:stratus:problem:lease-expired"
    )]
    Expired,

    /// The caller already holds as many live leases in the share as one user
    /// may. Release one, or let one expire, first.
    #[error(
        "you hold {} live leases in this share, as many as one user may; release one first",
        crate::leases::MAX_LEASES_PER_HOLDER
    )]
    #[problem(
        status = 409,
        title = "Too many leases",
        type = "urn:stratus:problem:too-many-leases"
    )]
    TooMany,

    /// The lease ID is not 32 lowercase hexadecimal digits.
    #[error("a lease ID is 32 lowercase hexadecimal digits")]
    #[problem(status = 400, title = "Bad lease ID")]
    BadId,

    #[error(transparent)]
    #[problem(include)]
    Node(NodeError),
}

/// What acquiring a lease takes.
#[derive(Debug, Schema, Deserialize)]
pub struct LeaseRequest {
    /// `shared` to read a file, alongside other readers; `exclusive` to
    /// write a file, or to move, rename or delete a directory and everything
    /// in it, alone. A directory takes only exclusive leases, and the share's
    /// root takes none.
    pub mode: Mode,
}

/// A live lease.
#[derive(Debug, Schema, Serialize)]
pub struct Lease {
    /// The lease's ID: 32 lowercase hexadecimal digits.
    pub id: String,
    /// The ID of the entry it is on.
    pub node: String,
    pub mode: Mode,
    /// What an exclusive lease's writes carry: larger than every token issued
    /// for the entry before it, restarts included. Absent for a shared lease.
    pub fencing_token: Option<u64>,
    /// How many milliseconds it lives from now unless renewed.
    pub expires_in_ms: u64,
}

impl From<Grant> for Lease {
    fn from(grant: Grant) -> Self {
        Self {
            id: grant.id.to_string(),
            node: grant.node.to_string(),
            mode: grant.mode,
            fencing_token: grant.fencing_token,
            expires_in_ms: u64::try_from(grant.ttl.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// What acquiring a lease answers with.
#[derive(Reply)]
pub enum LeaseGranted {
    /// The lease was granted.
    #[reply(status = 201, description = "the lease was granted")]
    Created(Lease),
}

/// What a lease's path captures.
#[derive(Schema, PathParams)]
pub struct LeasePath {
    /// The share's configured name.
    pub share: String,
    /// The lease's ID.
    pub lease: String,
}

/// The access a lease of `mode` needs.
fn access(mode: Mode) -> Access {
    match mode {
        Mode::Shared => Access::Read,
        Mode::Exclusive => Access::Write,
    }
}

/// What a refusal the endpoints cannot otherwise answer becomes.
fn unexpected(refusal: Refusal) -> LeaseError {
    error!("A lease operation was refused unexpectedly: {}", refusal);
    ShareError::Internal.into()
}

/// Acquires a lease on an entry.
///
/// It lives for `expires_in_ms` unless renewed. Every lease is void once the
/// server restarts.
#[kynos::post("/shares/{share}/nodes/{id}/leases")]
pub async fn acquire_lease(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(node): Path<NodePath>,
    Json(request): Json<LeaseRequest>,
) -> Result<LeaseGranted, LeaseError> {
    let result = async {
        let mode = request.mode;
        let share = Share::authorize_for(&state, &caller.user, &node.share, access(mode)).await?;
        let id = parse_id(&node.id)?;
        let leases = state.leases.clone();
        let holder = caller.user.id;
        blocking(move || {
            let names = share.names(id)?;
            match share.open_root()?.stat(&names) {
                Ok(meta) if meta.kind == Kind::Directory && mode == Mode::Shared => {
                    return Err(
                        ShareError::WrongKind("a directory takes only exclusive leases").into(),
                    );
                }
                Ok(meta) if meta.kind == Kind::Other => return Err(share.retire(id).into()),
                Ok(_) => {}
                Err(e) => return Err(share.unreachable(id, &e).into()),
            }
            match leases.acquire(&share.key, id, holder, mode)? {
                Ok(grant) => Ok(grant),
                Err(Refusal::Conflict) => Err(LeaseError::Conflict),
                Err(Refusal::TooMany) => Err(LeaseError::TooMany),
                Err(Refusal::Root) => Err(ShareError::WrongKind(
                    "the share's root cannot be moved, renamed or deleted, so it takes no lease",
                )
                .into()),
                Err(Refusal::StaleNode) => Err(NodeError::Stale {
                    epoch: share.epoch()?,
                }
                .into()),
                Err(refusal) => Err(unexpected(refusal)),
            }
        })
        .await
    }
    .await;
    record_share_request(&state, &node.share, 0, result.is_ok());
    result.map(|grant| LeaseGranted::Created(grant.into()))
}

/// Renews a lease, so it lives the full `expires_in_ms` from now.
///
/// A lease that has expired cannot be renewed; acquire a new one.
#[kynos::post("/shares/{share}/leases/{lease}/renew")]
pub async fn renew_lease(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(path): Path<LeasePath>,
) -> Result<Json<Lease>, LeaseError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &path.share).await?;
        let id: LeaseId = path.lease.parse().map_err(|_| LeaseError::BadId)?;
        let holder = caller.user.id;
        let leases = state.leases.clone();
        let key = share.key.clone();
        let mode = blocking(move || Ok::<_, LeaseError>(leases.mode(&key, id, holder)?)).await?;
        let mode = mode.ok_or(LeaseError::Expired)?;
        if mode == Mode::Exclusive {
            // The grant may have been narrowed since the lease was taken.
            Share::authorize_for(&state, &caller.user, &path.share, Access::Write).await?;
        }
        let leases = state.leases.clone();
        blocking(move || match leases.renew(&share.key, id, holder)? {
            Ok(grant) => Ok(grant),
            Err(Refusal::Gone) => Err(LeaseError::Expired),
            Err(refusal) => Err(unexpected(refusal)),
        })
        .await
    }
    .await;
    record_share_request(&state, &path.share, 0, result.is_ok());
    result.map(|grant| Json(grant.into()))
}

/// Releases a lease, discarding whatever was written under it and not
/// committed.
#[kynos::delete("/shares/{share}/leases/{lease}")]
pub async fn release_lease(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(path): Path<LeasePath>,
) -> Result<NoContent, LeaseError> {
    let result = async {
        let share = Share::authorize(&state, &caller.user, &path.share).await?;
        let id: LeaseId = path.lease.parse().map_err(|_| LeaseError::BadId)?;
        let holder = caller.user.id;
        let (leases, journals) = (state.leases.clone(), state.journals.clone());
        blocking(move || match leases.release(&share.key, id, holder)? {
            Ok(()) => {
                // What was written under it and not committed goes with it.
                journals.discard(id);
                Ok(NoContent)
            }
            Err(Refusal::Gone) => Err(LeaseError::Expired),
            Err(refusal) => Err(unexpected(refusal)),
        })
        .await
    }
    .await;
    record_share_request(&state, &path.share, 0, result.is_ok());
    result
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestResponse};

    use super::*;
    use crate::middleware::MiddlewareConfig;
    use crate::shares::authz;
    use crate::test_utils::share_at;

    /// A server over the share `s` at `dir`, where alice and bob hold the
    /// access given, and each one's token.
    fn server(
        dir: &std::path::Path,
        grants: &[(&str, Access)],
    ) -> (TestClient<crate::App>, HashMap<String, String>) {
        let (client, tokens, _) = server_with_store(dir, grants);
        (client, tokens)
    }

    /// [`server`], and the state store its grants are kept in.
    fn server_with_store(
        dir: &std::path::Path,
        grants: &[(&str, Access)],
    ) -> (
        TestClient<crate::App>,
        HashMap<String, String>,
        std::sync::Arc<crate::db::Store>,
    ) {
        let auth = crate::auth::testing::service(None, None);
        let mut tokens = HashMap::new();
        for (user, level) in grants {
            tokens.insert(user.to_string(), auth.sign_in_as(user, &[]));
            grant(auth.store(), user, *level);
        }
        let store = auth.store().clone();
        let shares = HashMap::from([("s".to_string(), share_at(dir))]);
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        (TestClient::new(router.build(app).unwrap()), tokens, store)
    }

    /// Give `user` the access `level` to the share `s`.
    fn grant(store: &crate::db::Store, user: &str, level: Access) {
        let target = authz::TargetName::parse(&format!("user:{user}")).unwrap();
        authz::change_grants(store, |tx, audit| {
            authz::set(
                tx,
                audit,
                &authz::Actor::Cli { uid: 0 },
                "s",
                &target,
                level,
                0,
            )
        })
        .unwrap()
        .unwrap();
    }

    /// The ID of the entry `name` in the share's root, as `token` sees it.
    async fn lookup(client: &TestClient<crate::App>, token: &str, name: &str) -> String {
        let root = client.get("/shares/s/root").bearer(token).send().await;
        root.assert_status(StatusCode::OK);
        let root: String = root.json_at("/id");
        let child = client
            .get(&format!("/shares/s/nodes/{root}/children/{name}"))
            .bearer(token)
            .send()
            .await;
        child.assert_status(StatusCode::OK);
        child.json_at("/id")
    }

    async fn acquire(
        client: &TestClient<crate::App>,
        token: &str,
        node: &str,
        mode: &str,
    ) -> TestResponse {
        client
            .post(&format!("/shares/s/nodes/{node}/leases"))
            .bearer(token)
            .json(&serde_json::json!({ "mode": mode }))
            .send()
            .await
    }

    fn problem(response: &TestResponse, status: StatusCode, kind: &str) {
        response.assert_status(status);
        assert_eq!(response.json_at::<String>("/type"), kind);
    }

    #[tokio::test]
    async fn test_acquire_renew_and_release() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(
            dir.path(),
            &[("alice", Access::Write), ("bob", Access::Write)],
        );
        let (alice, bob) = (&tokens["alice"], &tokens["bob"]);
        let f = lookup(&client, alice, "f.txt").await;

        let read = acquire(&client, alice, &f, "shared").await;
        read.assert_status(StatusCode::CREATED);
        assert_eq!(read.json_at::<String>("/node"), f);
        assert_eq!(read.json_at::<String>("/mode"), "shared");
        assert_eq!(read.json_at::<Option<u64>>("/fencing_token"), None);
        assert_eq!(read.json_at::<u64>("/expires_in_ms"), 60_000);
        let read: String = read.json_at("/id");
        acquire(&client, bob, &f, "shared")
            .await
            .assert_status(StatusCode::CREATED);
        problem(
            &acquire(&client, bob, &f, "exclusive").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:lease-conflict",
        );

        // Only its holder may release a lease.
        let release = |token: &str, lease: &str| {
            client
                .delete(&format!("/shares/s/leases/{lease}"))
                .bearer(token)
                .send()
        };
        problem(
            &release(bob, &read).await,
            StatusCode::GONE,
            "urn:stratus:problem:lease-expired",
        );
        release(alice, &read)
            .await
            .assert_status(StatusCode::NO_CONTENT);
        problem(
            &release(alice, &read).await,
            StatusCode::GONE,
            "urn:stratus:problem:lease-expired",
        );

        let renew = |token: &str, lease: &str| {
            client
                .post(&format!("/shares/s/leases/{lease}/renew"))
                .bearer(token)
                .send()
        };
        problem(
            &renew(alice, &read).await,
            StatusCode::GONE,
            "urn:stratus:problem:lease-expired",
        );
        client
            .post("/shares/s/leases/not-a-lease/renew")
            .bearer(alice)
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_a_user_holds_a_bounded_number_of_leases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(
            dir.path(),
            &[("alice", Access::Read), ("bob", Access::Read)],
        );
        let (alice, bob) = (&tokens["alice"], &tokens["bob"]);
        let f = lookup(&client, alice, "f.txt").await;
        for _ in 0..crate::leases::MAX_LEASES_PER_HOLDER {
            acquire(&client, alice, &f, "shared")
                .await
                .assert_status(StatusCode::CREATED);
        }
        problem(
            &acquire(&client, alice, &f, "shared").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:too-many-leases",
        );
        acquire(&client, bob, &f, "shared")
            .await
            .assert_status(StatusCode::CREATED);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_exclusive_leases_carry_growing_tokens() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let f = lookup(&client, alice, "f.txt").await;

        let first = acquire(&client, alice, &f, "exclusive").await;
        first.assert_status(StatusCode::CREATED);
        assert_eq!(first.json_at::<String>("/mode"), "exclusive");
        let token: u64 = first.json_at("/fencing_token");
        let id: String = first.json_at("/id");
        let renewed = client
            .post(&format!("/shares/s/leases/{id}/renew"))
            .bearer(alice)
            .send()
            .await;
        renewed.assert_status(StatusCode::OK);
        assert_eq!(renewed.json_at::<u64>("/fencing_token"), token);
        assert_eq!(renewed.json_at::<String>("/id"), id);

        client
            .delete(&format!("/shares/s/leases/{id}"))
            .bearer(alice)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        let second = acquire(&client, alice, &f, "exclusive").await;
        second.assert_status(StatusCode::CREATED);
        assert!(second.json_at::<u64>("/fencing_token") > token);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_directories_take_subtree_leases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("d/f.txt"), "f").unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let d = lookup(&client, alice, "d").await;
        let f = {
            let found = client
                .get(&format!("/shares/s/nodes/{d}/children/f.txt"))
                .bearer(alice)
                .send()
                .await;
            found.json_at::<String>("/id")
        };

        let shared = acquire(&client, alice, &d, "shared").await;
        shared.assert_status(StatusCode::CONFLICT);
        assert_eq!(shared.json_at::<String>("/title"), "Wrong kind of entry");

        // The root cannot be moved, so it takes no lease.
        let root: String = client
            .get("/shares/s/root")
            .bearer(alice)
            .send()
            .await
            .json_at("/id");
        for mode in ["shared", "exclusive"] {
            let refused = acquire(&client, alice, &root, mode).await;
            refused.assert_status(StatusCode::CONFLICT);
            assert_eq!(refused.json_at::<String>("/title"), "Wrong kind of entry");
        }

        acquire(&client, alice, &f, "exclusive")
            .await
            .assert_status(StatusCode::CREATED);
        problem(
            &acquire(&client, alice, &d, "exclusive").await,
            StatusCode::CONFLICT,
            "urn:stratus:problem:lease-conflict",
        );
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_a_narrowed_grant_stops_an_exclusive_renewal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        std::fs::write(dir.path().join("g.txt"), "g").unwrap();
        let (client, tokens, store) = server_with_store(dir.path(), &[("alice", Access::Write)]);
        let alice = &tokens["alice"];
        let f = lookup(&client, alice, "f.txt").await;
        let g = lookup(&client, alice, "g.txt").await;
        let writer: String = acquire(&client, alice, &f, "exclusive")
            .await
            .json_at("/id");
        let reader: String = acquire(&client, alice, &g, "shared").await.json_at("/id");
        let renew = |lease: &str| {
            client
                .post(&format!("/shares/s/leases/{lease}/renew"))
                .bearer(alice)
                .send()
        };
        renew(&writer).await.assert_status(StatusCode::OK);

        grant(&store, "alice", Access::Read);
        renew(&writer).await.assert_status(StatusCode::FORBIDDEN);
        // Reading still needs only read, and the lease may still be released.
        renew(&reader).await.assert_status(StatusCode::OK);
        client
            .delete(&format!("/shares/s/leases/{writer}"))
            .bearer(alice)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_writing_needs_write_access_and_a_known_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "f").unwrap();
        let (client, tokens) = server(dir.path(), &[("alice", Access::Read)]);
        let alice = &tokens["alice"];
        let f = lookup(&client, alice, "f.txt").await;

        acquire(&client, alice, &f, "exclusive")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        acquire(&client, alice, &f, "shared")
            .await
            .assert_status(StatusCode::CREATED);

        // An entry gone from the filesystem retires its ID.
        std::fs::remove_file(dir.path().join("f.txt")).unwrap();
        problem(
            &acquire(&client, alice, &f, "shared").await,
            StatusCode::GONE,
            "urn:stratus:problem:stale-node",
        );
        acquire(&client, alice, "not-an-id", "shared")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
    }
}
