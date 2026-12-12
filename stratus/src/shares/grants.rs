//! Managing a share's grants: the API, for administrators and the share's
//! managers, and the admin CLI, for whoever runs the server.
//!
//! Every change either makes is recorded by [`authz`] in the same
//! transaction.

use std::collections::HashMap;
use std::path::Path as FsPath;

use eyre::{Result, eyre};
use kynos::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::error;

use super::authz::{self, Access, Actor, GrantError, TargetName};
use super::{LocalShares, ShareRoot, authorized_share};
use crate::auth::{AccessToken, AuthService};
use crate::config::Share;
use crate::db::{FILE_NAME, Store};
use crate::errors::ShareError;

/// A grant on a share.
#[derive(Debug, Schema, Serialize)]
pub struct GrantInfo {
    /// The grant's ID
    pub id: i64,
    /// Who the grant is to: `user:NAME` (with the user's current username),
    /// `group:NAME`, or `everyone`
    pub target: String,
    /// The user's ID, for a grant to a user
    pub user_id: Option<i64>,
    /// The access the grant gives
    pub access: Access,
    /// When the grant was made, in seconds since the Unix epoch
    pub created_at: i64,
    /// When its access was last set, in seconds since the Unix epoch
    pub updated_at: i64,
}

impl From<authz::Grant> for GrantInfo {
    fn from(grant: authz::Grant) -> Self {
        Self {
            id: grant.id,
            user_id: match &grant.target {
                authz::Target::User { id, .. } => Some(*id),
                _ => None,
            },
            target: grant.target.to_string(),
            access: grant.access,
            created_at: grant.created_at,
            updated_at: grant.updated_at,
        }
    }
}

/// A share's grants.
#[derive(Debug, Schema, Serialize)]
pub struct Grants {
    /// Oldest first
    pub grants: Vec<GrantInfo>,
}

/// What setting a grant takes.
#[derive(Debug, Schema, Deserialize)]
pub struct GrantRequest {
    /// Who to grant: `user:NAME` for the one signed-in user going by that
    /// username, `group:NAME` for the members of an identity provider group,
    /// or `everyone` for every signed-in user
    pub target: String,
    /// The access to give them, replacing any they were granted before
    pub access: Access,
}

/// What `/shares/{share}/grants/{id}` captures.
#[derive(Schema, PathParams)]
pub struct GrantPath {
    /// The share's configured name.
    pub share: String,
    /// The grant's ID
    pub id: i64,
}

/// What setting a grant answers with.
#[derive(Reply)]
pub enum GrantSet {
    /// The target held no grant on the share, and now does.
    #[reply(status = 201, description = "the grant was created")]
    Created(GrantInfo),
    /// The target's grant was replaced.
    #[reply(status = 200, description = "the grant was replaced")]
    Replaced(GrantInfo),
}

impl From<GrantError> for ShareError {
    fn from(error: GrantError) -> Self {
        match error {
            GrantError::BadTarget(reason) | GrantError::UnknownUser(reason) => {
                ShareError::BadGrant(reason)
            }
            GrantError::NoSuchGrant => ShareError::NoSuchGrant,
            GrantError::Sqlite(e) => {
                error!("State store error on a grant: {}", e);
                ShareError::Internal
            }
        }
    }
}

fn store_error(e: crate::db::DbError) -> ShareError {
    error!("State store error on a grant: {}", e);
    ShareError::Internal
}

/// The actor the change record names for `user`.
fn actor(user: &crate::auth::User) -> Actor {
    Actor::User {
        id: user.id,
        username: user.username.clone(),
    }
}

/// Lists a share's grants.
///
/// Needs `manage` on the share, which every administrator holds.
#[kynos::get("/shares/{share}/grants")]
pub async fn list_grants(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(root): Path<ShareRoot>,
) -> Result<Json<Grants>, ShareError> {
    authorized_share(&state, &caller.user, &root.share, Access::Manage).await?;
    let grants = state
        .store
        .transaction(|tx| authz::list(tx, &root.share))
        .map_err(store_error)?;
    Ok(Json(Grants {
        grants: grants.into_iter().map(GrantInfo::from).collect(),
    }))
}

/// Grants a user, a group, or every signed-in user access to a share,
/// replacing any access the share granted them before.
///
/// Needs `manage` on the share, which every administrator holds. The change
/// is recorded with who made it.
#[kynos::put("/shares/{share}/grants")]
pub async fn set_grant(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Inject(auth): Inject<AuthService>,
    Path(root): Path<ShareRoot>,
    Json(request): Json<GrantRequest>,
) -> Result<GrantSet, ShareError> {
    authorized_share(&state, &caller.user, &root.share, Access::Manage).await?;
    let target = TargetName::parse(&request.target)?;
    let actor = actor(&caller.user);
    let now = auth.now();
    let (grant, before) = authz::change_grants(&state.store, |tx, audit| {
        authz::set(tx, audit, &actor, &root.share, &target, request.access, now)
    })
    .map_err(store_error)??;
    Ok(match before {
        None => GrantSet::Created(grant.into()),
        Some(_) => GrantSet::Replaced(grant.into()),
    })
}

/// Revokes a grant on a share.
///
/// Needs `manage` on the share, which every administrator holds. The change
/// is recorded with who made it.
#[kynos::delete("/shares/{share}/grants/{id}")]
pub async fn revoke_grant(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Inject(auth): Inject<AuthService>,
    Path(path): Path<GrantPath>,
) -> Result<NoContent, ShareError> {
    authorized_share(&state, &caller.user, &path.share, Access::Manage).await?;
    let actor = actor(&caller.user);
    let now = auth.now();
    authz::change_grants(&state.store, |tx, audit| {
        authz::revoke(tx, audit, &actor, &path.share, path.id, now)
    })
    .map_err(store_error)??;
    Ok(NoContent)
}

/// What `stratus grants` is asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum GrantsCommand {
    /// `grants list SHARE`
    List { share: String },
    /// `grants set SHARE TARGET LEVEL`
    Set {
        share: String,
        target: String,
        access: Access,
    },
    /// `grants revoke SHARE TARGET`
    Revoke { share: String, target: String },
    /// `grants log [SHARE]`
    Log { share: Option<String> },
}

/// How to invoke `stratus grants`.
pub const USAGE: &str = "stratus grants (list SHARE | set SHARE TARGET read|write|manage \
     | revoke SHARE TARGET | log [SHARE]), where TARGET is user:NAME, group:NAME or everyone";

impl GrantsCommand {
    /// The command the arguments after `grants` ask for.
    pub fn parse(args: &[&str]) -> Option<Self> {
        Some(match args {
            ["list", share] => GrantsCommand::List {
                share: share.to_string(),
            },
            ["set", share, target, access] => GrantsCommand::Set {
                share: share.to_string(),
                target: target.to_string(),
                access: Access::parse(access)?,
            },
            ["revoke", share, target] => GrantsCommand::Revoke {
                share: share.to_string(),
                target: target.to_string(),
            },
            ["log"] => GrantsCommand::Log { share: None },
            ["log", share] => GrantsCommand::Log {
                share: Some(share.to_string()),
            },
            _ => return None,
        })
    }
}

/// Run `command` against the state store in `workdir`, as the local account
/// `uid`, printing what it reads or changed.
///
/// A grant may only be set on a configured share; one on a share since
/// removed from the configuration may still be listed and revoked.
pub fn run_cli(
    command: &GrantsCommand,
    shares: &HashMap<String, Share>,
    workdir: &FsPath,
    uid: u32,
    now: i64,
) -> Result<()> {
    let path = workdir.join(FILE_NAME);
    let store = Store::open(&path)
        .map_err(|e| eyre!("Failed to open the state store {:?}: {}", path, e))?;
    let actor = Actor::Cli { uid };
    let refused = |e: GrantError| eyre!("{e}");
    match command {
        GrantsCommand::List { share } => {
            for grant in store.transaction(|tx| authz::list(tx, share))? {
                println!("{}\t{}\t{}", grant.id, grant.target, grant.access);
            }
        }
        GrantsCommand::Set {
            share,
            target,
            access,
        } => {
            match shares.get(share) {
                None => return Err(eyre!("no share named `{share}` is configured")),
                Some(found) if found.homes => {
                    return Err(eyre!(
                        "the `{share}` share serves each user their own home and takes no grants"
                    ));
                }
                Some(_) => {}
            }
            let target = TargetName::parse(target).map_err(refused)?;
            let (grant, before) = authz::change_grants(&store, |tx, audit| {
                authz::set(tx, audit, &actor, share, &target, *access, now)
            })?
            .map_err(refused)?;
            match before {
                None => println!("granted {} {} on '{}'", grant.target, access, share),
                Some(before) => println!(
                    "{} now holds {} on '{}' (was {})",
                    grant.target, access, share, before
                ),
            }
        }
        GrantsCommand::Revoke { share, target } => {
            let target = TargetName::parse(target).map_err(refused)?;
            let grant = authz::change_grants(&store, |tx, audit| {
                authz::revoke_target(tx, audit, &actor, share, &target, now)
            })?
            .map_err(refused)?;
            println!("revoked {} {} on '{}'", grant.target, grant.access, share);
        }
        GrantsCommand::Log { share } => {
            for change in store.transaction(|tx| authz::changes(tx, share.as_deref()))? {
                let level = |a: Option<Access>| a.map_or("none", Access::as_str);
                println!(
                    "{}\t{}\t{}\t{}\t{} -> {}",
                    change.changed_at,
                    change.actor,
                    change.share,
                    change.target,
                    level(change.before),
                    level(change.after)
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kynos::http::StatusCode;
    use kynos::test::TestClient;
    use serde_json::json;

    use super::*;
    use crate::config::HOME_SHARE;
    use crate::middleware::MiddlewareConfig;
    use crate::test_utils::share_at;

    struct Server {
        _dir: tempfile::TempDir,
        auth: AuthService,
        client: TestClient<crate::App>,
    }

    /// A server with one share, `docs`, and no grants.
    fn server() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let shares = HashMap::from([("docs".to_string(), share_at(dir.path()))]);
        let auth = crate::auth::testing::service(None, None);
        let app = crate::App::new(
            &shares,
            crate::metrics::MetricsHandle::detached(),
            auth.clone(),
        );
        let router = crate::router(&MiddlewareConfig::default(), 1024).unwrap();
        Server {
            _dir: dir,
            auth,
            client: TestClient::new(router.build(app).unwrap()),
        }
    }

    fn cli_grant(auth: &AuthService, target: &str, access: Access) {
        let target = TargetName::parse(target).unwrap();
        authz::change_grants(auth.store(), |tx, audit| {
            authz::set(
                tx,
                audit,
                &Actor::Cli { uid: 0 },
                "docs",
                &target,
                access,
                0,
            )
        })
        .unwrap()
        .unwrap();
    }

    /// Only an administrator or a manager of the share sees its grants: a
    /// caller who may not see the share at all is told it does not exist.
    #[tokio::test]
    async fn test_only_managers_and_admins_see_grants() {
        let server = server();
        let reader = server.auth.sign_in_as("reader", &[]);
        let stranger = server.auth.sign_in_as("stranger", &[]);
        let manager = server.auth.sign_in_as("manager", &[]);
        let root = server.auth.sign_in_as("root", &["admins"]);
        cli_grant(&server.auth, "user:reader", Access::Write);
        cli_grant(&server.auth, "user:manager", Access::Manage);
        let client = &server.client;

        for (token, status) in [
            (&stranger, StatusCode::NOT_FOUND),
            (&reader, StatusCode::FORBIDDEN),
            (&manager, StatusCode::OK),
            (&root, StatusCode::OK),
        ] {
            client
                .get("/shares/docs/grants")
                .bearer(token)
                .send()
                .await
                .assert_status(status);
            client
                .put("/shares/docs/grants")
                .bearer(token)
                .json(&json!({"target": "everyone", "access": "read"}))
                .send()
                .await
                .assert_status(if status == StatusCode::OK {
                    // The first set creates the grant; the second replaces it.
                    if token == &manager {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    }
                } else {
                    status
                });
        }
        client
            .get("/shares/noexist/grants")
            .bearer(&root)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    /// A manager grants, replaces and revokes, the grantee's access follows
    /// at once, and every change is recorded with who made it.
    #[tokio::test]
    async fn test_manager_sets_replaces_and_revokes() {
        let server = server();
        let manager = server.auth.sign_in_as("manager", &[]);
        let bob = server.auth.sign_in_as("bob", &[]);
        cli_grant(&server.auth, "user:manager", Access::Manage);
        let client = &server.client;
        let bob_lists = || async {
            client
                .get("/shares/docs/listing")
                .bearer(&bob)
                .send()
                .await
                .status()
        };
        assert_eq!(bob_lists().await, StatusCode::NOT_FOUND);

        let created = client
            .put("/shares/docs/grants")
            .bearer(&manager)
            .json(&json!({"target": "user:bob", "access": "read"}))
            .send()
            .await;
        created.assert_status(StatusCode::CREATED);
        assert_eq!(created.json_at::<String>("/target"), "user:bob");
        assert_eq!(created.json_at::<String>("/access"), "read");
        let id: i64 = created.json_at("/id");
        assert_eq!(bob_lists().await, StatusCode::OK);

        let replaced = client
            .put("/shares/docs/grants")
            .bearer(&manager)
            .json(&json!({"target": "user:bob", "access": "write"}))
            .send()
            .await;
        replaced.assert_status(StatusCode::OK);
        assert_eq!(replaced.json_at::<i64>("/id"), id);

        let listed = client
            .get("/shares/docs/grants")
            .bearer(&manager)
            .send()
            .await;
        listed.assert_status(StatusCode::OK);
        assert_eq!(listed.json_at::<String>("/grants/1/target"), "user:bob");
        assert_eq!(listed.json_at::<String>("/grants/1/access"), "write");

        client
            .delete(&format!("/shares/docs/grants/{id}"))
            .bearer(&manager)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(bob_lists().await, StatusCode::NOT_FOUND);
        client
            .delete(&format!("/shares/docs/grants/{id}"))
            .bearer(&manager)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);

        let changes = server
            .auth
            .store()
            .transaction(|tx| authz::changes(tx, Some("docs")))
            .unwrap();
        let summary: Vec<_> = changes
            .iter()
            .map(|c| (c.actor.as_str(), c.target.as_str(), c.before, c.after))
            .collect();
        assert_eq!(summary.len(), 4);
        assert_eq!(summary[0].0, "cli (uid 0)");
        assert!(summary[1].0.ends_with("(manager)"), "{:?}", summary[1]);
        assert_eq!(
            &summary[1..],
            [
                (summary[1].0, "user:bob", None, Some(Access::Read)),
                (
                    summary[1].0,
                    "user:bob",
                    Some(Access::Read),
                    Some(Access::Write)
                ),
                (summary[1].0, "user:bob", Some(Access::Write), None),
            ]
        );
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_bad_targets_are_refused() {
        let server = server();
        let root = server.auth.sign_in_as("root", &["admins"]);
        for target in ["bob", "user:", "user:ghost"] {
            server
                .client
                .put("/shares/docs/grants")
                .bearer(&root)
                .json(&json!({"target": target, "access": "read"}))
                .send()
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        server
            .client
            .put("/shares/docs/grants")
            .bearer(&root)
            .json(&json!({"target": "everyone", "access": "admin"}))
            .send()
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let grants = server
            .auth
            .store()
            .transaction(|tx| authz::list(tx, "docs"))
            .unwrap();
        assert!(grants.is_empty());
    }

    #[test]
    fn test_cli_commands_parse() {
        assert_eq!(
            GrantsCommand::parse(&["set", "docs", "group:staff", "write"]),
            Some(GrantsCommand::Set {
                share: "docs".to_string(),
                target: "group:staff".to_string(),
                access: Access::Write,
            })
        );
        assert_eq!(
            GrantsCommand::parse(&["log"]),
            Some(GrantsCommand::Log { share: None })
        );
        for bad in [
            &[][..],
            &["set", "docs", "everyone"],
            &["set", "docs", "everyone", "admin"],
            &["list"],
            &["revoke", "docs"],
        ] {
            assert_eq!(GrantsCommand::parse(bad), None, "{bad:?}");
        }
    }

    /// The CLI changes the store a running server reads, refuses a share
    /// that is not configured, and records itself as the actor.
    #[test]
    fn test_cli_sets_and_revokes_on_configured_shares() {
        let workdir = tempfile::tempdir().unwrap();
        let shares = HashMap::from([("docs".to_string(), share_at(workdir.path()))]);
        let run = |command: GrantsCommand| run_cli(&command, &shares, workdir.path(), 1000, 7);

        run(GrantsCommand::Set {
            share: "docs".to_string(),
            target: "group:staff".to_string(),
            access: Access::Read,
        })
        .unwrap();
        assert!(
            run(GrantsCommand::Set {
                share: "other".to_string(),
                target: "everyone".to_string(),
                access: Access::Read,
            })
            .is_err()
        );
        assert!(
            run(GrantsCommand::Set {
                share: "docs".to_string(),
                target: "user:ghost".to_string(),
                access: Access::Read,
            })
            .is_err()
        );

        let store = Store::open(&workdir.path().join(FILE_NAME)).unwrap();
        let grants = store.transaction(|tx| authz::list(tx, "docs")).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].target, authz::Target::Group("staff".to_string()));

        run(GrantsCommand::Revoke {
            share: "docs".to_string(),
            target: "group:staff".to_string(),
        })
        .unwrap();
        assert!(
            run(GrantsCommand::Revoke {
                share: "docs".to_string(),
                target: "group:staff".to_string(),
            })
            .is_err()
        );
        run(GrantsCommand::List {
            share: "docs".to_string(),
        })
        .unwrap();
        run(GrantsCommand::Log { share: None }).unwrap();

        let changes = store.transaction(|tx| authz::changes(tx, None)).unwrap();
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().all(|c| c.actor == "cli (uid 1000)"));
        assert!(changes.iter().all(|c| c.changed_at == 7));
    }

    /// The home share takes no grants, but a share merely named `home`,
    /// configured where no volume declares homes, takes them as any other.
    #[test]
    fn test_cli_refuses_grants_only_on_the_home_share() {
        let workdir = tempfile::tempdir().unwrap();
        let set = |shares: &HashMap<String, Share>| {
            run_cli(
                &GrantsCommand::Set {
                    share: HOME_SHARE.to_string(),
                    target: "everyone".to_string(),
                    access: Access::Read,
                },
                shares,
                workdir.path(),
                1000,
                7,
            )
        };

        let homes = Share {
            path: workdir.path().to_path_buf(),
            homes: true,
            volume: workdir.path().to_path_buf(),
        };
        assert!(set(&HashMap::from([(HOME_SHARE.to_string(), homes)])).is_err());
        let store = Store::open(&workdir.path().join(FILE_NAME)).unwrap();
        assert!(
            store
                .transaction(|tx| authz::list(tx, HOME_SHARE))
                .unwrap()
                .is_empty()
        );

        let plain = share_at(workdir.path());
        set(&HashMap::from([(HOME_SHARE.to_string(), plain)])).unwrap();
        let grants = store.transaction(|tx| authz::list(tx, HOME_SHARE)).unwrap();
        assert_eq!(grants.len(), 1);
    }
}
