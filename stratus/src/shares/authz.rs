//! Who may use a share: the grants kept in the state store.
//!
//! A grant gives one level of access to a whole share, to one user, one
//! group, or every signed-in user. The levels are ordered: `write` includes
//! `read`, and `manage` includes `write` and may change the share's grants.
//! A caller holds the highest level any grant matching them gives, and an
//! administrator holds `manage` on every share. A share with no grant
//! matching the caller is not theirs to see at all.
//!
//! The home share ([`HOME_SHARE`]), where a volume declares homes, is the one
//! exception: it takes no grants, and serves every signed-in user their own
//! home and nothing else, with `write` on it. An administrator holds no more
//! there than anyone. Its grants are refused where the share is known to be
//! the home share - by the grants CLI, and by the API, where nobody holds
//! `manage` on it - not here: without homes, `home` is an ordinary share.
//!
//! [`HOME_SHARE`]: crate::config::HOME_SHARE
//!
//! The configuration grants nothing, and there is no guest or anonymous
//! access: a caller without a valid access token never reaches this check,
//! because the share operations' guard refuses them with 401.
//!
//! Every change to a grant is written to `grant_changes` in the same
//! transaction as the change, and logged once that transaction commits.

use std::fmt;

use kynos::Schema;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::auth::User;
use crate::db::{DbError, Store};

/// A level of access to a share, lowest first.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Schema, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// List directories and download files
    Read,
    /// Also create, write and delete files
    Write,
    /// Also see and change the share's grants
    Manage,
}

impl Access {
    /// The name the store, the API and the CLI use.
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
            Access::Manage => "manage",
        }
    }

    /// The level named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "read" => Some(Access::Read),
            "write" => Some(Access::Write),
            "manage" => Some(Access::Manage),
            _ => None,
        }
    }

    fn from_sql(name: &str) -> rusqlite::Result<Self> {
        Self::parse(name).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                format!("unknown access level {name:?}").into(),
            )
        })
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who a grant is to, as an administrator names them: `user:NAME`,
/// `group:NAME`, or `everyone`.
///
/// A user is named by their current username, and the grant is kept against
/// the user it names when it is made: it follows them if they are renamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetName {
    User(String),
    Group(String),
    Everyone,
}

impl TargetName {
    /// Parse `user:NAME`, `group:NAME` or `everyone`.
    pub fn parse(text: &str) -> Result<Self, GrantError> {
        let named = |name: &str, kind: &str| -> Result<String, GrantError> {
            if name.is_empty() {
                Err(GrantError::BadTarget(format!("`{kind}:` needs a name")))
            } else {
                Ok(name.to_string())
            }
        };
        if text == "everyone" {
            Ok(TargetName::Everyone)
        } else if let Some(name) = text.strip_prefix("user:") {
            Ok(TargetName::User(named(name, "user")?))
        } else if let Some(name) = text.strip_prefix("group:") {
            Ok(TargetName::Group(named(name, "group")?))
        } else {
            Err(GrantError::BadTarget(format!(
                "`{text}` is not `user:NAME`, `group:NAME` or `everyone`"
            )))
        }
    }
}

/// Who a stored grant is to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A user, by ID, with their current username
    User { id: i64, username: String },
    /// A group, by name
    Group(String),
    /// Every signed-in user
    Everyone,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::User { username, .. } => write!(f, "user:{username}"),
            Target::Group(name) => write!(f, "group:{name}"),
            Target::Everyone => f.write_str("everyone"),
        }
    }
}

/// A grant on a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: i64,
    pub share: String,
    pub target: Target,
    pub access: Access,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Who changed a grant, as the change record names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// A signed-in user, through the API
    User { id: i64, username: String },
    /// The admin CLI, run by a local account
    Cli { uid: u32 },
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Actor::User { id, username } => write!(f, "user {id} ({username})"),
            Actor::Cli { uid } => write!(f, "cli (uid {uid})"),
        }
    }
}

/// One recorded change to a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub changed_at: i64,
    pub actor: String,
    pub share: String,
    pub target: String,
    /// The access before the change; none for a new grant
    pub before: Option<Access>,
    /// The access after the change; none for a revoked grant
    pub after: Option<Access>,
}

/// Why a grant could not be read or changed.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    #[error("{0}")]
    BadTarget(String),

    /// No user, or more than one, goes by the username.
    #[error("{0}")]
    UnknownUser(String),

    #[error("the share has no such grant")]
    NoSuchGrant,

    #[error("state store error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// `result` as a value [`Store::transaction`] commits only when no SQLite
/// error occurred: a refusal is returned inside the transaction's `Ok`, while
/// a SQLite error rolls it back.
fn within<T>(result: Result<T, GrantError>) -> rusqlite::Result<Result<T, GrantError>> {
    match result {
        Err(GrantError::Sqlite(e)) => Err(e),
        other => Ok(other),
    }
}

/// The grant changes a transaction has made so far, held back from the log
/// until it commits.
///
/// Only [`change_grants`] makes one, so every change to a grant goes through
/// a transaction that logs it only once it is durable.
#[derive(Debug)]
pub struct Audit {
    changes: Vec<Change>,
}

/// Run `f` in one transaction on `store`, then log each grant change it
/// made, but only once the transaction has committed: a transaction that
/// rolls back, or whose commit fails, logs nothing.
///
/// A refusal `f` returns is handed back inside the `Ok`, and what `f` did
/// before refusing is committed, as with [`Store::transaction`]; a SQLite
/// error rolls everything back.
pub fn change_grants<T>(
    store: &Store,
    f: impl FnOnce(&Transaction<'_>, &mut Audit) -> Result<T, GrantError>,
) -> Result<Result<T, GrantError>, DbError> {
    let mut audit = Audit {
        changes: Vec::new(),
    };
    let result = store.transaction(|tx| within(f(tx, &mut audit)))?;
    for change in &audit.changes {
        info!(
            target: "stratus::audit",
            actor = %change.actor,
            share = %change.share,
            grantee = %change.target,
            before = change.before.map_or("none", Access::as_str),
            after = change.after.map_or("none", Access::as_str),
            "Grant changed"
        );
    }
    Ok(result)
}

/// The level `user` holds on `share`, or none where nothing grants them
/// access. An administrator holds `manage` on every share.
pub fn access(tx: &Transaction<'_>, user: &User, share: &str) -> rusqlite::Result<Option<Access>> {
    if user.admin {
        return Ok(Some(Access::Manage));
    }
    let mut statement = tx.prepare_cached(
        "SELECT access FROM grants
         WHERE share = ?1 AND (
             target = 'everyone'
             OR user_id = ?2
             OR group_id IN (SELECT group_id FROM group_members WHERE user_id = ?2)
         )",
    )?;
    let mut highest = None;
    for level in statement.query_map(params![share, user.id], |row| row.get::<_, String>(0))? {
        highest = highest.max(Some(Access::from_sql(&level?)?));
    }
    Ok(highest)
}

const SELECT_GRANT: &str = "SELECT g.id, g.share, g.target, g.user_id, u.username, gr.name,
            g.access, g.created_at, g.updated_at
     FROM grants g
     LEFT JOIN users u ON u.id = g.user_id
     LEFT JOIN groups gr ON gr.id = g.group_id";

fn grant_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Grant> {
    let target = match row.get::<_, String>(2)?.as_str() {
        "user" => Target::User {
            id: row.get(3)?,
            username: row.get(4)?,
        },
        "group" => Target::Group(row.get(5)?),
        _ => Target::Everyone,
    };
    Ok(Grant {
        id: row.get(0)?,
        share: row.get(1)?,
        target,
        access: Access::from_sql(&row.get::<_, String>(6)?)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

/// The grants on `share`, oldest first.
pub fn list(tx: &Transaction<'_>, share: &str) -> rusqlite::Result<Vec<Grant>> {
    let mut statement = tx.prepare(&format!("{SELECT_GRANT} WHERE g.share = ?1 ORDER BY g.id"))?;
    statement
        .query_map([share], grant_from_row)?
        .collect::<rusqlite::Result<_>>()
}

fn grant_by_id(tx: &Transaction<'_>, share: &str, id: i64) -> rusqlite::Result<Option<Grant>> {
    tx.query_row(
        &format!("{SELECT_GRANT} WHERE g.share = ?1 AND g.id = ?2"),
        params![share, id],
        grant_from_row,
    )
    .optional()
}

/// The ID of the user going by `username`, where exactly one does.
fn user_named(tx: &Transaction<'_>, username: &str) -> Result<i64, GrantError> {
    let mut statement = tx.prepare("SELECT id FROM users WHERE username = ?1 LIMIT 2")?;
    let ids = statement
        .query_map([username], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    match ids.as_slice() {
        [id] => Ok(*id),
        [] => Err(GrantError::UnknownUser(format!(
            "no user named `{username}` has signed in"
        ))),
        _ => Err(GrantError::UnknownUser(format!(
            "more than one user is named `{username}`"
        ))),
    }
}

/// Where `target` stands on a share.
struct Found {
    /// The ID of their grant on the share, if they hold one
    existing: Option<i64>,
    user_id: Option<i64>,
    group_id: Option<i64>,
}

/// The grant on `share` to `target`, if there is one. A group not seen before
/// is created when `create_group` is set.
fn find(
    tx: &Transaction<'_>,
    share: &str,
    target: &TargetName,
    create_group: bool,
    now: i64,
) -> Result<Found, GrantError> {
    let (user_id, group_id) = match target {
        TargetName::User(name) => (Some(user_named(tx, name)?), None),
        TargetName::Group(name) => {
            if create_group {
                tx.execute(
                    "INSERT INTO groups (name, created_at) VALUES (?1, ?2)
                     ON CONFLICT (name) DO NOTHING",
                    params![name, now],
                )?;
            }
            let id = tx
                .query_row("SELECT id FROM groups WHERE name = ?1", [name], |row| {
                    row.get::<_, i64>(0)
                })
                .optional()?;
            match id {
                Some(id) => (None, Some(id)),
                None => {
                    return Ok(Found {
                        existing: None,
                        user_id: None,
                        group_id: None,
                    });
                }
            }
        }
        TargetName::Everyone => (None, None),
    };
    let existing = tx
        .query_row(
            "SELECT id FROM grants WHERE share = ?1 AND user_id IS ?2 AND group_id IS ?3
             AND target = ?4",
            params![share, user_id, group_id, target_kind(target)],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    Ok(Found {
        existing,
        user_id,
        group_id,
    })
}

fn target_kind(target: &TargetName) -> &'static str {
    match target {
        TargetName::User(_) => "user",
        TargetName::Group(_) => "group",
        TargetName::Everyone => "everyone",
    }
}

/// Write a change to `grant_changes`, and hold it in `audit` to be logged
/// once the transaction commits.
fn record_change(
    tx: &Transaction<'_>,
    audit: &mut Audit,
    actor: &Actor,
    grant: &Grant,
    before: Option<Access>,
    after: Option<Access>,
    now: i64,
) -> rusqlite::Result<()> {
    let change = Change {
        changed_at: now,
        actor: actor.to_string(),
        share: grant.share.clone(),
        target: grant.target.to_string(),
        before,
        after,
    };
    tx.execute(
        "INSERT INTO grant_changes (changed_at, actor, share, target, before, after)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            change.changed_at,
            change.actor,
            change.share,
            change.target,
            change.before.map(Access::as_str),
            change.after.map(Access::as_str),
        ],
    )?;
    audit.changes.push(change);
    Ok(())
}

/// Give `target` exactly `access` on `share`, replacing any grant they held
/// there. Returns the grant and the access it replaced.
pub fn set(
    tx: &Transaction<'_>,
    audit: &mut Audit,
    actor: &Actor,
    share: &str,
    target: &TargetName,
    access: Access,
    now: i64,
) -> Result<(Grant, Option<Access>), GrantError> {
    let Found {
        existing,
        user_id,
        group_id,
    } = find(tx, share, target, true, now)?;
    let (id, before) = match existing {
        Some(id) => {
            let before = grant_by_id(tx, share, id)?.map(|g| g.access);
            tx.execute(
                "UPDATE grants SET access = ?2, updated_at = ?3 WHERE id = ?1 AND access <> ?2",
                params![id, access.as_str(), now],
            )?;
            (id, before)
        }
        None => {
            let id = tx.query_row(
                "INSERT INTO grants (share, target, user_id, group_id, access, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) RETURNING id",
                params![
                    share,
                    target_kind(target),
                    user_id,
                    group_id,
                    access.as_str(),
                    now
                ],
                |row| row.get::<_, i64>(0),
            )?;
            (id, None)
        }
    };
    let grant = grant_by_id(tx, share, id)?.ok_or(GrantError::NoSuchGrant)?;
    // Setting a grant to the level it already gives changes nothing.
    if before != Some(access) {
        record_change(tx, audit, actor, &grant, before, Some(access), now)?;
    }
    Ok((grant, before))
}

/// Remove the grant `id` from `share`, returning it.
pub fn revoke(
    tx: &Transaction<'_>,
    audit: &mut Audit,
    actor: &Actor,
    share: &str,
    id: i64,
    now: i64,
) -> Result<Grant, GrantError> {
    let grant = grant_by_id(tx, share, id)?.ok_or(GrantError::NoSuchGrant)?;
    tx.execute("DELETE FROM grants WHERE id = ?1", [id])?;
    record_change(tx, audit, actor, &grant, Some(grant.access), None, now)?;
    Ok(grant)
}

/// Remove the grant on `share` to `target`, returning it.
pub fn revoke_target(
    tx: &Transaction<'_>,
    audit: &mut Audit,
    actor: &Actor,
    share: &str,
    target: &TargetName,
    now: i64,
) -> Result<Grant, GrantError> {
    let existing = find(tx, share, target, false, now)?.existing;
    revoke(
        tx,
        audit,
        actor,
        share,
        existing.ok_or(GrantError::NoSuchGrant)?,
        now,
    )
}

/// The recorded changes to grants, on `share` or on every share, oldest
/// first.
pub fn changes(tx: &Transaction<'_>, share: Option<&str>) -> rusqlite::Result<Vec<Change>> {
    let mut statement = tx.prepare(
        "SELECT changed_at, actor, share, target, before, after FROM grant_changes
         WHERE ?1 IS NULL OR share = ?1 ORDER BY id",
    )?;
    statement
        .query_map([share], |row| {
            let level = |i: usize| -> rusqlite::Result<Option<Access>> {
                row.get::<_, Option<String>>(i)?
                    .map(|name| Access::from_sql(&name))
                    .transpose()
            };
            Ok(Change {
                changed_at: row.get(0)?,
                actor: row.get(1)?,
                share: row.get(2)?,
                target: row.get(3)?,
                before: level(4)?,
                after: level(5)?,
            })
        })?
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::user::{self, Asserted};
    use crate::db::{FILE_NAME, Store};

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join(FILE_NAME)).unwrap();
        (dir, store)
    }

    /// Sign `username` in with `groups`, returning them as the API sees them.
    fn sign_in(store: &Store, username: &str, groups: &[&str]) -> User {
        store
            .transaction(|tx| {
                let id = user::record(
                    tx,
                    &Asserted {
                        iss: "https://idp.test".to_string(),
                        sub: format!("sub-{username}"),
                        username: username.to_string(),
                        groups: groups.iter().map(|g| g.to_string()).collect(),
                    },
                    0,
                )?;
                Ok(user::load(tx, id, Some("admins"))?.unwrap())
            })
            .unwrap()
    }

    const CLI: Actor = Actor::Cli { uid: 0 };

    fn grant(store: &Store, share: &str, target: &str, access: Access) -> Grant {
        let target = TargetName::parse(target).unwrap();
        change_grants(store, |tx, audit| {
            set(tx, audit, &CLI, share, &target, access, 10)
        })
        .unwrap()
        .unwrap()
        .0
    }

    fn access_of(store: &Store, user: &User, share: &str) -> Option<Access> {
        store.transaction(|tx| access(tx, user, share)).unwrap()
    }

    #[test]
    fn test_levels_are_ordered() {
        assert!(Access::Read < Access::Write && Access::Write < Access::Manage);
        for level in [Access::Read, Access::Write, Access::Manage] {
            assert_eq!(Access::parse(level.as_str()), Some(level));
        }
        assert_eq!(Access::parse("admin"), None);
    }

    #[test]
    fn test_target_names_parse() {
        assert_eq!(
            TargetName::parse("user:alice").unwrap(),
            TargetName::User("alice".to_string())
        );
        assert_eq!(
            TargetName::parse("group:staff").unwrap(),
            TargetName::Group("staff".to_string())
        );
        assert_eq!(TargetName::parse("everyone").unwrap(), TargetName::Everyone);
        for bad in ["alice", "user:", "group:", "Everyone", ""] {
            assert!(TargetName::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// A share nobody was granted is nobody's, save an administrator's.
    #[test]
    fn test_no_grant_is_no_access_but_admins_manage() {
        let (_dir, store) = store();
        let alice = sign_in(&store, "alice", &["staff"]);
        let root = sign_in(&store, "root", &["admins"]);
        assert_eq!(access_of(&store, &alice, "docs"), None);
        assert_eq!(access_of(&store, &root, "docs"), Some(Access::Manage));
    }

    #[test]
    fn test_user_group_and_everyone_grants_combine_to_the_highest() {
        let (_dir, store) = store();
        let alice = sign_in(&store, "alice", &["staff"]);
        let bob = sign_in(&store, "bob", &[]);

        grant(&store, "docs", "everyone", Access::Read);
        assert_eq!(access_of(&store, &alice, "docs"), Some(Access::Read));
        assert_eq!(access_of(&store, &bob, "docs"), Some(Access::Read));

        grant(&store, "docs", "group:staff", Access::Write);
        assert_eq!(access_of(&store, &alice, "docs"), Some(Access::Write));
        assert_eq!(access_of(&store, &bob, "docs"), Some(Access::Read));

        grant(&store, "docs", "user:bob", Access::Manage);
        assert_eq!(access_of(&store, &bob, "docs"), Some(Access::Manage));

        // Grants are per share.
        assert_eq!(access_of(&store, &alice, "other"), None);
    }

    /// A group grant follows the memberships the provider last asserted.
    #[test]
    fn test_group_grants_follow_membership() {
        let (_dir, store) = store();
        grant(&store, "docs", "group:staff", Access::Read);
        let alice = sign_in(&store, "alice", &["staff"]);
        assert_eq!(access_of(&store, &alice, "docs"), Some(Access::Read));
        let alice = sign_in(&store, "alice", &[]);
        assert_eq!(access_of(&store, &alice, "docs"), None);
    }

    #[test]
    fn test_set_replaces_and_revoke_removes() {
        let (_dir, store) = store();
        let alice = sign_in(&store, "alice", &[]);
        let first = grant(&store, "docs", "user:alice", Access::Read);
        let second = grant(&store, "docs", "user:alice", Access::Write);
        assert_eq!(first.id, second.id);
        assert_eq!(
            second.target,
            Target::User {
                id: alice.id,
                username: "alice".to_string()
            }
        );
        assert_eq!(store.transaction(|tx| list(tx, "docs")).unwrap(), [second]);

        let revoked = change_grants(&store, |tx, audit| {
            revoke_target(
                tx,
                audit,
                &CLI,
                "docs",
                &TargetName::User("alice".to_string()),
                20,
            )
        })
        .unwrap()
        .unwrap();
        assert_eq!(revoked.access, Access::Write);
        assert_eq!(access_of(&store, &alice, "docs"), None);
        let again = change_grants(&store, |tx, audit| {
            revoke(tx, audit, &CLI, "docs", revoked.id, 30)
        })
        .unwrap();
        assert!(matches!(again, Err(GrantError::NoSuchGrant)));
    }

    /// A grant follows the user it was made for, not the username.
    #[test]
    fn test_user_grants_follow_the_user_through_a_rename() {
        let (_dir, store) = store();
        sign_in(&store, "alice", &[]);
        grant(&store, "docs", "user:alice", Access::Read);
        let renamed = store
            .transaction(|tx| {
                let id = user::record(
                    tx,
                    &Asserted {
                        iss: "https://idp.test".to_string(),
                        sub: "sub-alice".to_string(),
                        username: "alice2".to_string(),
                        groups: vec![],
                    },
                    5,
                )?;
                Ok(user::load(tx, id, None)?.unwrap())
            })
            .unwrap();
        assert_eq!(access_of(&store, &renamed, "docs"), Some(Access::Read));
        // Someone else taking the name does not take the grant.
        let other = store
            .transaction(|tx| {
                let id = user::record(
                    tx,
                    &Asserted {
                        iss: "https://idp.test".to_string(),
                        sub: "sub-someone-else".to_string(),
                        username: "alice".to_string(),
                        groups: vec![],
                    },
                    6,
                )?;
                Ok(user::load(tx, id, None)?.unwrap())
            })
            .unwrap();
        assert_ne!(other.id, renamed.id);
        assert_eq!(access_of(&store, &other, "docs"), None);
    }

    #[test]
    fn test_unknown_and_ambiguous_users_are_refused() {
        let (_dir, store) = store();
        let target = TargetName::User("ghost".to_string());
        let result = change_grants(&store, |tx, audit| {
            set(tx, audit, &CLI, "docs", &target, Access::Read, 0)
        })
        .unwrap();
        assert!(matches!(result, Err(GrantError::UnknownUser(_))));

        sign_in(&store, "alice", &[]);
        store
            .transaction(|tx| {
                user::record(
                    tx,
                    &Asserted {
                        iss: "https://other.test".to_string(),
                        sub: "x".to_string(),
                        username: "alice".to_string(),
                        groups: vec![],
                    },
                    0,
                )
            })
            .unwrap();
        let target = TargetName::User("alice".to_string());
        let result = change_grants(&store, |tx, audit| {
            set(tx, audit, &CLI, "docs", &target, Access::Read, 0)
        })
        .unwrap();
        assert!(matches!(result, Err(GrantError::UnknownUser(_))));
    }

    /// Every change is recorded with who made it; a set that changes nothing
    /// records nothing.
    #[test]
    fn test_every_change_is_recorded() {
        let (_dir, store) = store();
        let alice = sign_in(&store, "alice", &[]);
        let by_alice = Actor::User {
            id: alice.id,
            username: "alice".to_string(),
        };
        let staff = TargetName::Group("staff".to_string());
        change_grants(&store, |tx, audit| {
            set(tx, audit, &by_alice, "docs", &staff, Access::Read, 1)?;
            set(tx, audit, &by_alice, "docs", &staff, Access::Read, 2)?;
            set(tx, audit, &CLI, "docs", &staff, Access::Write, 3)?;
            set(
                tx,
                audit,
                &CLI,
                "other",
                &TargetName::Everyone,
                Access::Read,
                4,
            )?;
            revoke_target(tx, audit, &CLI, "docs", &staff, 5)?;
            Ok(())
        })
        .unwrap()
        .unwrap();
        let docs = store.transaction(|tx| changes(tx, Some("docs"))).unwrap();
        let summary: Vec<_> = docs
            .iter()
            .map(|c| {
                (
                    c.changed_at,
                    c.actor.as_str(),
                    c.target.as_str(),
                    c.before,
                    c.after,
                )
            })
            .collect();
        let actor = format!("user {} (alice)", alice.id);
        assert_eq!(
            summary,
            [
                (1, actor.as_str(), "group:staff", None, Some(Access::Read)),
                (
                    3,
                    "cli (uid 0)",
                    "group:staff",
                    Some(Access::Read),
                    Some(Access::Write)
                ),
                (5, "cli (uid 0)", "group:staff", Some(Access::Write), None),
            ]
        );
        assert_eq!(store.transaction(|tx| changes(tx, None)).unwrap().len(), 4);
    }

    /// Counts the `stratus::audit` events logged while it is installed.
    #[derive(Clone, Default)]
    struct AuditEvents(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for AuditEvents {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() == "stratus::audit" {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    impl AuditEvents {
        fn count(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// A change is logged only once its transaction commits: one rolled
    /// back after the change leaves neither a record nor a log line.
    ///
    /// tracing caches each callsite's interest process-wide, and other tests
    /// reach the audit callsite on threads with no subscriber. Once the
    /// scoped subscriber below raises the max level, one of them can register
    /// the callsite first, through its own thread's default, and cache
    /// `never` for it, so the committed change's event would be dropped. So
    /// the callsite is reached here first, then every cached interest is
    /// rebuilt with the subscriber in place before the rolled-back change,
    /// and again before the committed one.
    #[test]
    fn test_changes_are_logged_only_once_committed() {
        use tracing_subscriber::layer::SubscriberExt;

        let (_dir, store) = store();
        let events = AuditEvents::default();
        let subscriber = tracing_subscriber::registry().with(events.clone());
        tracing::subscriber::with_default(subscriber, || {
            // Register the audit callsite, here or on another thread, while
            // the subscriber is installed. Below the max level the subscriber
            // raises, the event macro never reaches the callsite at all.
            change_grants(&store, |tx, audit| {
                set(
                    tx,
                    audit,
                    &CLI,
                    "other",
                    &TargetName::Everyone,
                    Access::Read,
                    0,
                )
            })
            .unwrap()
            .unwrap();
            // The callsite is registered by now, so rebuilding its interest
            // consults the subscriber, and the rolled-back change below is
            // checked against a callsite that would log it.
            tracing::callsite::rebuild_interest_cache();
            let logged_before = events.count();

            let rolled_back = change_grants(&store, |tx, audit| {
                set(
                    tx,
                    audit,
                    &CLI,
                    "docs",
                    &TargetName::Everyone,
                    Access::Read,
                    1,
                )?;
                Err::<(), _>(GrantError::Sqlite(rusqlite::Error::InvalidQuery))
            });
            assert!(matches!(rolled_back, Err(DbError::Sqlite(_))));
            assert_eq!(events.count(), logged_before);
            assert!(
                store
                    .transaction(|tx| changes(tx, Some("docs")))
                    .unwrap()
                    .is_empty()
            );
            assert!(store.transaction(|tx| list(tx, "docs")).unwrap().is_empty());

            // Rebuild again: a thread that was still registering the
            // callsite during the rebuild above may have cached `never` since.
            tracing::callsite::rebuild_interest_cache();
            change_grants(&store, |tx, audit| {
                set(
                    tx,
                    audit,
                    &CLI,
                    "docs",
                    &TargetName::Everyone,
                    Access::Read,
                    2,
                )
            })
            .unwrap()
            .unwrap();
            assert_eq!(events.count(), logged_before + 1);
        });
    }
}
