//! Users and their groups, as the identity provider asserts them.
//!
//! A user is created the first time they sign in and is identified by the
//! issuer and subject of their ID token, never by a claim the user or the
//! provider's administrator can change. Their username and groups are
//! replaced with what the provider asserts at every sign-in and every
//! confirmation.

use rusqlite::{OptionalExtension, Transaction, params};

/// A signed-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// The user's ID in the state store
    pub id: i64,
    /// The configured username claim's value at the last confirmation
    pub username: String,
    /// The provider groups the user was in at the last confirmation, sorted
    pub groups: Vec<String>,
    /// Whether the user is in the configured administrators' group
    pub admin: bool,
}

impl User {
    #[cfg(test)]
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            id: 0,
            username: username.into(),
            groups: Vec::new(),
            admin: false,
        }
    }
}

/// Who the identity provider says a user is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    pub iss: String,
    pub sub: String,
    pub username: String,
    pub groups: Vec<String>,
}

/// Record a sign-in or confirmation of `asserted` at `now`: create the user
/// if this is their first, then replace their username and groups. Returns
/// the user's ID.
pub fn record(tx: &Transaction<'_>, asserted: &Asserted, now: i64) -> rusqlite::Result<i64> {
    let id: i64 = tx.query_row(
        "INSERT INTO users (iss, sub, username, created_at, last_login_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT (iss, sub) DO UPDATE SET
             username = excluded.username,
             last_login_at = excluded.last_login_at
         RETURNING id",
        params![asserted.iss, asserted.sub, asserted.username, now],
        |row| row.get(0),
    )?;
    set_groups(tx, id, &asserted.groups, now)?;
    Ok(id)
}

/// Make `user_id`'s memberships exactly `groups`, creating any group not
/// seen before.
fn set_groups(
    tx: &Transaction<'_>,
    user_id: i64,
    groups: &[String],
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM group_members WHERE user_id = ?1", [user_id])?;
    for group in groups {
        tx.execute(
            "INSERT INTO groups (name, created_at) VALUES (?1, ?2) ON CONFLICT (name) DO NOTHING",
            params![group, now],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO group_members (group_id, user_id)
             SELECT id, ?2 FROM groups WHERE name = ?1",
            params![group, user_id],
        )?;
    }
    Ok(())
}

/// Which home a user has, as [`claim_home`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Home {
    /// The user's home folder is named this, in the volume's homes folder.
    Named(String),
    /// The user has no home yet, and their username cannot name one: it is
    /// not a single file name the name policy accepts.
    BadUsername(crate::names::Invalid),
    /// The user has no home yet, and the folder their username names is
    /// another account's home.
    Taken,
}

/// The home of `user`, claiming one named by their current username at
/// `now` if they have none yet.
///
/// A home is bound to the user, keyed by issuer and subject, the first time
/// it is claimed, and keeps that name: it stays theirs when they are renamed,
/// and is never given to a later account taking the same username.
pub fn claim_home(tx: &Transaction<'_>, user: &User, now: i64) -> rusqlite::Result<Home> {
    let bound = tx
        .query_row(
            "SELECT name FROM homes WHERE user_id = ?1",
            [user.id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if let Some(name) = bound {
        return Ok(Home::Named(name));
    }
    if let Err(invalid) = crate::names::check(std::ffi::OsStr::new(&user.username)) {
        return Ok(Home::BadUsername(invalid));
    }
    let inserted = tx.execute(
        "INSERT INTO homes (user_id, name, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (name) DO NOTHING",
        params![user.id, user.username, now],
    )?;
    Ok(if inserted == 1 {
        Home::Named(user.username.clone())
    } else {
        Home::Taken
    })
}

/// The user `user_id`, an administrator when in `admin_group`.
pub fn load(
    tx: &Transaction<'_>,
    user_id: i64,
    admin_group: Option<&str>,
) -> rusqlite::Result<Option<User>> {
    let Some(username) = tx
        .query_row(
            "SELECT username FROM users WHERE id = ?1",
            [user_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut statement = tx.prepare(
        "SELECT g.name FROM groups g JOIN group_members m ON m.group_id = g.id
         WHERE m.user_id = ?1 ORDER BY g.name",
    )?;
    let groups = statement
        .query_map([user_id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let admin = admin_group.is_some_and(|admin| groups.iter().any(|g| g == admin));
    Ok(Some(User {
        id: user_id,
        username,
        groups,
        admin,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{FILE_NAME, Store};

    fn asserted(sub: &str, username: &str, groups: &[&str]) -> Asserted {
        Asserted {
            iss: "https://idp.example".to_string(),
            sub: sub.to_string(),
            username: username.to_string(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join(FILE_NAME)).unwrap();
        (dir, store)
    }

    #[test]
    fn test_first_sign_in_creates_the_user() {
        let (_dir, store) = store();
        let id = store
            .transaction(|tx| record(tx, &asserted("s1", "alice", &["staff"]), 10))
            .unwrap();
        let user = store.transaction(|tx| load(tx, id, None)).unwrap().unwrap();
        assert_eq!(user.username, "alice");
        assert_eq!(user.groups, ["staff"]);
        assert!(!user.admin);
    }

    /// The username is a mutable claim: a user who changes it is still the
    /// same user, and a new user taking the old name is someone else.
    #[test]
    fn test_users_are_keyed_by_issuer_and_subject_not_username() {
        let (_dir, store) = store();
        let first = store
            .transaction(|tx| record(tx, &asserted("s1", "alice", &[]), 10))
            .unwrap();
        let renamed = store
            .transaction(|tx| record(tx, &asserted("s1", "alice2", &[]), 20))
            .unwrap();
        let other = store
            .transaction(|tx| record(tx, &asserted("s2", "alice", &[]), 30))
            .unwrap();
        assert_eq!(first, renamed);
        assert_ne!(first, other);
        let other_issuer = store
            .transaction(|tx| {
                let mut a = asserted("s1", "alice", &[]);
                a.iss = "https://elsewhere.example".to_string();
                record(tx, &a, 40)
            })
            .unwrap();
        assert_ne!(first, other_issuer);
        let user = store
            .transaction(|tx| load(tx, first, None))
            .unwrap()
            .unwrap();
        assert_eq!(user.username, "alice2");
    }

    #[test]
    fn test_groups_are_replaced_and_admin_follows_the_configured_group() {
        let (_dir, store) = store();
        let id = store
            .transaction(|tx| record(tx, &asserted("s1", "a", &["admins", "staff"]), 10))
            .unwrap();
        let user = store
            .transaction(|tx| load(tx, id, Some("admins")))
            .unwrap()
            .unwrap();
        assert!(user.admin);
        assert_eq!(user.groups, ["admins", "staff"]);

        store
            .transaction(|tx| record(tx, &asserted("s1", "a", &["staff"]), 20))
            .unwrap();
        let user = store
            .transaction(|tx| load(tx, id, Some("admins")))
            .unwrap()
            .unwrap();
        assert!(!user.admin);
        assert_eq!(user.groups, ["staff"]);
    }

    fn home_of(store: &Store, asserted: &Asserted, now: i64) -> Home {
        store
            .transaction(|tx| {
                let id = record(tx, asserted, now)?;
                let user = load(tx, id, None)?.unwrap();
                claim_home(tx, &user, now)
            })
            .unwrap()
    }

    /// A home is bound to the account that first claimed it: it keeps its
    /// name when the account is renamed, and another account taking the name
    /// gets none.
    #[test]
    fn test_homes_are_bound_to_issuer_and_subject() {
        let (_dir, store) = store();
        let alice = asserted("s1", "alice", &[]);
        assert_eq!(
            home_of(&store, &alice, 10),
            Home::Named("alice".to_string())
        );
        assert_eq!(
            home_of(&store, &alice, 11),
            Home::Named("alice".to_string())
        );

        let renamed = asserted("s1", "alicia", &[]);
        assert_eq!(
            home_of(&store, &renamed, 20),
            Home::Named("alice".to_string())
        );
        let usurper = asserted("s2", "alice", &[]);
        assert_eq!(home_of(&store, &usurper, 30), Home::Taken);
        let mut other_issuer = asserted("s1", "alice", &[]);
        other_issuer.iss = "https://elsewhere.example".to_string();
        assert_eq!(home_of(&store, &other_issuer, 40), Home::Taken);

        let bob = asserted("s3", "bob", &[]);
        assert_eq!(home_of(&store, &bob, 50), Home::Named("bob".to_string()));
    }

    /// A username that is not one file name names no home, and claims
    /// nothing.
    #[test]
    fn test_usernames_the_name_policy_refuses_get_no_home() {
        let (_dir, store) = store();
        for (sub, username, invalid) in [
            ("s1", "", crate::names::Invalid::Empty),
            ("s2", ".", crate::names::Invalid::Dot),
            ("s3", "..", crate::names::Invalid::DotDot),
            ("s4", "a/b", crate::names::Invalid::Slash),
            ("s5", "a\0b", crate::names::Invalid::Nul),
        ] {
            assert_eq!(
                home_of(&store, &asserted(sub, username, &[]), 10),
                Home::BadUsername(invalid),
                "{username:?}"
            );
        }
        let long = "a".repeat(crate::names::NAME_MAX + 1);
        assert_eq!(
            home_of(&store, &asserted("s6", &long, &[]), 10),
            Home::BadUsername(crate::names::Invalid::TooLong)
        );
        let count: i64 = store
            .transaction(|tx| tx.query_row("SELECT count(*) FROM homes", [], |row| row.get(0)))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_unknown_user_loads_as_none() {
        let (_dir, store) = store();
        assert_eq!(store.transaction(|tx| load(tx, 99, None)).unwrap(), None);
    }
}
