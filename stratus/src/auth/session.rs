//! Sessions: the tokens Stratus issues, and the device each is bound to.
//!
//! A session is one device's sign-in. It holds a short-lived access token,
//! which every request presents, and a refresh token, which the device trades
//! for a new pair. Both are random, and only their SHA-256 hashes are stored,
//! so a copy of the database grants nothing.
//!
//! The refresh token is bound to the device: it is redeemed only with the
//! device secret the device chose at sign-in, of which the session keeps the
//! hash. Each refresh replaces the refresh token, and presenting any token a
//! refresh replaced, however many rotations ago, ends the session, since only
//! a copy can still hold it. The replaced tokens' hashes are kept until the
//! session ends.

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{OptionalExtension, Transaction, params};

use crate::config::SessionsConfig;

/// What every access token starts with, so a scanner can recognise a leaked one.
const ACCESS_PREFIX: &str = "stratus_at_";

/// What every refresh token starts with.
const REFRESH_PREFIX: &str = "stratus_rt_";

/// How many random bytes a token, a state, a nonce or a PKCE verifier holds.
const SECRET_BYTES: usize = 32;

/// How long a device's own description of itself may be.
pub const MAX_DEVICE_NAME: usize = 64;

/// How stale `last_seen_at` may get before a request updates it, so a busy
/// session does not write on every request.
const LAST_SEEN_GRANULARITY: i64 = 60;

/// A SHA-256 hash.
pub type Hash = [u8; 32];

/// The SHA-256 hash of `secret`.
pub fn hash(secret: &str) -> Hash {
    let digest = digest::digest(&digest::SHA256, secret.as_bytes());
    digest
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes long")
}

/// `bytes` from the system's random source, base64url-encoded without
/// padding.
pub fn random_url_safe(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    aws_lc_rs::rand::fill(&mut buffer).expect("the system random source is available");
    URL_SAFE_NO_PAD.encode(buffer)
}

/// A new random secret: a token, a state, a nonce or a PKCE verifier.
pub fn random_secret() -> String {
    random_url_safe(SECRET_BYTES)
}

/// The PKCE S256 challenge of `verifier` (RFC 7636 section 4.2).
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(hash(verifier))
}

/// Refuse a device secret that is not 43 to 128 characters of the PKCE
/// verifier alphabet (RFC 7636 section 4.1): at least 256 bits of entropy
/// when random, and never a character a JSON or form encoding mangles.
pub fn check_device_secret(secret: &str) -> Result<(), &'static str> {
    let valid = (43..=128).contains(&secret.len())
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if valid {
        Ok(())
    } else {
        Err("device_secret must be 43 to 128 characters of A-Z, a-z, 0-9, '-', '.', '_' and '~'")
    }
}

/// Session lifetimes, in seconds.
#[derive(Debug, Clone, Copy)]
pub struct Lifetimes {
    pub access: i64,
    pub session: i64,
    pub identity_max_age: i64,
}

impl From<&SessionsConfig> for Lifetimes {
    fn from(config: &SessionsConfig) -> Self {
        // `SessionsConfig::validate` bounds every lifetime well inside i64.
        let seconds = |value: u64| i64::try_from(value).unwrap_or(i64::MAX / 2);
        Self {
            access: seconds(config.access_token_lifetime),
            session: seconds(config.session_lifetime),
            identity_max_age: seconds(config.identity_max_age),
        }
    }
}

/// The tokens a sign-in or a refresh hands the device.
#[derive(Debug, Clone)]
pub struct Issued {
    pub session_id: i64,
    pub access_token: String,
    pub access_expires_at: i64,
    pub refresh_token: String,
    pub session_expires_at: i64,
}

/// A new session's device and identity-provider state.
pub struct NewSession<'a> {
    pub user_id: i64,
    pub device_hash: Hash,
    pub device_name: &'a str,
    pub idp_refresh_token: Option<&'a str>,
}

/// Start a session for `new.user_id` at `now`, and drop the sessions that
/// have expired.
pub fn create(
    tx: &Transaction<'_>,
    new: &NewSession<'_>,
    now: i64,
    lifetimes: Lifetimes,
) -> rusqlite::Result<Issued> {
    purge_expired(tx, now)?;
    let access_token = format!("{ACCESS_PREFIX}{}", random_secret());
    let refresh_token = format!("{REFRESH_PREFIX}{}", random_secret());
    let session_expires_at = now.saturating_add(lifetimes.session);
    let access_expires_at = now.saturating_add(lifetimes.access).min(session_expires_at);
    tx.execute(
        "INSERT INTO sessions (user_id, device_hash, device_name, access_hash, access_expires_at,
             refresh_hash, created_at, expires_at, last_seen_at, identity_checked_at,
             idp_refresh_token)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7, ?7, ?9)",
        params![
            new.user_id,
            new.device_hash.as_slice(),
            new.device_name,
            hash(&access_token).as_slice(),
            access_expires_at,
            hash(&refresh_token).as_slice(),
            now,
            session_expires_at,
            new.idp_refresh_token,
        ],
    )?;
    Ok(Issued {
        session_id: tx.last_insert_rowid(),
        access_token,
        access_expires_at,
        refresh_token,
        session_expires_at,
    })
}

/// The session an access token belongs to, and its user, while both the
/// token and the session are live. Marks the session seen.
pub fn authenticate(
    tx: &Transaction<'_>,
    access_token: &str,
    now: i64,
) -> rusqlite::Result<Option<(i64, i64)>> {
    if !access_token.starts_with(ACCESS_PREFIX) {
        return Ok(None);
    }
    let found = tx
        .query_row(
            "SELECT id, user_id, last_seen_at FROM sessions
             WHERE access_hash = ?1 AND access_expires_at > ?2 AND expires_at > ?2",
            params![hash(access_token).as_slice(), now],
            |row| Ok((row.get::<_, i64>(0)?, row.get(1)?, row.get::<_, i64>(2)?)),
        )
        .optional()?;
    let Some((session_id, user_id, last_seen_at)) = found else {
        return Ok(None);
    };
    if now - last_seen_at >= LAST_SEEN_GRANULARITY {
        tx.execute(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id = ?1",
            params![session_id, now],
        )?;
    }
    Ok(Some((session_id, user_id)))
}

/// A live session a refresh token was redeemed against.
#[derive(Debug, Clone)]
pub struct Redeemable {
    pub session_id: i64,
    pub iss: String,
    pub sub: String,
    /// The refresh token's hash, which the rotation must still find.
    pub refresh_hash: Hash,
    pub identity_checked_at: i64,
    pub idp_refresh_token: Option<String>,
}

/// What redeeming a refresh token found.
#[derive(Debug)]
pub enum Redemption {
    /// The token is the session's current one, presented with its device
    /// secret.
    Live(Redeemable),
    /// The token is not one to honour. Where it was a replaced token, or the
    /// current one with the wrong device secret, the session has ended.
    Refused,
}

/// Look up the session `refresh_token` belongs to, checking `device_secret`.
///
/// A replaced refresh token, or the current one presented with the wrong
/// device secret, ends its session: either means the token was copied.
pub fn redeem(
    tx: &Transaction<'_>,
    refresh_token: &str,
    device_secret: &str,
    now: i64,
) -> rusqlite::Result<Redemption> {
    if !refresh_token.starts_with(REFRESH_PREFIX) {
        return Ok(Redemption::Refused);
    }
    let presented = hash(refresh_token);
    let replayed = tx.execute(
        "DELETE FROM sessions WHERE id =
             (SELECT session_id FROM retired_refresh_tokens WHERE refresh_hash = ?1)",
        [presented.as_slice()],
    )?;
    if replayed > 0 {
        tracing::warn!("A replaced refresh token was presented; its session has ended");
        return Ok(Redemption::Refused);
    }
    let found = tx
        .query_row(
            "SELECT s.id, u.iss, u.sub, s.device_hash, s.expires_at,
                    s.identity_checked_at, s.idp_refresh_token
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.refresh_hash = ?1",
            [presented.as_slice()],
            |row| {
                Ok((
                    Redeemable {
                        session_id: row.get(0)?,
                        iss: row.get(1)?,
                        sub: row.get(2)?,
                        refresh_hash: presented,
                        identity_checked_at: row.get(5)?,
                        idp_refresh_token: row.get(6)?,
                    },
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((session, device_hash, expires_at)) = found else {
        return Ok(Redemption::Refused);
    };
    if !kynos::security::constant_time_eq(&device_hash, &hash(device_secret)) {
        tracing::warn!(
            "Session {} was refreshed with the wrong device secret; it has ended",
            session.session_id
        );
        revoke(tx, session.session_id)?;
        return Ok(Redemption::Refused);
    }
    if expires_at <= now {
        revoke(tx, session.session_id)?;
        return Ok(Redemption::Refused);
    }
    Ok(Redemption::Live(session))
}

/// What the identity provider confirmed about a session's user on a refresh.
pub struct Reconfirmed<'a> {
    pub idp_refresh_token: Option<&'a str>,
}

/// Replace a redeemed session's tokens. `None` when the refresh token was
/// replaced meanwhile, by a concurrent refresh.
///
/// With `reconfirmed`, the identity provider has just confirmed the user, so
/// the session's identity is fresh again and its provider refresh token is
/// replaced.
pub fn rotate(
    tx: &Transaction<'_>,
    session: &Redeemable,
    reconfirmed: Option<Reconfirmed<'_>>,
    now: i64,
    lifetimes: Lifetimes,
) -> rusqlite::Result<Option<Issued>> {
    let access_token = format!("{ACCESS_PREFIX}{}", random_secret());
    let refresh_token = format!("{REFRESH_PREFIX}{}", random_secret());
    let (identity_checked_at, idp_refresh_token) = match &reconfirmed {
        Some(confirmed) => (now, confirmed.idp_refresh_token.map(str::to_string)),
        None => (
            session.identity_checked_at,
            session.idp_refresh_token.clone(),
        ),
    };
    let updated = tx
        .query_row(
            "UPDATE sessions SET
                 access_hash = ?3,
                 access_expires_at = min(?4, expires_at),
                 refresh_hash = ?5,
                 last_seen_at = ?6,
                 identity_checked_at = ?7,
                 idp_refresh_token = ?8
             WHERE id = ?1 AND refresh_hash = ?2
             RETURNING access_expires_at, expires_at",
            params![
                session.session_id,
                session.refresh_hash.as_slice(),
                hash(&access_token).as_slice(),
                now.saturating_add(lifetimes.access),
                hash(&refresh_token).as_slice(),
                now,
                identity_checked_at,
                idp_refresh_token,
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?;
    if updated.is_some() {
        tx.execute(
            "INSERT INTO retired_refresh_tokens (refresh_hash, session_id) VALUES (?1, ?2)",
            params![session.refresh_hash.as_slice(), session.session_id],
        )?;
    }
    Ok(
        updated.map(|(access_expires_at, session_expires_at)| Issued {
            session_id: session.session_id,
            access_token,
            access_expires_at,
            refresh_token,
            session_expires_at,
        }),
    )
}

/// End a session.
pub fn revoke(tx: &Transaction<'_>, session_id: i64) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM sessions WHERE id = ?1", [session_id])?;
    Ok(())
}

/// End `user_id`'s session `session_id`. False when the user has no such
/// session.
pub fn revoke_owned(tx: &Transaction<'_>, user_id: i64, session_id: i64) -> rusqlite::Result<bool> {
    let removed = tx.execute(
        "DELETE FROM sessions WHERE id = ?1 AND user_id = ?2",
        [session_id, user_id],
    )?;
    Ok(removed > 0)
}

/// A session as its user sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub id: i64,
    pub device_name: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

/// `user_id`'s live sessions, newest first.
pub fn list(tx: &Transaction<'_>, user_id: i64, now: i64) -> rusqlite::Result<Vec<Listed>> {
    let mut statement = tx.prepare(
        "SELECT id, device_name, created_at, last_seen_at, expires_at FROM sessions
         WHERE user_id = ?1 AND expires_at > ?2
         ORDER BY created_at DESC, id DESC",
    )?;
    statement
        .query_map(params![user_id, now], |row| {
            Ok(Listed {
                id: row.get(0)?,
                device_name: row.get(1)?,
                created_at: row.get(2)?,
                last_seen_at: row.get(3)?,
                expires_at: row.get(4)?,
            })
        })?
        .collect()
}

/// Drop every session that has expired.
pub fn purge_expired(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{FILE_NAME, Store};

    const LIFETIMES: Lifetimes = Lifetimes {
        access: 600,
        session: 86_400,
        identity_max_age: 3_600,
    };

    const DEVICE: &str = "a-device-secret-of-at-least-forty-three-characters";

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
        user_id: i64,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join(FILE_NAME)).unwrap();
            let user_id = store
                .transaction(|tx| {
                    tx.execute(
                        "INSERT INTO users (iss, sub, created_at) VALUES ('https://idp', 'u', 0)",
                        [],
                    )?;
                    Ok(tx.last_insert_rowid())
                })
                .unwrap();
            Self {
                _dir: dir,
                store,
                user_id,
            }
        }

        fn create(&self, now: i64) -> Issued {
            self.store
                .transaction(|tx| {
                    create(
                        tx,
                        &NewSession {
                            user_id: self.user_id,
                            device_hash: hash(DEVICE),
                            device_name: "laptop",
                            idp_refresh_token: Some("idp-refresh"),
                        },
                        now,
                        LIFETIMES,
                    )
                })
                .unwrap()
        }

        fn authenticate(&self, token: &str, now: i64) -> Option<(i64, i64)> {
            self.store
                .transaction(|tx| authenticate(tx, token, now))
                .unwrap()
        }

        fn redeem(&self, token: &str, device: &str, now: i64) -> Redemption {
            self.store
                .transaction(|tx| redeem(tx, token, device, now))
                .unwrap()
        }

        fn refresh(&self, token: &str, now: i64) -> Option<Issued> {
            match self.redeem(token, DEVICE, now) {
                Redemption::Live(session) => self
                    .store
                    .transaction(|tx| rotate(tx, &session, None, now, LIFETIMES))
                    .unwrap(),
                Redemption::Refused => None,
            }
        }

        fn sessions(&self) -> i64 {
            self.store
                .transaction(|tx| tx.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0)))
                .unwrap()
        }
    }

    #[test]
    fn test_device_secret_alphabet_and_length() {
        assert!(check_device_secret(DEVICE).is_ok());
        assert!(check_device_secret(&random_secret()).is_ok());
        assert!(check_device_secret(&"a".repeat(42)).is_err());
        assert!(check_device_secret(&"a".repeat(129)).is_err());
        assert!(check_device_secret(&format!("{}/", "a".repeat(43))).is_err());
    }

    /// RFC 7636 appendix B's example.
    #[test]
    fn test_pkce_challenge_matches_rfc_7636() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn test_only_hashes_are_stored() {
        let fx = Fixture::new();
        let issued = fx.create(0);
        let stored: (Vec<u8>, Vec<u8>) = fx
            .store
            .transaction(|tx| {
                tx.query_row("SELECT access_hash, refresh_hash FROM sessions", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
            })
            .unwrap();
        assert_eq!(stored.0, hash(&issued.access_token));
        assert_eq!(stored.1, hash(&issued.refresh_token));
    }

    #[test]
    fn test_access_token_authenticates_until_it_expires() {
        let fx = Fixture::new();
        let issued = fx.create(1_000);
        assert_eq!(issued.access_expires_at, 1_600);
        assert_eq!(
            fx.authenticate(&issued.access_token, 1_599),
            Some((issued.session_id, fx.user_id))
        );
        assert_eq!(fx.authenticate(&issued.access_token, 1_600), None);
        assert_eq!(fx.authenticate(&issued.refresh_token, 1_000), None);
        assert_eq!(fx.authenticate("stratus_at_forged", 1_000), None);
    }

    #[test]
    fn test_refresh_rotates_both_tokens() {
        let fx = Fixture::new();
        let first = fx.create(0);
        let second = fx.refresh(&first.refresh_token, 100).unwrap();
        assert_eq!(second.session_id, first.session_id);
        assert_ne!(second.access_token, first.access_token);
        assert_ne!(second.refresh_token, first.refresh_token);
        assert_eq!(fx.authenticate(&first.access_token, 100), None);
        assert!(fx.authenticate(&second.access_token, 100).is_some());
        assert!(fx.refresh(&second.refresh_token, 200).is_some());
    }

    /// A replaced refresh token can only be presented by a copy, so it ends
    /// the session for both holders.
    #[test]
    fn test_replaying_a_replaced_refresh_token_ends_the_session() {
        let fx = Fixture::new();
        let first = fx.create(0);
        let second = fx.refresh(&first.refresh_token, 100).unwrap();
        assert!(fx.refresh(&first.refresh_token, 200).is_none());
        assert_eq!(fx.sessions(), 0);
        assert!(fx.refresh(&second.refresh_token, 300).is_none());
        assert_eq!(fx.authenticate(&second.access_token, 300), None);
    }

    /// Not only the token the last rotation replaced: any replaced token,
    /// however many rotations old, ends the session.
    #[test]
    fn test_replaying_a_token_several_rotations_old_ends_the_session() {
        let fx = Fixture::new();
        let first = fx.create(0);
        let second = fx.refresh(&first.refresh_token, 100).unwrap();
        let third = fx.refresh(&second.refresh_token, 200).unwrap();
        assert!(fx.refresh(&first.refresh_token, 300).is_none());
        assert_eq!(fx.sessions(), 0);
        assert!(fx.refresh(&third.refresh_token, 400).is_none());
        assert_eq!(fx.authenticate(&third.access_token, 400), None);
        let retired: i64 = fx
            .store
            .transaction(|tx| {
                tx.query_row("SELECT count(*) FROM retired_refresh_tokens", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        // The session's retired tokens went with it.
        assert_eq!(retired, 0);
    }

    #[test]
    fn test_refresh_needs_the_device_secret() {
        let fx = Fixture::new();
        let issued = fx.create(0);
        let other = "another-device-secret-of-at-least-forty-three-chars";
        assert!(matches!(
            fx.redeem(&issued.refresh_token, other, 10),
            Redemption::Refused
        ));
        // The token was copied off the device: the session is over.
        assert_eq!(fx.sessions(), 0);
    }

    #[test]
    fn test_session_expiry_bounds_access_and_refresh() {
        let fx = Fixture::new();
        let issued = fx.create(0);
        // Close to the end, the access token is cut to the session's expiry.
        let late = fx
            .refresh(&issued.refresh_token, LIFETIMES.session - 10)
            .unwrap();
        assert_eq!(late.access_expires_at, LIFETIMES.session);
        assert_eq!(late.session_expires_at, LIFETIMES.session);
        assert!(fx.refresh(&late.refresh_token, LIFETIMES.session).is_none());
        assert_eq!(fx.sessions(), 0);
    }

    #[test]
    fn test_a_concurrent_rotation_wins_once() {
        let fx = Fixture::new();
        let issued = fx.create(0);
        let Redemption::Live(session) = fx.redeem(&issued.refresh_token, DEVICE, 1) else {
            panic!("refused");
        };
        let first = fx
            .store
            .transaction(|tx| rotate(tx, &session, None, 1, LIFETIMES))
            .unwrap();
        let second = fx
            .store
            .transaction(|tx| rotate(tx, &session, None, 1, LIFETIMES))
            .unwrap();
        assert!(first.is_some());
        assert!(second.is_none());
    }

    #[test]
    fn test_revoke_owned_only_ends_the_users_own_session() {
        let fx = Fixture::new();
        let issued = fx.create(0);
        let removed = fx
            .store
            .transaction(|tx| revoke_owned(tx, fx.user_id + 1, issued.session_id))
            .unwrap();
        assert!(!removed);
        let listed = fx.store.transaction(|tx| list(tx, fx.user_id, 0)).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].device_name, "laptop");
        let removed = fx
            .store
            .transaction(|tx| revoke_owned(tx, fx.user_id, issued.session_id))
            .unwrap();
        assert!(removed);
        assert_eq!(fx.authenticate(&issued.access_token, 1), None);
    }

    #[test]
    fn test_creating_a_session_purges_expired_ones() {
        let fx = Fixture::new();
        fx.create(0);
        fx.create(LIFETIMES.session + 1);
        assert_eq!(fx.sessions(), 1);
    }
}
