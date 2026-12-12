//! The name policy: which file and directory names Stratus creates and serves.
//!
//! A name is one path component, held and compared as the bytes the
//! filesystem stores: case-sensitive, with no Unicode normalization, as Linux
//! does. Stratus never renames anything to fit the policy.
//!
//! - **Rejected** on every create or rename ([`check`]): an empty name, `.`,
//!   `..`, a name holding `/` or NUL, a name over [`NAME_MAX`] bytes, and a
//!   name that is not UTF-8. A non-UTF-8 name already on disk is reported by
//!   adoption and never served, since a client could not name it back.
//! - **Reported** by the adoption and reconcile scans (`adopt::scan`) and
//!   allowed: a name not in Unicode NFC (macOS clients send NFD), and names
//!   in one directory that differ only by case or normalization
//!   ([`collision_key`]), which collide on a macOS client.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use unicode_normalization::UnicodeNormalization;

/// The longest name, in bytes, that Linux filesystems store (`NAME_MAX`).
pub const NAME_MAX: usize = 255;

/// Why a name may not be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The name is empty.
    Empty,
    /// The name is `.`.
    Dot,
    /// The name is `..`.
    DotDot,
    /// The name holds `/`.
    Slash,
    /// The name holds a NUL byte.
    Nul,
    /// The name is longer than [`NAME_MAX`] bytes.
    TooLong,
    /// The name is not valid UTF-8.
    NotUtf8,
}

impl Invalid {
    /// The reason, worded for whoever asked to create the name.
    pub fn reason(self) -> &'static str {
        match self {
            Invalid::Empty => "a name must not be empty",
            Invalid::Dot => "a name must not be '.'",
            Invalid::DotDot => "a name must not be '..'",
            Invalid::Slash => "a name must not contain '/'",
            Invalid::Nul => "a name must not contain a NUL byte",
            Invalid::TooLong => "a name must be at most 255 bytes",
            Invalid::NotUtf8 => "a name must be valid UTF-8",
        }
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for Invalid {}

/// Check that `name` may be created, and return it as UTF-8 if so.
pub fn check(name: &OsStr) -> Result<&str, Invalid> {
    let bytes = name.as_bytes();
    match bytes {
        [] => return Err(Invalid::Empty),
        b"." => return Err(Invalid::Dot),
        b".." => return Err(Invalid::DotDot),
        _ => {}
    }
    if bytes.contains(&b'/') {
        return Err(Invalid::Slash);
    }
    if bytes.contains(&0) {
        return Err(Invalid::Nul);
    }
    if bytes.len() > NAME_MAX {
        return Err(Invalid::TooLong);
    }
    std::str::from_utf8(bytes).map_err(|_| Invalid::NotUtf8)
}

/// Check the name the last component of `path` creates.
///
/// A path ending in `..`, or naming only a root, creates no name of its own
/// and is refused.
pub fn check_last(path: &Path) -> Result<&str, Invalid> {
    match path.components().next_back() {
        Some(Component::Normal(name)) => check(name),
        Some(Component::ParentDir) => Err(Invalid::DotDot),
        Some(Component::CurDir) => Err(Invalid::Dot),
        Some(Component::RootDir | Component::Prefix(_)) | None => Err(Invalid::Empty),
    }
}

/// The key two names share when a client that ignores case and Unicode
/// normalization, as macOS does by default, sees them as one name.
pub fn collision_key(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(bytes: &[u8]) -> &OsStr {
        OsStr::from_bytes(bytes)
    }

    #[test]
    fn check_refuses_every_invalid_name() {
        let long = vec![b'a'; NAME_MAX + 1];
        for (name, reason) in [
            (&b""[..], Invalid::Empty),
            (b".", Invalid::Dot),
            (b"..", Invalid::DotDot),
            (b"a/b", Invalid::Slash),
            (b"/", Invalid::Slash),
            (b"a\0b", Invalid::Nul),
            (&long, Invalid::TooLong),
            (b"caf\xe9", Invalid::NotUtf8),
            (b"\xff", Invalid::NotUtf8),
        ] {
            assert_eq!(check(os(name)), Err(reason), "{name:?}");
        }
    }

    #[test]
    fn check_accepts_names_linux_stores() {
        let longest = "é".repeat(NAME_MAX / 2) + "a";
        assert_eq!(longest.len(), NAME_MAX);
        for name in [
            "a",
            "...",
            ".hidden",
            "a.",
            " spaced ",
            "CON",
            "with:colon",
            "back\\slash",
            "e\u{301}", // NFD: reported, not refused
            "Readme",
            longest.as_str(),
        ] {
            assert_eq!(check(OsStr::new(name)), Ok(name));
        }
    }

    #[test]
    fn check_last_refuses_paths_that_name_nothing_new() {
        assert_eq!(check_last(Path::new("dir/file")), Ok("file"));
        assert_eq!(check_last(Path::new("dir/..")), Err(Invalid::DotDot));
        assert_eq!(check_last(Path::new(".")), Err(Invalid::Dot));
        assert_eq!(check_last(Path::new("/")), Err(Invalid::Empty));
        assert_eq!(check_last(Path::new("")), Err(Invalid::Empty));
        assert_eq!(
            check_last(Path::new(OsStr::from_bytes(b"dir/\xff"))),
            Err(Invalid::NotUtf8)
        );
    }

    #[test]
    fn collision_key_ignores_case_and_normalization() {
        assert_eq!(collision_key("Readme"), collision_key("README"));
        assert_eq!(collision_key("caf\u{e9}"), collision_key("cafe\u{301}"));
        assert_ne!(collision_key("a"), collision_key("b"));
    }
}
