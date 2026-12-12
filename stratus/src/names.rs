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
//! - **Reported** by the adoption scan ([`scan`]) and allowed: a name not in
//!   Unicode NFC (macOS clients send NFD), and names in one directory that
//!   differ only by case or normalization, which collide on a macOS client.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::is_nfc;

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

/// A name the adoption scan reports. Paths are relative to the scanned root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A name the policy would refuse to create. Only [`Invalid::NotUtf8`]
    /// can exist on a Linux filesystem; such an entry is never served.
    Invalid { path: PathBuf, reason: Invalid },
    /// A UTF-8 name that is not in Unicode NFC.
    NotNfc { path: PathBuf },
    /// Names in one directory that a case- and normalization-insensitive
    /// client sees as one, in byte order.
    Collision { paths: Vec<PathBuf> },
    /// A directory the scan could not read, so its names went unchecked.
    Unreadable { path: PathBuf, error: io::ErrorKind },
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::Invalid { path, reason } => write!(f, "{path:?}: {reason}"),
            Finding::NotNfc { path } => write!(f, "{path:?}: the name is not in Unicode NFC"),
            Finding::Collision { paths } => {
                write!(
                    f,
                    "{paths:?}: the names differ only by case or normalization"
                )
            }
            Finding::Unreadable { path, error } => {
                write!(f, "{path:?}: the directory could not be read: {error}")
            }
        }
    }
}

/// Report every name under `root` that breaks the policy, without changing
/// anything. Symlinks are reported by name but never followed.
///
/// Fails only when `root` itself cannot be read; a subdirectory that cannot
/// be read is reported as [`Finding::Unreadable`] and the scan goes on.
pub fn scan(root: &Path) -> io::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let mut pending = vec![PathBuf::new()];
    let mut first = true;
    while let Some(relative) = pending.pop() {
        let names = match read_names(&root.join(&relative)) {
            Ok(names) => names,
            Err(e) if first => return Err(e),
            Err(e) => {
                findings.push(Finding::Unreadable {
                    path: relative,
                    error: e.kind(),
                });
                continue;
            }
        };
        first = false;
        let mut keys: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for (name, is_dir) in names {
            let path = relative.join(&name);
            match check(&name) {
                Ok(text) => {
                    if !is_nfc(text) {
                        findings.push(Finding::NotNfc { path: path.clone() });
                    }
                    keys.entry(collision_key(text))
                        .or_default()
                        .push(path.clone());
                }
                Err(reason) => findings.push(Finding::Invalid {
                    path: path.clone(),
                    reason,
                }),
            }
            if is_dir {
                pending.push(path);
            }
        }
        findings.extend(
            keys.into_values()
                .filter(|paths| paths.len() > 1)
                .map(|paths| Finding::Collision { paths }),
        );
    }
    Ok(findings)
}

/// The names in `dir` in byte order, each with whether it is a directory
/// (not a symlink to one).
fn read_names(dir: &Path) -> io::Result<Vec<(OsString, bool)>> {
    let mut names = std::fs::read_dir(dir)?
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name(), entry.file_type()?.is_dir()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    names.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(names)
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

    /// The adoption scan reports every violating name in a fixture tree,
    /// including in subdirectories, and nothing else.
    #[test]
    fn scan_reports_every_violating_name_in_a_fixture_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let touch = |path: &Path| std::fs::write(root.join(path), b"x").unwrap();
        let non_utf8 = Path::new(OsStr::from_bytes(b"caf\xe9.txt"));
        let non_utf8_dir = Path::new(OsStr::from_bytes(b"\xffdir"));

        // Names that pass.
        touch(Path::new("plain.txt"));
        touch(Path::new("caf\u{e9}.txt"));
        std::fs::create_dir(root.join("sub")).unwrap();
        touch(Path::new("sub/ok.txt"));
        // Violations at the root.
        touch(non_utf8);
        touch(Path::new("cafe\u{301}.txt")); // NFD, collides with the NFC name
        touch(Path::new("Readme"));
        touch(Path::new("README"));
        // Violations nested, including under a non-UTF-8 directory.
        touch(Path::new("sub/Notes"));
        touch(Path::new("sub/notes"));
        touch(Path::new("sub/n\u{303}.txt")); // NFD
        std::fs::create_dir(root.join(non_utf8_dir)).unwrap();
        touch(&non_utf8_dir.join("Inner"));
        touch(&non_utf8_dir.join("inner"));
        // A symlink to a directory is not followed.
        std::os::unix::fs::symlink(root.join("sub"), root.join("link")).unwrap();

        let mut findings = scan(root).unwrap();
        findings.sort_by_key(|f| format!("{f:?}"));
        let mut expected = vec![
            Finding::Invalid {
                path: non_utf8.to_path_buf(),
                reason: Invalid::NotUtf8,
            },
            Finding::Invalid {
                path: non_utf8_dir.to_path_buf(),
                reason: Invalid::NotUtf8,
            },
            Finding::NotNfc {
                path: PathBuf::from("cafe\u{301}.txt"),
            },
            Finding::NotNfc {
                path: PathBuf::from("sub/n\u{303}.txt"),
            },
            Finding::Collision {
                paths: vec!["README".into(), "Readme".into()],
            },
            Finding::Collision {
                paths: vec!["cafe\u{301}.txt".into(), "caf\u{e9}.txt".into()],
            },
            Finding::Collision {
                paths: vec!["sub/Notes".into(), "sub/notes".into()],
            },
            Finding::Collision {
                paths: vec![non_utf8_dir.join("Inner"), non_utf8_dir.join("inner")],
            },
        ];
        expected.sort_by_key(|f| format!("{f:?}"));
        assert_eq!(findings, expected);
    }

    #[test]
    fn scan_fails_only_on_an_unreadable_root() {
        let dir = tempfile::tempdir().unwrap();
        assert!(scan(&dir.path().join("missing")).is_err());
        assert_eq!(scan(dir.path()).unwrap(), vec![]);
    }
}
