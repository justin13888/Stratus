//! Shared property-test inputs for path parsing and resolution.
//!
//! The strategies here generate request paths built from adversarial
//! segments: dot segments, encoded separators, NUL bytes, over-long names,
//! Unicode normalization and case variants, and the names of a fixture tree
//! that holds symlinks escaping the share. The property suites live next to
//! the code they exercise (`shares::tests`, `vfs::local_fs::tests`).
//!
//! Extending for the name policy (#10): add any new rejected or reported
//! name class to [`ADVERSARIAL_SEGMENTS`], and assert the policy's verdict in
//! the suites. Every suite already asserts the invariants that hold under any
//! policy: nothing outside the share is read, written, or deleted.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use proptest::prelude::*;

/// Contents of the one file outside the share. A response body holding it
/// means the share leaked.
pub const OUTSIDE_CONTENT: &str = "OUTSIDE-SECRET-CONTENT";
/// Name of the one file outside the share. A successful response body naming
/// it means a directory outside the share was listed.
pub const OUTSIDE_NAME: &str = "outside-secret.txt";

/// Names present in the fixture tree built by [`Fixture::new`].
const FIXTURE_SEGMENTS: &[&str] = &[
    "inside.txt",
    "sub",
    "nested.txt",
    "escape",
    "escape_file",
    "dangling",
    "inner_link",
    "up",
    "share",
    "outside",
    OUTSIDE_NAME,
    "new.txt",
];

/// Segments that probe parsing rather than the fixture.
const ADVERSARIAL_SEGMENTS: &[&str] = &[
    ".",
    "..",
    "",
    "...",
    ". .",
    " ",
    // Already-decoded text that looks encoded: must stay a literal name.
    "%2F",
    "%2f",
    "%2e%2e",
    "..%2F",
    "%00",
    // Backslash is a name byte on Unix, not a separator.
    "..\\..",
    "a\\b",
    // NUL in and as a name.
    "\0",
    "a\0b",
    // Unicode: NFC and NFD forms of the same name, and a case variant.
    "\u{e9}",
    "e\u{301}",
    "INSIDE.TXT",
];

/// One path segment, as the handler sees it after percent-decoding.
pub fn segment() -> impl Strategy<Value = String> {
    let short = proptest::collection::vec(
        prop::sample::select(vec!['a', 'b', '.', '%', '2', 'F', 'e', '-', '\0']),
        1..6,
    )
    .prop_map(|chars| chars.into_iter().collect::<String>());
    prop_oneof![
        // Fixture names dominate so most paths resolve to something real.
        8 => prop::sample::select(FIXTURE_SEGMENTS).prop_map(str::to_string),
        4 => prop::sample::select(ADVERSARIAL_SEGMENTS).prop_map(str::to_string),
        2 => short,
        // NAME_MAX on Linux is 255 bytes: one at the limit, one over it.
        1 => prop::sample::select(vec![255usize, 256, 300]).prop_map(|n| "x".repeat(n)),
    ]
}

/// A sequence of segments forming a share-relative path.
///
/// Short paths are weighted up: every component of a path must exist for
/// it to resolve, so long random paths mostly stop at "not found".
pub fn segments() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        3 => proptest::collection::vec(segment(), 1..3),
        1 => proptest::collection::vec(segment(), 3..7),
    ]
}

/// How a path is spelled in a request URI.
#[derive(Debug, Clone)]
pub struct UriSpelling {
    /// One entry per separator: `/` literally, or `%2F` / `%2f`.
    pub separators: Vec<&'static str>,
    /// Whether to spell `.` as `%2e` (true) or literally (false).
    pub encode_dots: bool,
    /// Whether the path starts with an extra separator (an absolute path).
    pub leading_separator: bool,
}

pub fn uri_spelling() -> impl Strategy<Value = UriSpelling> {
    (
        proptest::collection::vec(prop::sample::select(vec!["/", "/", "%2F", "%2f"]), 7),
        any::<bool>(),
        prop::bool::weighted(0.1),
    )
        .prop_map(|(separators, encode_dots, leading_separator)| UriSpelling {
            separators,
            encode_dots,
            leading_separator,
        })
}

/// Percent-encode `segments` into a URI path suffix that axum decodes back to
/// `segments` joined by `/` (with a leading `/` when `leading_separator`).
pub fn encode_uri_path(segments: &[String], spelling: &UriSpelling) -> String {
    let mut out = String::new();
    if spelling.leading_separator {
        out.push_str("%2F");
    }
    for (i, seg) in segments.iter().enumerate() {
        if i > 0 {
            out.push_str(spelling.separators[(i - 1) % spelling.separators.len()]);
        }
        for byte in seg.bytes() {
            match byte {
                b'.' if spelling.encode_dots => out.push_str("%2e"),
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char)
                }
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
    }
    out
}

/// The decoded path the handler receives for `segments`.
pub fn decoded_path(segments: &[String], spelling: &UriSpelling) -> String {
    let joined = segments.join("/");
    if spelling.leading_separator {
        format!("/{joined}")
    } else {
        joined
    }
}

/// A share directory beside an outside directory, with symlinks from the
/// share escaping to the outside.
///
/// ```text
/// root/
///   share/
///     inside.txt
///     sub/nested.txt
///     escape      -> root/outside             (directory symlink, escapes)
///     escape_file -> root/outside/outside-secret.txt (file symlink, escapes)
///     dangling    -> root/outside/new.txt      (dangling, escapes)
///     inner_link  -> root/share/sub            (stays inside)
///     up          -> root                      (parent of the share)
///   outside/
///     outside-secret.txt
///   cache/         (directory-listing cache)
/// ```
pub struct Fixture {
    _root: tempfile::TempDir,
    pub root: PathBuf,
    pub share: PathBuf,
    pub outside: PathBuf,
    pub cache: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let share = root.join("share");
        let outside = root.join("outside");
        let cache = root.join("cache");
        std::fs::create_dir_all(share.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(share.join("inside.txt"), "inside").unwrap();
        std::fs::write(share.join("sub/nested.txt"), "nested").unwrap();
        std::fs::write(outside.join(OUTSIDE_NAME), OUTSIDE_CONTENT).unwrap();
        std::os::unix::fs::symlink(&outside, share.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.join(OUTSIDE_NAME), share.join("escape_file")).unwrap();
        std::os::unix::fs::symlink(outside.join("new.txt"), share.join("dangling")).unwrap();
        std::os::unix::fs::symlink(share.join("sub"), share.join("inner_link")).unwrap();
        std::os::unix::fs::symlink(&root, share.join("up")).unwrap();
        Self {
            _root: tmp,
            root,
            share,
            outside,
            cache,
        }
    }

    /// Names directly under the fixture root.
    pub fn root_entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

/// What a tree holds, without following symlinks: each path maps to its
/// file contents, its symlink target, or a directory marker.
pub fn snapshot(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    snapshot_into(dir, dir, &mut out);
    out
}

fn snapshot_into(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        let rel = path.strip_prefix(base).unwrap().to_path_buf();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_symlink() {
            let target = std::fs::read_link(&path).unwrap();
            out.insert(rel, format!("link:{}", target.display()));
        } else if meta.is_dir() {
            out.insert(rel, "dir".to_string());
            snapshot_into(base, &path, out);
        } else {
            let bytes = std::fs::read(&path).unwrap();
            out.insert(rel, format!("file:{}", String::from_utf8_lossy(&bytes)));
        }
    }
}
