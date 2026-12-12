//! What an adoption or reconcile scan finds on a volume, and how each finding
//! is dealt with.

use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::names::Invalid;

/// What is done about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Stratus fixes it in place: an owner or a mode.
    Fix,
    /// Stratus will not fix it, since doing so would delete, move or rewrite
    /// data: the operator must. Adoption changes nothing while one remains.
    Refuse,
    /// Nothing to do about it itself, and reported so the operator knows: a
    /// name a macOS client may mishandle, or a directory that could be read
    /// only once its own fix was applied.
    Notice,
}

impl fmt::Display for Disposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Disposition::Fix => "fix",
            Disposition::Refuse => "refused",
            Disposition::Notice => "notice",
        })
    }
}

/// One deviation from the shape Stratus keeps a volume in. Paths are relative
/// to the volume's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The entry is not owned by the service's user and group.
    Owner {
        path: PathBuf,
        found: (u32, u32),
        want: (u32, u32),
    },
    /// The entry's permission bits are not the ones Stratus keeps.
    Mode {
        path: PathBuf,
        found: u32,
        want: u32,
    },
    /// A symlink. Stratus never follows one.
    Symlink { path: PathBuf },
    /// A file with more than one name: a write through one would change the
    /// other, which may be outside any share.
    HardLink { path: PathBuf, links: u64 },
    /// A FIFO, socket or device node.
    Special { path: PathBuf, what: &'static str },
    /// A name the name policy refuses; only a non-UTF-8 name can exist on
    /// disk. Such an entry is never served.
    BadName { path: PathBuf, reason: Invalid },
    /// A directory the scan could not read, so nothing in it was checked.
    Unreadable { path: PathBuf, error: io::ErrorKind },
    /// A directory the scan could not read until its own owner or mode fix,
    /// reported just before, is applied. What is inside it is scanned once
    /// that fix is applied, and reported after this.
    ReadableOnceFixed { path: PathBuf },
    /// The volume's reserved server-state folder exists but is not a
    /// directory.
    ReservedNotDirectory { path: PathBuf },
    /// A UTF-8 name that is not in Unicode NFC.
    NotNfc { path: PathBuf },
    /// Names in one directory that a case- and normalization-insensitive
    /// client sees as one, in byte order.
    Collision { paths: Vec<PathBuf> },
}

impl Finding {
    /// What is done about this finding.
    pub fn disposition(&self) -> Disposition {
        match self {
            Finding::Owner { .. } | Finding::Mode { .. } => Disposition::Fix,
            Finding::Symlink { .. }
            | Finding::HardLink { .. }
            | Finding::Special { .. }
            | Finding::BadName { .. }
            | Finding::Unreadable { .. }
            | Finding::ReservedNotDirectory { .. } => Disposition::Refuse,
            Finding::NotNfc { .. }
            | Finding::Collision { .. }
            | Finding::ReadableOnceFixed { .. } => Disposition::Notice,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::Owner { path, found, want } => write!(
                f,
                "{path:?}: owned by {}:{}, not {}:{}",
                found.0, found.1, want.0, want.1
            ),
            Finding::Mode { path, found, want } => {
                write!(f, "{path:?}: mode {found:04o}, not {want:04o}")
            }
            Finding::Symlink { path } => write!(f, "{path:?}: a symlink"),
            Finding::HardLink { path, links } => {
                write!(f, "{path:?}: a hard link ({links} names for one file)")
            }
            Finding::Special { path, what } => write!(f, "{path:?}: a {what}"),
            Finding::BadName { path, reason } => write!(f, "{path:?}: {reason}"),
            Finding::Unreadable { path, error } => {
                write!(f, "{path:?}: the directory could not be read: {error}")
            }
            Finding::ReadableOnceFixed { path } => write!(
                f,
                "{path:?}: the directory can be read only once fixed; its contents are scanned then"
            ),
            Finding::ReservedNotDirectory { path } => write!(
                f,
                "{path:?}: reserved for server state, but not a directory"
            ),
            Finding::NotNfc { path } => write!(f, "{path:?}: the name is not in Unicode NFC"),
            Finding::Collision { paths } => write!(
                f,
                "{paths:?}: the names differ only by case or normalization"
            ),
        }
    }
}

/// Everything one scan of a volume found, in the order it found them: an
/// entry's own findings come before those of anything inside it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    /// How many findings have `disposition`.
    pub fn count(&self, disposition: Disposition) -> usize {
        self.findings
            .iter()
            .filter(|f| f.disposition() == disposition)
            .count()
    }

    /// Whether any finding is refused.
    pub fn has_refused(&self) -> bool {
        self.count(Disposition::Refuse) > 0
    }

    /// Whether the volume is in shape: nothing to fix and nothing refused.
    /// Notices do not count.
    pub fn is_clean(&self) -> bool {
        self.findings
            .iter()
            .all(|f| f.disposition() == Disposition::Notice)
    }
}

impl fmt::Display for Report {
    /// One line per finding, then a summary line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for finding in &self.findings {
            writeln!(f, "{}: {finding}", finding.disposition())?;
        }
        write!(
            f,
            "{} to fix, {} refused, {} notice(s)",
            self.count(Disposition::Fix),
            self.count(Disposition::Refuse),
            self.count(Disposition::Notice)
        )
    }
}

/// Whether any of `findings` is a [`Finding::ReadableOnceFixed`].
pub(super) fn has_readable_once_fixed(findings: &[Finding]) -> bool {
    findings
        .iter()
        .any(|f| matches!(f, Finding::ReadableOnceFixed { .. }))
}

/// The directories in `findings` that could be read only once fixed, in
/// the order found.
pub(super) fn readable_once_fixed(findings: &[Finding]) -> Vec<PathBuf> {
    findings
        .iter()
        .filter_map(|f| match f {
            Finding::ReadableOnceFixed { path } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

/// A fix that could not be applied.
#[derive(Debug)]
pub struct FixFailure {
    /// The entry, relative to the volume's root.
    pub path: PathBuf,
    pub error: io::Error,
}

impl fmt::Display for FixFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: could not be fixed: {}", self.path, self.error)
    }
}
