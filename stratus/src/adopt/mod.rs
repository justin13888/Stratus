//! Volume adoption: Stratus takes over an existing directory tree in place
//! and from then on keeps it in one shape.
//!
//! Every entry inside the volume (not the volume's root, which is the
//! operator's mount point) must be a directory or a regular file with one
//! name, owned by the service's user and group, with mode [`DIR_MODE`] or
//! [`FILE_MODE`], under a name the name policy accepts. Adoption scans the
//! volume and reports every deviation, then fixes what it can: owners and
//! modes. It never deletes, moves or renames anything, so symlinks, hard
//! links, special files, non-UTF-8 names and unreadable directories are
//! refused: while one remains adoption changes nothing, and the operator must
//! resolve it. A directory the service owns but cannot read is not refused
//! when its own mode fix makes it readable: adoption fixes it and scans
//! inside it. Names that are not NFC or that collide by case are allowed and
//! reported on every scan.
//!
//! A volume is adopted once its reserved folder, [`RESERVED_FOLDER`], exists.
//! Adoption creates it last, once everything else is fixed. Nothing inside it
//! is scanned: it holds server state, not shared data, and no share can reach
//! it.
//!
//! The scan assumes nothing else writes the volume while it runs: Stratus is
//! its only writer, and a fix acts on the path the scan saw.

pub mod reconcile;
pub mod report;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, Metadata, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use unicode_normalization::is_nfc;

use crate::config::{RESERVED_FOLDER, VolumeConfig};
use crate::names;
use report::{Finding, FixFailure, Report};

/// The mode of every regular file in an adopted volume.
pub const FILE_MODE: u32 = 0o640;

/// The mode of every directory in an adopted volume.
pub const DIR_MODE: u32 = 0o750;

/// Who owns every entry in an adopted volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    /// The user and group this process runs as.
    pub fn service() -> Self {
        Self {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }
}

/// Whether the volume at `root` has been adopted: its reserved folder is a
/// directory.
pub fn is_adopted(root: &Path) -> bool {
    fs::symlink_metadata(root.join(RESERVED_FOLDER)).is_ok_and(|m| m.file_type().is_dir())
}

/// Report every deviation inside the volume at `root`, changing nothing.
///
/// Fails only when `root` itself cannot be read. A directory inside it that
/// cannot be read is reported and the scan goes on: as
/// [`Finding::ReadableOnceFixed`] where its own owner or mode fix is pending
/// (its contents are scanned once that fix is applied, see
/// [`scan_opened`]), and otherwise as [`Finding::Unreadable`].
pub fn scan(root: &Path, owner: Owner) -> io::Result<Report> {
    let entries = read_entries(root)?;
    let mut findings = Vec::new();
    let directories = check_directory(&mut findings, Path::new(""), entries, owner, true);
    walk(root, owner, directories, &mut findings);
    Ok(Report { findings })
}

/// Scan inside each directory a previous scan reported as
/// [`Finding::ReadableOnceFixed`] in `findings`, once its fix has been
/// applied, and report what is found there. A directory still unreadable is
/// reported as [`Finding::Unreadable`]: its fix did not make it readable.
pub fn scan_opened(root: &Path, owner: Owner, findings: &[Finding]) -> Report {
    let mut found = Vec::new();
    walk(
        root,
        owner,
        report::readable_once_fixed(findings),
        &mut found,
    );
    Report { findings: found }
}

/// Scan every directory in `pending`, and every directory inside them,
/// appending what is found to `findings`.
fn walk(root: &Path, owner: Owner, pending: Vec<PathBuf>, findings: &mut Vec<Finding>) {
    // Popped last-in first-out: pushed in reverse so directories are walked
    // in byte order.
    let mut pending: Vec<PathBuf> = pending.into_iter().rev().collect();
    while let Some(relative) = pending.pop() {
        match read_entries(&root.join(&relative)) {
            Ok(entries) => {
                let directories = check_directory(findings, &relative, entries, owner, false);
                pending.extend(directories.into_iter().rev());
            }
            // Only the service's own owner or mode fix can grant it access:
            // with either pending, the directory is read once it is applied.
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    && findings.iter().any(|f| {
                        matches!(f, Finding::Owner { path, .. } | Finding::Mode { path, .. }
                            if *path == relative)
                    }) =>
            {
                findings.push(Finding::ReadableOnceFixed { path: relative });
            }
            Err(e) => findings.push(Finding::Unreadable {
                path: relative,
                error: e.kind(),
            }),
        }
    }
}

/// Check the `entries` of the directory at `relative`, appending what is
/// found to `findings`, and return the directories among them to walk.
fn check_directory(
    findings: &mut Vec<Finding>,
    relative: &Path,
    entries: Vec<(OsString, Metadata)>,
    owner: Owner,
    at_root: bool,
) -> Vec<PathBuf> {
    let mut keys: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let mut directories = Vec::new();
    for (name, meta) in entries {
        let path = relative.join(&name);
        if at_root && name == RESERVED_FOLDER {
            if meta.file_type().is_dir() {
                check_owner_and_mode(findings, &path, &meta, owner, DIR_MODE);
            } else {
                findings.push(Finding::ReservedNotDirectory { path });
            }
            continue;
        }

        match names::check(&name) {
            Ok(text) => {
                if !is_nfc(text) {
                    findings.push(Finding::NotNfc { path: path.clone() });
                }
                keys.entry(names::collision_key(text))
                    .or_default()
                    .push(path.clone());
            }
            Err(reason) => findings.push(Finding::BadName {
                path: path.clone(),
                reason,
            }),
        }

        let kind = meta.file_type();
        if kind.is_symlink() {
            findings.push(Finding::Symlink { path });
        } else if kind.is_dir() {
            check_owner_and_mode(findings, &path, &meta, owner, DIR_MODE);
            directories.push(path);
        } else if kind.is_file() {
            if meta.nlink() > 1 {
                findings.push(Finding::HardLink {
                    path,
                    links: meta.nlink(),
                });
            } else {
                check_owner_and_mode(findings, &path, &meta, owner, FILE_MODE);
            }
        } else {
            let what = if kind.is_fifo() {
                "FIFO"
            } else if kind.is_socket() {
                "socket"
            } else if kind.is_block_device() {
                "block device"
            } else if kind.is_char_device() {
                "character device"
            } else {
                "special file"
            };
            findings.push(Finding::Special { path, what });
        }
    }
    findings.extend(
        keys.into_values()
            .filter(|paths| paths.len() > 1)
            .map(|paths| Finding::Collision { paths }),
    );
    directories
}

/// Report the owner and mode of the entry at `path` where they differ from
/// what Stratus keeps.
fn check_owner_and_mode(
    findings: &mut Vec<Finding>,
    path: &Path,
    meta: &Metadata,
    owner: Owner,
    mode: u32,
) {
    if (meta.uid(), meta.gid()) != (owner.uid, owner.gid) {
        findings.push(Finding::Owner {
            path: path.to_path_buf(),
            found: (meta.uid(), meta.gid()),
            want: (owner.uid, owner.gid),
        });
    }
    let found = meta.mode() & 0o7777;
    if found != mode {
        findings.push(Finding::Mode {
            path: path.to_path_buf(),
            found,
            want: mode,
        });
    }
}

/// The entries of `dir` in byte order, each with its own metadata (a
/// symlink's, not its target's).
fn read_entries(dir: &Path) -> io::Result<Vec<(OsString, Metadata)>> {
    let mut entries = fs::read_dir(dir)?
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name(), entry.metadata()?))
        })
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(entries)
}

/// Apply every fix in `report` to the volume at `root`, in the report's
/// order, so a directory is fixed before anything inside it. Returns the
/// fixes that failed; the rest were applied.
pub fn fix(root: &Path, report: &Report) -> Vec<FixFailure> {
    fix_findings(root, &report.findings)
}

/// [`fix`] over a slice of findings.
fn fix_findings(root: &Path, findings: &[Finding]) -> Vec<FixFailure> {
    let mut failures = Vec::new();
    for finding in findings {
        let (path, applied) = match finding {
            // The owner first: changing it may clear set-id bits, which the
            // mode is then set over.
            Finding::Owner { path, want, .. } => (
                path,
                std::os::unix::fs::lchown(root.join(path), Some(want.0), Some(want.1)),
            ),
            // The scan saw a directory or regular file here, never a symlink,
            // so following one is not a concern.
            Finding::Mode { path, want, .. } => (
                path,
                fs::set_permissions(root.join(path), Permissions::from_mode(*want)),
            ),
            _ => continue,
        };
        if let Err(error) = applied {
            failures.push(FixFailure {
                path: path.clone(),
                error,
            });
        }
    }
    failures
}

/// Scan the volume at `root` and fix it: apply every owner and mode fix,
/// then scan inside each directory that could be read only once fixed, and
/// fix what is found there, until no such directory remains. Returns
/// everything found, in the order found, and the fixes that failed.
///
/// Fails only when `root` itself cannot be read.
pub fn scan_and_fix(root: &Path, owner: Owner) -> io::Result<(Report, Vec<FixFailure>)> {
    let mut report = scan(root, owner)?;
    let mut failures = fix(root, &report);
    let mut start = 0;
    while report::has_readable_once_fixed(&report.findings[start..]) {
        let inner = scan_opened(root, owner, &report.findings[start..]);
        failures.extend(fix(root, &inner));
        start = report.findings.len();
        report.findings.extend(inner.findings);
    }
    Ok((report, failures))
}

/// Open the directories in `report` that could be read only once fixed:
/// apply their own owner and mode fixes, scan inside them, and repeat for
/// any found there, appending what is found to `report`. Stops at the first
/// refused finding. Returns the fixes applied, in order, so they can be
/// undone.
fn open_readable_once_fixed(root: &Path, owner: Owner, report: &mut Report) -> Vec<Finding> {
    let mut applied = Vec::new();
    let mut start = 0;
    while !report.has_refused() && report::has_readable_once_fixed(&report.findings[start..]) {
        let round = &report.findings[start..];
        let opened = report::readable_once_fixed(round);
        let fixes: Vec<Finding> = round
            .iter()
            .filter(|f| {
                matches!(f, Finding::Owner { path, .. } | Finding::Mode { path, .. }
                    if opened.contains(path))
            })
            .cloned()
            .collect();
        // A fix that fails leaves its directory unreadable, which the scan
        // inside it reports as refused.
        fix_findings(root, &fixes);
        applied.extend(fixes);
        let inner = scan_opened(root, owner, round);
        start = report.findings.len();
        report.findings.extend(inner.findings);
    }
    applied
}

/// Put back the owners and modes `applied` changed, the last-opened
/// directory first, each one's owner before its mode as [`fix`] does.
/// Returns what could not be put back.
fn undo(root: &Path, applied: &[Finding]) -> Vec<FixFailure> {
    let mut paths: Vec<&PathBuf> = Vec::new();
    for finding in applied {
        if let Finding::Owner { path, .. } | Finding::Mode { path, .. } = finding
            && !paths.contains(&path)
        {
            paths.push(path);
        }
    }
    let mut failures = Vec::new();
    for path in paths.into_iter().rev() {
        for finding in applied {
            let restored = match finding {
                Finding::Owner { path: p, found, .. } if p == path => {
                    std::os::unix::fs::lchown(root.join(path), Some(found.0), Some(found.1))
                }
                _ => continue,
            };
            if let Err(error) = restored {
                failures.push(FixFailure {
                    path: path.clone(),
                    error,
                });
            }
        }
        for finding in applied {
            let restored = match finding {
                Finding::Mode { path: p, found, .. } if p == path => {
                    fs::set_permissions(root.join(path), Permissions::from_mode(*found))
                }
                _ => continue,
            };
            if let Err(error) = restored {
                failures.push(FixFailure {
                    path: path.clone(),
                    error,
                });
            }
        }
    }
    failures
}

/// Create the volume's reserved folder with [`DIR_MODE`], which marks it
/// adopted. An existing one is left as it is.
fn create_reserved(root: &Path) -> io::Result<()> {
    let path = root.join(RESERVED_FOLDER);
    match fs::DirBuilder::new().mode(DIR_MODE).create(&path) {
        Ok(()) => fs::set_permissions(&path, Permissions::from_mode(DIR_MODE)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// What adopting a volume did.
#[derive(Debug)]
pub enum Adopted {
    /// A dry run: nothing was changed.
    DryRun,
    /// Something was refused, so nothing was changed: the owners and modes
    /// of directories opened to scan inside them were put back, except
    /// those in `failures`.
    Refused { failures: Vec<FixFailure> },
    /// Every fix was attempted. The volume is adopted unless one failed.
    Fixed { failures: Vec<FixFailure> },
}

/// Adopt the volume at `root`: scan it, then, unless `dry_run`, fix every
/// owner and mode and mark it adopted. Nothing is changed while any finding
/// is refused, and the volume is not marked adopted while a fix failed.
///
/// A directory that can be read only once its own owner or mode is fixed is
/// fixed first and scanned inside, before anything else is changed; if
/// anything is refused, its owner and mode are put back. A dry run cannot
/// see inside one, and reports it as [`Finding::ReadableOnceFixed`].
///
/// Adopting an adopted volume scans it again and fixes what drifted.
pub fn adopt(root: &Path, owner: Owner, dry_run: bool) -> io::Result<(Report, Adopted)> {
    let mut report = scan(root, owner)?;
    if dry_run {
        return Ok((report, Adopted::DryRun));
    }
    let opened = open_readable_once_fixed(root, owner, &mut report);
    if report.has_refused() {
        let failures = undo(root, &opened);
        return Ok((report, Adopted::Refused { failures }));
    }
    let mut failures = fix(root, &report);
    if failures.is_empty()
        && let Err(error) = create_reserved(root)
    {
        failures.push(FixFailure {
            path: PathBuf::from(RESERVED_FOLDER),
            error,
        });
    }
    Ok((report, Adopted::Fixed { failures }))
}

/// `stratus adopt [--dry-run]`: adopt every configured volume, printing each
/// one's report. Returns whether every volume is adopted with nothing
/// refused, or, for a dry run, whether adoption would refuse nothing.
pub fn run(volumes: &BTreeMap<String, VolumeConfig>, dry_run: bool) -> bool {
    let owner = Owner::service();
    let mut ok = true;
    for (name, volume) in volumes {
        let prefix = format!("volume '{name}'");
        let was_adopted = is_adopted(&volume.path);
        let (report, adopted) = match adopt(&volume.path, owner, dry_run) {
            Ok(result) => result,
            Err(e) => {
                println!("{prefix}: could not read {:?}: {e}", volume.path);
                ok = false;
                continue;
            }
        };
        for line in report.to_string().lines() {
            println!("{prefix}: {line}");
        }
        match adopted {
            Adopted::DryRun => {
                ok &= !report.has_refused();
                let would = if report.is_clean() {
                    "adoption would change nothing"
                } else if report.has_refused() {
                    "adoption would be refused"
                } else {
                    "adoption would fix the above"
                };
                println!("{prefix}: dry run, nothing changed: {would}");
            }
            Adopted::Refused { failures } => {
                ok = false;
                for failure in &failures {
                    println!(
                        "{prefix}: {:?}: its owner or mode could not be put back: {}",
                        failure.path, failure.error
                    );
                }
                println!(
                    "{prefix}: refused, nothing changed: remove or replace the refused entries and run again"
                );
            }
            Adopted::Fixed { failures } if failures.is_empty() => {
                if was_adopted {
                    println!("{prefix}: adopted (it already was)");
                } else {
                    println!("{prefix}: adopted");
                }
            }
            Adopted::Fixed { failures } => {
                ok = false;
                for failure in &failures {
                    println!("{prefix}: {failure}");
                }
                println!("{prefix}: not adopted: {} fix(es) failed", failures.len());
            }
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::ffi::OsStr;

    use report::Disposition;

    /// A volume in a temporary directory.
    struct Volume {
        dir: tempfile::TempDir,
    }

    impl Volume {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        fn path(&self, relative: impl AsRef<Path>) -> PathBuf {
            self.root().join(relative)
        }

        fn file(&self, relative: impl AsRef<Path>, mode: u32) {
            let path = self.path(relative);
            fs::write(&path, b"x").unwrap();
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }

        fn dir(&self, relative: impl AsRef<Path>, mode: u32) {
            let path = self.path(relative);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        }

        fn mode(&self, relative: impl AsRef<Path>) -> u32 {
            fs::symlink_metadata(self.path(relative)).unwrap().mode() & 0o7777
        }
    }

    fn sorted(mut findings: Vec<Finding>) -> Vec<Finding> {
        findings.sort_by_key(|f| format!("{f:?}"));
        findings
    }

    fn mode(path: &str, found: u32, want: u32) -> Finding {
        Finding::Mode {
            path: path.into(),
            found,
            want,
        }
    }

    #[test]
    fn scan_reports_every_mode_deviation_and_nothing_else() {
        let vol = Volume::new();
        vol.file("ok.txt", FILE_MODE);
        vol.file("open.txt", 0o644);
        vol.file("exec.sh", 0o755);
        vol.file("setuid", 0o4750);
        vol.dir("ok", DIR_MODE);
        vol.dir("wide", 0o777);
        vol.file("wide/inner.txt", 0o600);

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            sorted(report.findings.clone()),
            sorted(vec![
                mode("open.txt", 0o644, FILE_MODE),
                mode("exec.sh", 0o755, FILE_MODE),
                mode("setuid", 0o4750, FILE_MODE),
                mode("wide", 0o777, DIR_MODE),
                mode("wide/inner.txt", 0o600, FILE_MODE),
            ])
        );
        // A directory's own finding comes before those inside it.
        let position = |path: &str| {
            report
                .findings
                .iter()
                .position(|f| matches!(f, Finding::Mode { path: p, .. } if p == Path::new(path)))
                .unwrap()
        };
        assert!(position("wide") < position("wide/inner.txt"));
    }

    /// Owners are compared with the service's; another owner is a fix.
    #[test]
    fn scan_reports_every_entry_another_owner_holds() {
        let vol = Volume::new();
        vol.file("a.txt", FILE_MODE);
        vol.dir("d", DIR_MODE);
        vol.file("d/b.txt", FILE_MODE);
        let service = Owner::service();
        let other = Owner {
            uid: service.uid.wrapping_add(1),
            gid: service.gid,
        };

        let report = scan(vol.root(), other).unwrap();
        let owners: Vec<_> = report
            .findings
            .iter()
            .map(|f| match f {
                Finding::Owner { path, found, want } => {
                    assert_eq!(*found, (service.uid, service.gid));
                    assert_eq!(*want, (other.uid, other.gid));
                    path.clone()
                }
                other => panic!("unexpected finding {other:?}"),
            })
            .collect();
        assert_eq!(
            owners,
            vec![
                PathBuf::from("a.txt"),
                PathBuf::from("d"),
                PathBuf::from("d/b.txt")
            ]
        );
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.disposition() == Disposition::Fix)
        );
    }

    #[test]
    fn scan_refuses_links_special_files_and_bad_names() {
        let vol = Volume::new();
        vol.file("target.txt", FILE_MODE);
        std::os::unix::fs::symlink("target.txt", vol.path("link")).unwrap();
        vol.file("one", FILE_MODE);
        fs::hard_link(vol.path("one"), vol.path("two")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(vol.path("sock")).unwrap();
        fs::set_permissions(vol.path("sock"), Permissions::from_mode(FILE_MODE)).unwrap();
        let non_utf8 = PathBuf::from(OsStr::from_bytes(b"caf\xe9"));
        vol.file(&non_utf8, FILE_MODE);

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            sorted(report.findings.clone()),
            sorted(vec![
                Finding::Symlink {
                    path: "link".into()
                },
                Finding::HardLink {
                    path: "one".into(),
                    links: 2
                },
                Finding::HardLink {
                    path: "two".into(),
                    links: 2
                },
                Finding::Special {
                    path: "sock".into(),
                    what: "socket"
                },
                Finding::BadName {
                    path: non_utf8,
                    reason: names::Invalid::NotUtf8
                },
            ])
        );
        assert!(report.has_refused());
    }

    /// A symlink to a directory is reported and never followed.
    #[test]
    fn scan_does_not_follow_a_symlinked_directory() {
        let vol = Volume::new();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("x"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), vol.path("out")).unwrap();

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            report.findings,
            vec![Finding::Symlink { path: "out".into() }]
        );
    }

    /// NFD names and names that collide by case are reported, not refused,
    /// at every depth.
    #[test]
    fn scan_notices_names_a_macos_client_may_mishandle() {
        let vol = Volume::new();
        vol.file("caf\u{e9}.txt", FILE_MODE);
        vol.file("cafe\u{301}.txt", FILE_MODE);
        vol.dir("sub", DIR_MODE);
        vol.file("sub/Notes", FILE_MODE);
        vol.file("sub/notes", FILE_MODE);

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            sorted(report.findings.clone()),
            sorted(vec![
                Finding::NotNfc {
                    path: "cafe\u{301}.txt".into()
                },
                Finding::Collision {
                    paths: vec!["cafe\u{301}.txt".into(), "caf\u{e9}.txt".into()]
                },
                Finding::Collision {
                    paths: vec!["sub/Notes".into(), "sub/notes".into()]
                },
            ])
        );
        assert!(report.is_clean());
    }

    /// Every name finding is reported at every depth, including under a
    /// non-UTF-8 directory, which is still descended into.
    #[test]
    fn scan_reports_names_at_every_depth() {
        let vol = Volume::new();
        let non_utf8_dir = PathBuf::from(OsStr::from_bytes(b"\xffdir"));
        vol.file("Readme", FILE_MODE);
        vol.file("README", FILE_MODE);
        vol.dir("sub", DIR_MODE);
        vol.file("sub/n\u{303}.txt", FILE_MODE);
        vol.dir(&non_utf8_dir, DIR_MODE);
        vol.file(non_utf8_dir.join("Inner"), FILE_MODE);
        vol.file(non_utf8_dir.join("inner"), FILE_MODE);
        std::os::unix::fs::symlink("Readme", vol.path(non_utf8_dir.join("link"))).unwrap();

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            sorted(report.findings),
            sorted(vec![
                Finding::Collision {
                    paths: vec!["README".into(), "Readme".into()]
                },
                Finding::NotNfc {
                    path: "sub/n\u{303}.txt".into()
                },
                Finding::BadName {
                    path: non_utf8_dir.clone(),
                    reason: names::Invalid::NotUtf8
                },
                Finding::Collision {
                    paths: vec![non_utf8_dir.join("Inner"), non_utf8_dir.join("inner")]
                },
                Finding::Symlink {
                    path: non_utf8_dir.join("link")
                },
            ])
        );
    }

    /// The reserved folder's own owner and mode are checked, and nothing
    /// inside it; one that is not a directory is refused.
    #[test]
    fn scan_skips_the_reserved_folder_but_checks_its_shape() {
        let vol = Volume::new();
        vol.dir(RESERVED_FOLDER, 0o700);
        vol.file(Path::new(RESERVED_FOLDER).join("state"), 0o666);
        std::os::unix::fs::symlink("/", vol.path(".stratus/link")).unwrap();
        // Only the volume's own reserved folder is reserved.
        vol.dir("sub", DIR_MODE);
        vol.dir("sub/.stratus", DIR_MODE);
        vol.file("sub/.stratus/x", 0o666);

        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            sorted(report.findings),
            sorted(vec![
                mode(RESERVED_FOLDER, 0o700, DIR_MODE),
                mode("sub/.stratus/x", 0o666, FILE_MODE),
            ])
        );

        let vol = Volume::new();
        vol.file(RESERVED_FOLDER, FILE_MODE);
        let report = scan(vol.root(), Owner::service()).unwrap();
        assert_eq!(
            report.findings,
            vec![Finding::ReservedNotDirectory {
                path: RESERVED_FOLDER.into()
            }]
        );
        assert!(!is_adopted(vol.root()));
    }

    #[test]
    fn scan_fails_only_on_an_unreadable_root() {
        let vol = Volume::new();
        assert!(scan(&vol.path("missing"), Owner::service()).is_err());
        assert_eq!(
            scan(vol.root(), Owner::service()).unwrap(),
            Report::default()
        );
    }

    /// The volume's root is the operator's: its own mode is not checked.
    #[test]
    fn scan_leaves_the_root_alone() {
        let vol = Volume::new();
        fs::set_permissions(vol.root(), Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            scan(vol.root(), Owner::service()).unwrap(),
            Report::default()
        );
    }

    #[test]
    fn dry_run_changes_nothing() {
        let vol = Volume::new();
        vol.file("open.txt", 0o644);

        let (report, adopted) = adopt(vol.root(), Owner::service(), true).unwrap();
        assert!(matches!(adopted, Adopted::DryRun));
        assert_eq!(report.findings, vec![mode("open.txt", 0o644, FILE_MODE)]);
        assert_eq!(vol.mode("open.txt"), 0o644);
        assert!(!is_adopted(vol.root()));
    }

    #[test]
    fn a_refused_finding_changes_nothing() {
        let vol = Volume::new();
        vol.file("open.txt", 0o644);
        std::os::unix::fs::symlink("open.txt", vol.path("link")).unwrap();

        let (report, adopted) = adopt(vol.root(), Owner::service(), false).unwrap();
        assert!(matches!(adopted, Adopted::Refused { .. }));
        assert_eq!(report.count(Disposition::Fix), 1);
        assert_eq!(vol.mode("open.txt"), 0o644);
        assert!(!is_adopted(vol.root()));
    }

    /// Adoption fixes every deviation and marks the volume adopted; a second
    /// adoption finds nothing.
    #[test]
    fn adoption_fixes_everything_and_is_idempotent() {
        let vol = Volume::new();
        vol.file("open.txt", 0o644);
        vol.dir("wide", 0o777);
        vol.file("wide/exec", 0o755);
        vol.dir("wide/closed", 0o700);
        vol.file("wide/closed/x", 0o600);

        let (report, adopted) = adopt(vol.root(), Owner::service(), false).unwrap();
        assert_eq!(report.count(Disposition::Fix), 5);
        assert!(matches!(adopted, Adopted::Fixed { failures } if failures.is_empty()));
        for (path, want) in [
            ("open.txt", FILE_MODE),
            ("wide", DIR_MODE),
            ("wide/exec", FILE_MODE),
            ("wide/closed", DIR_MODE),
            ("wide/closed/x", FILE_MODE),
            (RESERVED_FOLDER, DIR_MODE),
        ] {
            assert_eq!(vol.mode(path), want, "{path}");
        }
        assert!(is_adopted(vol.root()));

        let (report, adopted) = adopt(vol.root(), Owner::service(), false).unwrap();
        assert_eq!(report, Report::default());
        assert!(matches!(adopted, Adopted::Fixed { failures } if failures.is_empty()));
    }

    /// Whether this process bypasses permission checks, so that no
    /// directory is unreadable to it.
    fn privileged() -> bool {
        rustix::process::geteuid().is_root()
    }

    /// A directory the service owns but cannot read is fixed and scanned
    /// inside, at every depth, rather than refused; a dry run reports it
    /// and changes nothing.
    #[test]
    fn a_directory_readable_only_once_fixed_is_fixed_and_scanned() {
        let vol = Volume::new();
        vol.dir("locked", DIR_MODE);
        vol.file("locked/open.txt", 0o644);
        vol.dir("locked/deeper", DIR_MODE);
        vol.file("locked/deeper/x", 0o666);
        fs::set_permissions(vol.path("locked/deeper"), Permissions::from_mode(0o300)).unwrap();
        fs::set_permissions(vol.path("locked"), Permissions::from_mode(0o600)).unwrap();

        let (report, adopted) = adopt(vol.root(), Owner::service(), true).unwrap();
        assert!(matches!(adopted, Adopted::DryRun));
        assert!(!report.has_refused(), "{report}");
        if !privileged() {
            assert_eq!(
                report.findings,
                vec![
                    mode("locked", 0o600, DIR_MODE),
                    Finding::ReadableOnceFixed {
                        path: "locked".into()
                    },
                ]
            );
        }
        assert_eq!(vol.mode("locked"), 0o600);

        let (report, adopted) = adopt(vol.root(), Owner::service(), false).unwrap();
        assert!(
            matches!(adopted, Adopted::Fixed { ref failures } if failures.is_empty()),
            "{adopted:?}\n{report}"
        );
        let fixes: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.disposition() == Disposition::Fix)
            .cloned()
            .collect();
        assert_eq!(
            fixes,
            vec![
                mode("locked", 0o600, DIR_MODE),
                mode("locked/deeper", 0o300, DIR_MODE),
                mode("locked/open.txt", 0o644, FILE_MODE),
                mode("locked/deeper/x", 0o666, FILE_MODE),
            ]
        );
        for (path, want) in [
            ("locked", DIR_MODE),
            ("locked/deeper", DIR_MODE),
            ("locked/open.txt", FILE_MODE),
            ("locked/deeper/x", FILE_MODE),
        ] {
            assert_eq!(vol.mode(path), want, "{path}");
        }
        assert!(is_adopted(vol.root()));
        assert_eq!(
            adopt(vol.root(), Owner::service(), false).unwrap().0,
            Report::default()
        );
    }

    /// Something refused inside a directory readable only once fixed is
    /// found, and the directory's mode is put back: nothing changes.
    #[test]
    fn a_refusal_inside_an_opened_directory_puts_its_mode_back() {
        let vol = Volume::new();
        vol.file("open.txt", 0o644);
        vol.dir("locked", DIR_MODE);
        vol.file("locked/x", 0o644);
        std::os::unix::fs::symlink("x", vol.path("locked/link")).unwrap();
        fs::set_permissions(vol.path("locked"), Permissions::from_mode(0o600)).unwrap();

        let (report, adopted) = adopt(vol.root(), Owner::service(), false).unwrap();
        assert!(
            matches!(adopted, Adopted::Refused { ref failures } if failures.is_empty()),
            "{adopted:?}"
        );
        assert!(report.findings.contains(&Finding::Symlink {
            path: "locked/link".into()
        }));
        assert_eq!(vol.mode("locked"), 0o600);
        assert_eq!(vol.mode("open.txt"), 0o644);
        assert!(!is_adopted(vol.root()));
        // Let the temporary directory be removed.
        fs::set_permissions(vol.path("locked"), Permissions::from_mode(DIR_MODE)).unwrap();
        assert_eq!(vol.mode("locked/x"), 0o644);
    }

    /// A directory still unreadable once its fix is applied is refused.
    #[test]
    fn a_directory_its_fix_does_not_open_is_refused() {
        if privileged() {
            return;
        }
        let vol = Volume::new();
        vol.dir("locked", 0o300);
        let opened = vec![Finding::ReadableOnceFixed {
            path: "locked".into(),
        }];
        assert_eq!(
            scan_opened(vol.root(), Owner::service(), &opened).findings,
            vec![Finding::Unreadable {
                path: "locked".into(),
                error: io::ErrorKind::PermissionDenied
            }]
        );
        fs::set_permissions(vol.path("locked"), Permissions::from_mode(DIR_MODE)).unwrap();
    }

    /// A fix that fails is reported, and the others are still applied.
    #[test]
    fn a_failed_fix_is_reported() {
        let vol = Volume::new();
        vol.file("a.txt", 0o644);
        let report = Report {
            findings: vec![
                mode("missing.txt", 0o644, FILE_MODE),
                mode("a.txt", 0o644, FILE_MODE),
            ],
        };
        let failures = fix(vol.root(), &report);
        assert_eq!(vol.mode("a.txt"), FILE_MODE);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].path, Path::new("missing.txt"));
        assert_eq!(failures[0].error.kind(), io::ErrorKind::NotFound);
    }
}
