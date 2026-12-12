//! The reconcile scan: checks an adopted volume is still in shape, at every
//! startup and on demand with `stratus reconcile`.
//!
//! Stratus is an adopted volume's only writer, so anything the scan finds,
//! other than a notice, is drift: something changed the volume behind
//! Stratus's back. Drift is reported as an error, never silently accepted.
//! Owners and modes are repaired; what adoption would refuse is left for the
//! operator, since repairing it would delete or rewrite data.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::thread::JoinHandle;

use thiserror::Error;
use tracing::{error, info, warn};

use super::report::{Disposition, FixFailure, Report};
use super::{Owner, is_adopted, scan, scan_and_fix};
use crate::config::VolumeConfig;

/// Why a volume could not be reconciled.
#[derive(Debug, Error)]
pub enum ReconcileError {
    /// The volume has not been adopted, so there is no shape to hold it to.
    #[error("the volume is not adopted: run `stratus adopt --dry-run`, then `stratus adopt`")]
    NotAdopted,
    /// The volume's root could not be read.
    #[error("could not read the volume: {0}")]
    Io(#[from] io::Error),
}

/// What reconciling a volume found and did.
#[derive(Debug)]
pub struct Reconciled {
    /// Everything the scan found.
    pub report: Report,
    /// The repairs that failed; every other owner and mode was repaired.
    pub failures: Vec<FixFailure>,
}

impl Reconciled {
    /// Whether the volume had drifted.
    pub fn drifted(&self) -> bool {
        !self.report.is_clean()
    }
}

/// Reconcile the adopted volume at `root`: scan it and repair every owner and
/// mode that drifted, whatever else is found, including inside a directory
/// that could be read only once its own mode was repaired.
pub fn reconcile(root: &Path, owner: Owner) -> Result<Reconciled, ReconcileError> {
    if !is_adopted(root) {
        return Err(ReconcileError::NotAdopted);
    }
    let (report, failures) = scan_and_fix(root, owner)?;
    Ok(Reconciled { report, failures })
}

/// `stratus reconcile`: reconcile every configured volume, printing each
/// one's report. Returns whether every volume was adopted and had not
/// drifted.
pub fn run(volumes: &BTreeMap<String, VolumeConfig>) -> bool {
    let owner = Owner::service();
    let mut ok = true;
    for (name, volume) in volumes {
        let prefix = format!("volume '{name}'");
        let reconciled = match reconcile(&volume.path, owner) {
            Ok(reconciled) => reconciled,
            Err(e) => {
                println!("{prefix}: {e}");
                ok = false;
                continue;
            }
        };
        for line in reconciled.report.to_string().lines() {
            println!("{prefix}: {line}");
        }
        for failure in &reconciled.failures {
            println!("{prefix}: {failure}");
        }
        if reconciled.drifted() {
            ok = false;
            println!(
                "{prefix}: drifted: {} repaired, {} refused left for the operator",
                reconciled.report.count(Disposition::Fix) - reconciled.failures.len(),
                reconciled.report.count(Disposition::Refuse)
            );
        } else {
            println!("{prefix}: no drift");
        }
    }
    ok
}

/// Reconcile every volume in the background at startup, logging what is
/// found, without delaying serving.
///
/// A volume not yet adopted is only scanned, and its findings logged as
/// warnings: adopting it is the operator's decision, made with
/// `stratus adopt`.
///
/// Each scan runs on its own detached OS thread rather than tokio's blocking
/// pool: dropping the runtime waits for every blocking task with no timeout,
/// so a scan of a large volume there would hold the process past its
/// shutdown drain. The server drops the returned handles, detaching the
/// threads, which end with the process; a test joins them.
pub fn at_startup(volumes: &BTreeMap<String, VolumeConfig>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    for (name, volume) in volumes {
        let spawned = std::thread::Builder::new()
            .name(format!("reconcile-{name}"))
            .spawn({
                let name = name.clone();
                let root = volume.path.clone();
                move || reconcile_and_log(&name, &root)
            });
        match spawned {
            Ok(handle) => handles.push(handle),
            Err(e) => warn!(
                "Volume '{}': could not start the reconcile scan: {}",
                name, e
            ),
        }
    }
    handles
}

/// Reconcile the volume `name` at `root`, or only scan it if it is not
/// adopted, and log every finding.
fn reconcile_and_log(name: &str, root: &Path) {
    let owner = Owner::service();
    if !is_adopted(root) {
        warn!("Volume '{}': {}", name, ReconcileError::NotAdopted);
        match scan(root, owner) {
            Ok(report) => {
                for finding in &report.findings {
                    warn!("Volume '{}': {}: {}", name, finding.disposition(), finding);
                }
            }
            Err(e) => warn!("Volume '{}': could not read {:?}: {}", name, root, e),
        }
        return;
    }
    match reconcile(root, owner) {
        Ok(reconciled) => {
            for finding in &reconciled.report.findings {
                match finding.disposition() {
                    Disposition::Fix => error!("Volume '{}': drift repaired: {}", name, finding),
                    Disposition::Refuse => error!(
                        "Volume '{}': drift left for the operator: {}",
                        name, finding
                    ),
                    Disposition::Notice => warn!("Volume '{}': notice: {}", name, finding),
                }
            }
            for failure in &reconciled.failures {
                error!("Volume '{}': {}", name, failure);
            }
            info!(
                "Volume '{}': reconcile scan done: {}",
                name,
                if reconciled.drifted() {
                    "drift found"
                } else {
                    "no drift"
                }
            );
        }
        Err(e) => error!("Volume '{}': reconcile scan failed: {}", name, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::adopt::{DIR_MODE, FILE_MODE, adopt};

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    /// Two volumes: `adopted`, adopted then drifted (a file at 0666 and a
    /// symlink), and `fresh`, never adopted, with a file at 0666.
    fn adopted_and_fresh() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let adopted = dir.path().join("adopted");
        let fresh = dir.path().join("fresh");
        for root in [&adopted, &fresh] {
            fs::create_dir(root).unwrap();
            fs::write(root.join("a"), b"x").unwrap();
        }
        adopt(&adopted, Owner::service(), false).unwrap();
        for root in [&adopted, &fresh] {
            fs::set_permissions(root.join("a"), Permissions::from_mode(0o666)).unwrap();
        }
        std::os::unix::fs::symlink("a", adopted.join("link")).unwrap();
        (dir, adopted, fresh)
    }

    /// Everything a tracing subscriber writes, for a test to read.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Held by every test that runs `reconcile_and_log`, so none runs while
    /// another captures its logs.
    ///
    /// tracing caches each callsite's interest process-wide. A callsite first
    /// hit on a thread with no subscriber, as on the threads `at_startup`
    /// spawns, can cache `never` while `logged`'s scoped subscriber is being
    /// installed, and that subscriber then misses the callsite's events.
    static RECONCILE_AND_LOG: Mutex<()> = Mutex::new(());

    /// Take [`RECONCILE_AND_LOG`], even from a test that panicked holding it.
    fn serialised() -> std::sync::MutexGuard<'static, ()> {
        RECONCILE_AND_LOG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What `reconcile_and_log` logs for the volume at `root`.
    fn logged(root: &Path) -> String {
        let logs = Logs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer({
                let logs = logs.clone();
                move || logs.clone()
            })
            .finish();
        tracing::subscriber::with_default(subscriber, || reconcile_and_log("vol", root));
        String::from_utf8(logs.0.lock().unwrap().clone()).unwrap()
    }

    /// At startup an adopted volume that drifted is repaired, and one not
    /// adopted is only scanned: nothing in it changes.
    #[test]
    fn startup_repairs_an_adopted_volume_and_only_scans_one_not_adopted() {
        let (_dir, adopted, fresh) = adopted_and_fresh();
        let volumes = BTreeMap::from([
            (
                "adopted".to_string(),
                VolumeConfig {
                    path: adopted.clone(),
                    homes: None,
                },
            ),
            (
                "fresh".to_string(),
                VolumeConfig {
                    path: fresh.clone(),
                    homes: None,
                },
            ),
        ]);

        let _serialised = serialised();
        let handles = at_startup(&volumes);
        assert_eq!(handles.len(), 2);
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(mode_of(&adopted.join("a")), FILE_MODE);
        assert!(fs::symlink_metadata(adopted.join("link")).is_ok());
        assert_eq!(mode_of(&fresh.join("a")), 0o666);
        assert!(!is_adopted(&fresh));
    }

    /// The startup scan logs drift on an adopted volume as errors, and the
    /// findings on one not adopted as warnings with a pointer to adoption.
    #[test]
    fn startup_logs_what_it_finds() {
        let _serialised = serialised();
        let (_dir, adopted, fresh) = adopted_and_fresh();

        let logs = logged(&adopted);
        for line in [
            "ERROR",
            "Volume 'vol': drift repaired: \"a\": mode 0666, not 0640",
            "Volume 'vol': drift left for the operator: \"link\": a symlink",
            "Volume 'vol': reconcile scan done: drift found",
        ] {
            assert!(logs.contains(line), "{line}\n{logs}");
        }
        // The mode was repaired; once the operator removes the symlink there
        // is no drift.
        fs::remove_file(adopted.join("link")).unwrap();
        let logs = logged(&adopted);
        assert!(logs.contains("reconcile scan done: no drift"), "{logs}");
        assert!(!logs.contains("ERROR"), "{logs}");

        let logs = logged(&fresh);
        for line in [
            "WARN",
            "Volume 'vol': the volume is not adopted",
            "Volume 'vol': fix: \"a\": mode 0666, not 0640",
        ] {
            assert!(logs.contains(line), "{line}\n{logs}");
        }
        assert!(!logs.contains("ERROR"), "{logs}");
        assert_eq!(mode_of(&fresh.join("a")), 0o666);
    }

    #[test]
    fn an_unadopted_volume_is_not_reconciled() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), b"x").unwrap();
        fs::set_permissions(dir.path().join("a"), Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            reconcile(dir.path(), Owner::service()),
            Err(ReconcileError::NotAdopted)
        ));
        assert_eq!(
            fs::metadata(dir.path().join("a")).unwrap().mode() & 0o7777,
            0o666
        );
    }

    /// Drift is repaired where it can be and reported either way; a clean
    /// volume reports none.
    #[test]
    fn drift_is_repaired_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("a"), b"x").unwrap();
        adopt(root, Owner::service(), false).unwrap();

        let clean = reconcile(root, Owner::service()).unwrap();
        assert!(!clean.drifted(), "{:?}", clean.report);

        fs::set_permissions(root.join("a"), Permissions::from_mode(0o666)).unwrap();
        std::os::unix::fs::symlink("a", root.join("link")).unwrap();
        let drifted = reconcile(root, Owner::service()).unwrap();
        assert!(drifted.drifted());
        assert!(drifted.failures.is_empty());
        assert_eq!(drifted.report.count(Disposition::Fix), 1);
        assert_eq!(drifted.report.count(Disposition::Refuse), 1);
        assert_eq!(
            fs::metadata(root.join("a")).unwrap().mode() & 0o7777,
            FILE_MODE
        );
        // The refused symlink is left in place.
        assert!(fs::symlink_metadata(root.join("link")).is_ok());
    }

    /// A directory whose drifted mode denies the service access is repaired,
    /// and drift inside it is repaired too.
    #[test]
    fn drift_inside_a_directory_that_drifted_shut_is_repaired() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("d/a"), b"x").unwrap();
        adopt(root, Owner::service(), false).unwrap();

        fs::set_permissions(root.join("d/a"), Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(root.join("d"), Permissions::from_mode(0o600)).unwrap();
        let drifted = reconcile(root, Owner::service()).unwrap();
        assert!(drifted.drifted());
        assert!(!drifted.report.has_refused(), "{}", drifted.report);
        assert!(drifted.failures.is_empty(), "{:?}", drifted.failures);
        assert_eq!(
            fs::metadata(root.join("d")).unwrap().mode() & 0o7777,
            DIR_MODE
        );
        assert_eq!(
            fs::metadata(root.join("d/a")).unwrap().mode() & 0o7777,
            FILE_MODE
        );
    }
}
