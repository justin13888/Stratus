//! `stratus adopt` end to end: the binary, run against a configuration and a
//! volume shaped like a copy of a Samba share.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A working directory holding `config.toml`, empty TLS files, and a volume
/// `vol` with a share `files`.
struct Fixture {
    dir: tempfile::TempDir,
}

/// What one run of the binary printed, and whether it succeeded.
struct Run {
    success: bool,
    stdout: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("cert.pem"), "").unwrap();
        fs::write(dir.path().join("key.pem"), "").unwrap();
        fs::create_dir_all(dir.path().join("vol/files")).unwrap();
        let config = format!(
            "[server]\n[tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\n\
             [volumes.vol]\npath = {:?}\n\
             [shares.files]\nvolume = \"vol\"\nfolder = \"files\"\nmode = \"plaintext\"\n",
            dir.path().join("vol")
        );
        fs::write(dir.path().join("config.toml"), config).unwrap();
        Self { dir }
    }

    /// A path inside the volume.
    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join("vol").join(relative)
    }

    fn file(&self, relative: &str, mode: u32) {
        fs::write(self.path(relative), b"data").unwrap();
        self.chmod(relative, mode);
    }

    fn dir(&self, relative: &str, mode: u32) {
        fs::create_dir(self.path(relative)).unwrap();
        self.chmod(relative, mode);
    }

    fn chmod(&self, relative: &str, mode: u32) {
        fs::set_permissions(self.path(relative), Permissions::from_mode(mode)).unwrap();
    }

    fn mode(&self, relative: &str) -> u32 {
        fs::symlink_metadata(self.path(relative)).unwrap().mode() & 0o7777
    }

    fn stratus(&self, args: &[&str]) -> Run {
        let output = Command::new(env!("CARGO_BIN_EXE_stratus"))
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        Run {
            success: output.status.success(),
            stdout: String::from_utf8(output.stdout).unwrap(),
        }
    }

    /// A tree like a Samba share's: modes Samba's defaults and Windows
    /// clients leave behind, nested.
    fn samba_tree(&self) {
        self.dir("files/Documents", 0o755);
        self.file("files/Documents/report.docx", 0o744);
        self.file("files/Documents/notes.txt", 0o666);
        self.dir("files/Documents/Old Stuff", 0o777);
        self.file("files/Documents/Old Stuff/scan (1).pdf", 0o600);
        self.dir("files/Photos", 0o2775);
        self.file("files/Photos/IMG_0001.JPG", 0o664);
        self.file("files/setup.exe", 0o775);
        self.file("files/ok.txt", 0o640);
        self.dir("files/empty", 0o700);
        self.chmod("files", 0o755);
        self.file("outside-shares.txt", 0o644);
    }

    /// Every path in the volume with its mode, the reserved folder's contents
    /// left out.
    fn modes(&self) -> Vec<(PathBuf, u32)> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, u32)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                out.push((
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    meta.mode() & 0o7777,
                ));
                if meta.is_dir() && path.file_name().unwrap() != ".stratus" {
                    walk(root, &path, out);
                }
            }
        }
        let mut out = Vec::new();
        let root = self.path("");
        walk(&root, &root, &mut out);
        out.sort();
        out
    }
}

/// Adopting a copy of a Samba share reports every deviation, fixes it, and a
/// second run reports nothing.
#[test]
fn adopting_a_samba_share_fixes_every_deviation_then_reports_nothing() {
    let fx = Fixture::new();
    fx.samba_tree();
    let before = fx.modes();

    let dry = fx.stratus(&["adopt", "--dry-run"]);
    assert!(dry.success, "{}", dry.stdout);
    assert!(
        dry.stdout.contains("11 to fix, 0 refused, 0 notice(s)"),
        "{}",
        dry.stdout
    );
    assert!(
        dry.stdout
            .contains("fix: \"files/Documents/report.docx\": mode 0744, not 0640"),
        "{}",
        dry.stdout
    );
    assert!(
        dry.stdout.contains("dry run, nothing changed"),
        "{}",
        dry.stdout
    );
    assert_eq!(fx.modes(), before, "a dry run changed the volume");
    assert!(!fx.path(".stratus").exists());

    let first = fx.stratus(&["adopt"]);
    assert!(first.success, "{}", first.stdout);
    assert!(
        first.stdout.contains("11 to fix, 0 refused, 0 notice(s)"),
        "{}",
        first.stdout
    );
    assert!(
        first.stdout.contains("volume 'vol': adopted\n"),
        "{}",
        first.stdout
    );
    for (path, mode) in fx.modes() {
        let want = if fx.path(path.to_str().unwrap()).is_dir() {
            0o750
        } else {
            0o640
        };
        assert_eq!(mode, want, "{path:?}");
    }
    assert_eq!(fx.mode(".stratus"), 0o750);

    let second = fx.stratus(&["adopt"]);
    assert!(second.success, "{}", second.stdout);
    assert_eq!(
        second.stdout,
        "volume 'vol': 0 to fix, 0 refused, 0 notice(s)\n\
         volume 'vol': adopted (it already was)\n"
    );
}

/// Symlinks, hard links, special files and non-UTF-8 names are reported and
/// refused: adoption fails and changes nothing, not even what it could fix.
#[test]
fn refused_entries_fail_adoption_and_change_nothing() {
    use std::os::unix::ffi::OsStrExt;

    let fx = Fixture::new();
    fx.file("files/open.txt", 0o644);
    std::os::unix::fs::symlink("/etc/passwd", fx.path("files/passwd")).unwrap();
    fx.file("files/a", 0o640);
    fs::hard_link(fx.path("files/a"), fx.path("files/b")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(fx.path("files/sock")).unwrap();
    let non_utf8 = fx
        .path("files")
        .join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt"));
    fs::write(&non_utf8, b"x").unwrap();
    fs::set_permissions(&non_utf8, Permissions::from_mode(0o640)).unwrap();
    fx.chmod("files", 0o750);
    let before = fx.modes();

    for args in [&["adopt", "--dry-run"][..], &["adopt"]] {
        let run = fx.stratus(args);
        assert!(!run.success, "{args:?}: {}", run.stdout);
        for line in [
            "refused: \"files/passwd\": a symlink",
            "refused: \"files/a\": a hard link (2 names for one file)",
            "refused: \"files/b\": a hard link (2 names for one file)",
            "refused: \"files/sock\": a socket",
            "refused: \"files/caf\\xE9.txt\": a name must be valid UTF-8",
            "fix: \"files/open.txt\": mode 0644, not 0640",
            "1 to fix, 5 refused, 0 notice(s)",
        ] {
            assert!(
                run.stdout.contains(line),
                "{args:?}: {line}\n{}",
                run.stdout
            );
        }
        assert_eq!(fx.modes(), before, "{args:?} changed the volume");
        assert!(!fx.path(".stratus").exists());
    }
    assert!(
        fx.stratus(&["adopt"])
            .stdout
            .contains("refused, nothing changed")
    );
}

/// A directory the service owns with a mode that denies it access is not
/// refused: adoption fixes its mode, then what is inside it.
#[test]
fn a_directory_the_service_cannot_read_is_fixed_not_refused() {
    let fx = Fixture::new();
    fx.chmod("files", 0o750);
    fx.dir("files/private", 0o750);
    fx.file("files/private/secret.txt", 0o644);
    fx.chmod("files/private", 0o600);

    let dry = fx.stratus(&["adopt", "--dry-run"]);
    assert!(dry.success, "{}", dry.stdout);
    assert_eq!(fx.mode("files/private"), 0o600);

    let run = fx.stratus(&["adopt"]);
    assert!(run.success, "{}", run.stdout);
    assert!(
        run.stdout.contains("volume 'vol': adopted\n"),
        "{}",
        run.stdout
    );
    assert_eq!(fx.mode("files/private"), 0o750);
    assert_eq!(fx.mode("files/private/secret.txt"), 0o640);
    assert!(fx.stratus(&["reconcile"]).success);
}

/// A reserved folder that is not a directory is refused.
#[test]
fn a_reserved_path_that_is_not_a_directory_is_refused() {
    let fx = Fixture::new();
    fx.chmod("files", 0o750);
    fs::write(fx.path(".stratus"), b"").unwrap();
    fx.chmod(".stratus", 0o640);

    let run = fx.stratus(&["adopt"]);
    assert!(!run.success, "{}", run.stdout);
    assert!(
        run.stdout
            .contains("refused: \".stratus\": reserved for server state, but not a directory"),
        "{}",
        run.stdout
    );
    assert!(fx.path(".stratus").is_file());
}

/// `stratus reconcile` refuses a volume not yet adopted, reports drift on an
/// adopted one as a failure while repairing it, and is clean once repaired.
#[test]
fn reconcile_reports_and_repairs_drift() {
    let fx = Fixture::new();
    fx.samba_tree();

    let unadopted = fx.stratus(&["reconcile"]);
    assert!(!unadopted.success, "{}", unadopted.stdout);
    assert!(
        unadopted.stdout.contains("the volume is not adopted"),
        "{}",
        unadopted.stdout
    );
    assert_eq!(fx.mode("files/Documents/notes.txt"), 0o666);

    assert!(fx.stratus(&["adopt"]).success);
    let clean = fx.stratus(&["reconcile"]);
    assert!(clean.success, "{}", clean.stdout);
    assert_eq!(
        clean.stdout,
        "volume 'vol': 0 to fix, 0 refused, 0 notice(s)\nvolume 'vol': no drift\n"
    );

    fx.chmod("files/Documents/notes.txt", 0o666);
    std::os::unix::fs::symlink("notes.txt", fx.path("files/Documents/link")).unwrap();
    let drift = fx.stratus(&["reconcile"]);
    assert!(!drift.success, "{}", drift.stdout);
    for line in [
        "fix: \"files/Documents/notes.txt\": mode 0666, not 0640",
        "refused: \"files/Documents/link\": a symlink",
        "drifted: 1 repaired, 1 refused left for the operator",
    ] {
        assert!(drift.stdout.contains(line), "{line}\n{}", drift.stdout);
    }
    assert_eq!(fx.mode("files/Documents/notes.txt"), 0o640);

    fs::remove_file(fx.path("files/Documents/link")).unwrap();
    assert!(fx.stratus(&["reconcile"]).success);
}
