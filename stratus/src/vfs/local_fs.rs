use crate::adopt::DIR_MODE;
use crate::errors::VfsError;
use crate::names;
use std::io;
use std::path::{Path, PathBuf};
use tokio::fs;

use super::{Vfs, VfsMetadata};

/// Map an `io::Error` to the appropriate `VfsError` variant for the given path.
fn map_io_err(e: io::Error, path: &Path) -> VfsError {
    match e.kind() {
        io::ErrorKind::NotFound => VfsError::NotFound(path.to_path_buf()),
        io::ErrorKind::PermissionDenied => VfsError::PermissionDenied(path.to_path_buf()),
        _ => VfsError::IoError(e),
    }
}

/// Local filesystem VFS backend
///
/// This backend uses tokio::fs to interact with the local filesystem.
/// It's designed to be a drop-in replacement for direct fs operations
/// while conforming to the VFS trait.
#[derive(Clone)]
pub struct LocalFs;

impl LocalFs {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LocalFs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vfs for LocalFs {
    async fn canonicalize(&self, path: &Path) -> Result<PathBuf, VfsError> {
        fs::canonicalize(path)
            .await
            .map_err(|e| map_io_err(e, path))
    }

    async fn metadata(&self, path: &Path) -> Result<VfsMetadata, VfsError> {
        // Use symlink_metadata to NOT follow symlinks
        // This is crucial for security - we need to detect symlinks before following them
        let metadata = fs::symlink_metadata(path)
            .await
            .map_err(|e| map_io_err(e, path))?;
        Ok(VfsMetadata {
            is_dir: metadata.is_dir(),
            is_symlink: metadata.is_symlink(),
        })
    }

    async fn create_dir_all(&self, path: &Path) -> Result<(), VfsError> {
        // Check the name of every directory that does not exist yet, deepest
        // first, before creating any of them.
        let mut missing = path;
        while fs::symlink_metadata(missing).await.is_err() {
            names::check_last(missing)?;
            match missing.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => missing = parent,
                _ => break,
            }
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(path)
            .await
            .map_err(|e| map_io_err(e, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as std_fs;
    use tempfile::TempDir;

    /// Creating a directory with a name the policy refuses fails with
    /// `BadName` and creates nothing.
    #[tokio::test]
    async fn test_create_refuses_invalid_names() {
        use crate::names::Invalid;
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std_fs::write(root.join("file"), "a").unwrap();
        let vfs = LocalFs::new();
        let long = "a".repeat(256);
        let bad = [
            (root.join(&long), Invalid::TooLong),
            (root.join("a\0b"), Invalid::Nul),
            (root.join(OsStr::from_bytes(b"\xff")), Invalid::NotUtf8),
            (root.join("missing/.."), Invalid::DotDot),
        ];
        for (path, reason) in &bad {
            let matches =
                |r: Result<(), VfsError>| matches!(r, Err(VfsError::BadName(i)) if i == *reason);
            assert!(matches(vfs.create_dir_all(path).await), "mkdir {path:?}");
            assert!(
                matches(vfs.create_dir_all(&path.join("child")).await),
                "mkdir under {path:?}"
            );
        }
        // A missing parent with a bad name is refused before any directory
        // above it is created.
        assert!(matches!(
            vfs.create_dir_all(&root.join("new").join(&long).join("leaf"))
                .await,
            Err(VfsError::BadName(Invalid::TooLong))
        ));
        let mut left: Vec<_> = std_fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["file"]);

        // Valid names, NFD and differing only by case included, are created.
        vfs.create_dir_all(&root.join("cafe\u{301}")).await.unwrap();
        vfs.create_dir_all(&root.join("Dir/sub")).await.unwrap();
        vfs.create_dir_all(&root.join("dir")).await.unwrap();
        assert!(root.join("Dir/sub").is_dir() && root.join("dir").is_dir());
    }

    /// What the server creates has the mode adoption keeps, or narrower
    /// where the umask says so, never wider.
    #[tokio::test]
    async fn test_creates_with_the_modes_adoption_keeps() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let vfs = LocalFs::new();
        vfs.create_dir_all(&root.join("a/b")).await.unwrap();
        let mode = |path: &str| {
            std_fs::metadata(root.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("a") & !DIR_MODE, 0);
        assert_eq!(mode("a/b") & !DIR_MODE, 0);
    }
}
