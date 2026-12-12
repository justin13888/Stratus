use crate::adopt::{DIR_MODE, FILE_MODE};
use crate::errors::VfsError;
use crate::names;
use futures::stream::{Stream, StreamExt};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use tokio::fs;
use tokio::io::{AsyncRead, AsyncSeek, AsyncWriteExt};
use tokio_stream::wrappers::ReadDirStream;
use tracing::{debug, warn};

use super::{Vfs, VfsEntry, VfsFile, VfsMetadata};

/// Map an `io::Error` to the appropriate `VfsError` variant for the given path.
fn map_io_err(e: io::Error, path: &Path) -> VfsError {
    match e.kind() {
        io::ErrorKind::NotFound => VfsError::NotFound(path.to_path_buf()),
        io::ErrorKind::PermissionDenied => VfsError::PermissionDenied(path.to_path_buf()),
        _ => VfsError::IoError(e),
    }
}

/// A VFS file handle backed by the local filesystem
pub struct LocalFile {
    file: fs::File,
}

impl LocalFile {
    pub fn new(file: fs::File) -> Self {
        Self { file }
    }
}

impl VfsFile for LocalFile {
    async fn size(&self) -> Result<u64, VfsError> {
        let metadata = self.file.metadata().await?;
        Ok(metadata.len())
    }
}

impl AsyncRead for LocalFile {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.file).poll_read(cx, buf)
    }
}

impl AsyncSeek for LocalFile {
    fn start_seek(mut self: std::pin::Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
        std::pin::Pin::new(&mut self.file).start_seek(position)
    }

    fn poll_complete(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<u64>> {
        std::pin::Pin::new(&mut self.file).poll_complete(cx)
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
    type File = LocalFile;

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
            is_file: metadata.is_file(),
            is_symlink: metadata.is_symlink(),
            len: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }

    fn read_dir(
        &self,
        path: &Path,
    ) -> Pin<Box<dyn Stream<Item = Result<VfsEntry, VfsError>> + Send + '_>> {
        let path = path.to_path_buf();
        Box::pin(async_stream::stream! {
            match fs::read_dir(&path).await {
                Ok(read_dir) => {
                    let mut stream = ReadDirStream::new(read_dir);
                    while let Some(entry_result) = stream.next().await {
                        match entry_result {
                            Ok(entry) => {
                                let name = match entry.file_name().into_string() {
                                    Ok(name) => name,
                                    Err(name) => {
                                        warn!(
                                            "Omitting {:?} from the listing of {:?}: {}",
                                            name,
                                            path,
                                            names::Invalid::NotUtf8
                                        );
                                        continue;
                                    }
                                };
                                // Use symlink_metadata to NOT follow symlinks
                                // This ensures we can detect symlinks before following them
                                match fs::symlink_metadata(entry.path()).await {
                                    Ok(metadata) => {
                                        yield Ok(VfsEntry {
                                            name,
                                            metadata: VfsMetadata {
                                                is_dir: metadata.is_dir(),
                                                is_file: metadata.is_file(),
                                                is_symlink: metadata.is_symlink(),
                                                len: metadata.len(),
                                                modified: metadata.modified().ok(),
                                            },
                                        });
                                    }
                                    Err(e) => {
                                        debug!(
                                            "Failed to get metadata for entry '{}' in {:?}: {}",
                                            name, path, e
                                        );
                                        yield Err(VfsError::IoError(e));
                                    }
                                }
                            }
                            Err(e) => {
                                debug!("Failed to read directory entry in {:?}: {}", path, e);
                                yield Err(VfsError::IoError(e));
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("Failed to open directory {:?}: {}", path, e);
                    yield Err(VfsError::IoError(e));
                }
            }
        })
    }

    async fn open(&self, path: &Path) -> Result<Self::File, VfsError> {
        let file = fs::File::open(path)
            .await
            .map_err(|e| map_io_err(e, path))?;
        Ok(LocalFile::new(file))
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

    async fn write(&self, path: &Path, contents: &[u8]) -> Result<(), VfsError> {
        names::check_last(path)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(FILE_MODE)
            .open(path)
            .await
            .map_err(|e| map_io_err(e, path))?;
        file.write_all(contents)
            .await
            .map_err(|e| map_io_err(e, path))?;
        file.flush().await.map_err(|e| map_io_err(e, path))
    }

    async fn rename(&self, from: &Path, to: &Path) -> Result<(), VfsError> {
        names::check_last(to)?;
        fs::rename(from, to).await.map_err(|e| map_io_err(e, from))
    }

    async fn read_to_string(&self, path: &Path) -> Result<String, VfsError> {
        fs::read_to_string(path)
            .await
            .map_err(|e| map_io_err(e, path))
    }

    async fn remove_file(&self, path: &Path) -> Result<(), VfsError> {
        fs::remove_file(path).await.map_err(|e| map_io_err(e, path))
    }

    async fn remove_dir_all(&self, path: &Path) -> Result<(), VfsError> {
        fs::remove_dir_all(path)
            .await
            .map_err(|e| map_io_err(e, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs as std_fs;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_symlink_detection() {
        let temp_dir = TempDir::new().unwrap();
        let base_path = temp_dir.path();

        // Create a file inside the share
        let inside_file = base_path.join("inside.txt");
        std_fs::write(&inside_file, "inside content").unwrap();

        // Create a directory outside the share
        let outside_dir = TempDir::new().unwrap();
        let outside_file = outside_dir.path().join("outside.txt");
        std_fs::write(&outside_file, "outside content").unwrap();

        // Create a symlink inside the share pointing to the outside file
        let symlink_path = base_path.join("evil_link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_file, &symlink_path).unwrap();

        let vfs = LocalFs::new();

        // Test that we can detect the symlink
        let metadata = vfs.metadata(&symlink_path).await.unwrap();
        assert!(metadata.is_symlink, "Should detect symlink");

        // Test that validate_path_within_base rejects the symlink
        let canonical_base = vfs.canonicalize(base_path).await.unwrap();
        let is_valid = vfs
            .validate_path_within_base(&symlink_path, &canonical_base)
            .await
            .unwrap();
        assert!(!is_valid, "Symlink pointing outside should be rejected");

        // Test that a regular file inside passes validation
        let is_valid = vfs
            .validate_path_within_base(&inside_file, &canonical_base)
            .await
            .unwrap();
        assert!(is_valid, "Regular file inside should be accepted");

        // Create a symlink inside pointing to another file inside
        let inside_link = base_path.join("inside_link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&inside_file, &inside_link).unwrap();

        let is_valid = vfs
            .validate_path_within_base(&inside_link, &canonical_base)
            .await
            .unwrap();
        assert!(is_valid, "Symlink pointing inside should be accepted");
    }

    #[tokio::test]
    async fn test_path_traversal_prevention() {
        let temp_dir = TempDir::new().unwrap();
        let base_path = temp_dir.path();

        // Create subdirectory
        let subdir = base_path.join("subdir");
        std_fs::create_dir(&subdir).unwrap();

        // Create a file in the base directory
        let base_file = base_path.join("secret.txt");
        std_fs::write(&base_file, "secret").unwrap();

        let vfs = LocalFs::new();
        let canonical_subdir = vfs.canonicalize(&subdir).await.unwrap();

        // Try to access parent directory using ..
        let traversal_path = subdir.join("../secret.txt");

        let is_valid = vfs
            .validate_path_within_base(&traversal_path, &canonical_subdir)
            .await
            .unwrap();
        assert!(!is_valid, "Path traversal using .. should be rejected");
    }

    /// A non-UTF-8 name is omitted from a listing, not listed as a lossy
    /// name that does not exist.
    #[tokio::test]
    async fn test_read_dir_omits_non_utf8_names() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = TempDir::new().unwrap();
        std_fs::write(dir.path().join("ok.txt"), "a").unwrap();
        std_fs::write(dir.path().join("cafe\u{301}"), "a").unwrap();
        std_fs::write(dir.path().join(OsStr::from_bytes(b"caf\xe9")), "a").unwrap();

        let vfs = LocalFs::new();
        let mut names: Vec<String> = vfs
            .read_dir(dir.path())
            .map(|entry| entry.unwrap().name)
            .collect()
            .await;
        names.sort();
        assert_eq!(names, ["cafe\u{301}", "ok.txt"]);
    }

    /// Creating or renaming to a name the policy refuses fails with
    /// `BadName` and creates nothing.
    #[tokio::test]
    async fn test_create_and_rename_refuse_invalid_names() {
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
            assert!(matches(vfs.write(path, b"x").await), "write {path:?}");
            assert!(matches(vfs.create_dir_all(path).await), "mkdir {path:?}");
            assert!(
                matches(vfs.create_dir_all(&path.join("child")).await),
                "mkdir under {path:?}"
            );
            assert!(
                matches(vfs.rename(&root.join("file"), path).await),
                "rename to {path:?}"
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
        vfs.write(&root.join("cafe\u{301}"), b"x").await.unwrap();
        vfs.create_dir_all(&root.join("Dir/sub")).await.unwrap();
        vfs.create_dir_all(&root.join("dir")).await.unwrap();
        vfs.rename(&root.join("file"), &root.join("File"))
            .await
            .unwrap();
        assert!(root.join("File").is_file() && root.join("Dir/sub").is_dir());
    }

    /// What the server creates has the modes adoption keeps, or narrower
    /// where the umask says so, never wider; rewriting a file keeps its mode.
    #[tokio::test]
    async fn test_creates_with_the_modes_adoption_keeps() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let vfs = LocalFs::new();
        vfs.create_dir_all(&root.join("a/b")).await.unwrap();
        vfs.write(&root.join("a/b/new"), b"x").await.unwrap();
        let mode = |path: &str| {
            std_fs::metadata(root.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("a") & !DIR_MODE, 0);
        assert_eq!(mode("a/b") & !DIR_MODE, 0);
        assert_eq!(mode("a/b/new") & !FILE_MODE, 0);
        assert_eq!(std_fs::read(root.join("a/b/new")).unwrap(), b"x");

        std_fs::write(root.join("old"), b"old contents").unwrap();
        std_fs::set_permissions(root.join("old"), std_fs::Permissions::from_mode(0o600)).unwrap();
        vfs.write(&root.join("old"), b"new").await.unwrap();
        assert_eq!(mode("old"), 0o600);
        assert_eq!(std_fs::read(root.join("old")).unwrap(), b"new");
    }

    mod path_properties {
        use proptest::prelude::*;
        use tokio::io::AsyncReadExt;

        use super::*;
        use crate::path_props::{Fixture, OUTSIDE_CONTENT, decoded_path, segments, uri_spelling};

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 256,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            /// A path `validate_path_within_base` accepts canonicalizes inside
            /// the share, and opening it never reads the file outside, however
            /// it spells dot segments, symlinks, NUL, or long names. A name
            /// holding NUL or longer than NAME_MAX is never accepted.
            #[test]
            fn accepted_paths_resolve_and_read_inside_the_share(
                segs in segments(),
                spelling in uri_spelling(),
            ) {
                let fx = Fixture::new();
                let path = fx.share.join(decoded_path(&segs, &spelling));
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let vfs = LocalFs::new();
                    let base = vfs.canonicalize(&fx.share).await.unwrap();
                    let accepted = matches!(
                        vfs.validate_path_within_base(&path, &base).await,
                        Ok(true)
                    );
                    if !accepted {
                        return Ok(());
                    }
                    prop_assert!(
                        !segs.iter().any(|s| s.contains('\0') || s.len() > 255),
                        "accepted an invalid name in {:?}", path
                    );
                    let resolved = vfs.canonicalize(&path).await.unwrap();
                    prop_assert!(resolved.starts_with(&base), "{:?} resolved to {:?}", path, resolved);
                    if let Ok(mut file) = vfs.open(&path).await {
                        let mut buf = Vec::new();
                        if file.read_to_end(&mut buf).await.is_ok() {
                            prop_assert!(
                                !String::from_utf8_lossy(&buf).contains(OUTSIDE_CONTENT),
                                "read outside content through {:?}", path
                            );
                        }
                    }
                    Ok(())
                })?;
            }
        }
    }
}
