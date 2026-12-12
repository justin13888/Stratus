use futures::StreamExt;
use kynos::Schema;
use serde::Serialize;
use std::path::Path;
use std::time::UNIX_EPOCH;
use tracing::{debug, warn};

use crate::errors::{ShareError, VfsError};
use crate::vfs::Vfs;

/// What a directory entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Schema, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
}

/// One entry of a directory listing.
#[derive(Debug, Schema, Serialize)]
pub struct DirEntry {
    /// The entry's name within the directory.
    pub name: String,
    /// Whether it is a file or a directory.
    pub kind: EntryKind,
    /// Its size in bytes, as the filesystem reports it.
    pub size: u64,
    /// When it was last modified, in seconds since the Unix epoch, where the
    /// filesystem records it.
    pub modified: Option<u64>,
}

/// A directory's entries, directories first and then by name.
#[derive(Debug, Schema, Serialize)]
pub struct Listing {
    /// The directory's entries: symlinks, which are never served, are left
    /// out.
    pub entries: Vec<DirEntry>,
}

/// List the directory at `dir_path`.
pub async fn list_directory<V: Vfs>(dir_path: &Path, vfs: &V) -> Result<Listing, ShareError> {
    let start = std::time::Instant::now();
    let entries = read_directory_entries(dir_path, vfs).await.map_err(|e| {
        warn!("Failed to read directory {:?}: {}", dir_path, e);
        ShareError::Internal
    });
    crate::metrics::record_file_operation("read_directory", start.elapsed());
    Ok(Listing { entries: entries? })
}

async fn read_directory_entries<V: Vfs>(
    dir_path: &Path,
    vfs: &V,
) -> Result<Vec<DirEntry>, VfsError> {
    let mut entries = Vec::with_capacity(256); // Pre-allocate for better performance
    let mut vfs_entries = vfs.read_dir(dir_path);

    // Process entries from the stream
    while let Some(entry_result) = vfs_entries.next().await {
        let entry = match entry_result {
            Ok(e) => e,
            Err(e) => {
                // Log individual entry errors but continue processing others
                debug!("Error reading directory entry in {:?}: {}", dir_path, e);
                return Err(e);
            }
        };
        let name = entry.name;
        let metadata = entry.metadata;

        // A symlink is never served, so it is not listed.
        if metadata.is_symlink {
            continue;
        }

        entries.push(DirEntry {
            name,
            kind: if metadata.is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: metadata.len,
            modified: metadata
                .modified
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
        });
    }

    // Sort: directories first, then by name (using unstable_sort for better performance)
    entries.sort_unstable_by(|a, b| match (a.kind, b.kind) {
        (EntryKind::Directory, EntryKind::File) => std::cmp::Ordering::Less,
        (EntryKind::File, EntryKind::Directory) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::backend::LocalFs;

    async fn names(dir: &Path) -> Vec<String> {
        list_directory(dir, &LocalFs::new())
            .await
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    #[tokio::test]
    async fn test_list_directory_basic() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("alpha.txt"), "a").unwrap();
        std::fs::write(dir.path().join("beta.txt"), "b").unwrap();
        assert_eq!(names(dir.path()).await, ["alpha.txt", "beta.txt"]);
    }

    /// Nothing is filtered by name: dot files are listed.
    #[tokio::test]
    async fn test_list_directory_shows_dot_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".hidden"), "secret").unwrap();
        std::fs::write(dir.path().join("visible.txt"), "public").unwrap();
        assert_eq!(names(dir.path()).await, [".hidden", "visible.txt"]);
    }

    #[tokio::test]
    async fn test_list_directory_dirs_before_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("zzz_file.txt"), "f").unwrap();
        std::fs::create_dir(dir.path().join("aaa_subdir")).unwrap();
        std::fs::create_dir(dir.path().join("zzz_subdir")).unwrap();
        assert_eq!(
            names(dir.path()).await,
            ["aaa_subdir", "zzz_subdir", "zzz_file.txt"]
        );
        let listing = list_directory(dir.path(), &LocalFs::new()).await.unwrap();
        assert_eq!(listing.entries[0].kind, EntryKind::Directory);
        assert_eq!(listing.entries[2].kind, EntryKind::File);
        assert_eq!(listing.entries[2].size, 1);
    }

    /// Symlinks are never served, so none is listed, whether it points
    /// inside the directory or out of it.
    #[tokio::test]
    async fn test_symlinks_are_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("file.txt"), "abc").unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("dir_link")).unwrap();
        std::os::unix::fs::symlink(root.join("file.txt"), root.join("file_link")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("escape")).unwrap();
        assert_eq!(names(&root).await, ["sub", "file.txt"]);
    }
}
