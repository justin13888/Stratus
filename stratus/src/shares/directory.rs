use futures::StreamExt;
use kynos::Schema;
use serde::Serialize;
use std::path::Path;
use std::time::UNIX_EPOCH;
use tracing::{debug, warn};

use crate::config::ShareConfig;
use crate::errors::{ShareError, VfsError};
use crate::vfs::{Vfs, VfsMetadata};

/// What a directory entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Schema, Serialize)]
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
    /// The entries the share shows: hidden, excluded and escaping entries are
    /// left out.
    pub entries: Vec<DirEntry>,
}

/// List the directory at `dir_path`.
pub async fn list_directory<V: Vfs>(
    dir_path: &Path,
    share_config: &ShareConfig,
    canonical_share_path: &Path,
    vfs: &V,
) -> Result<Listing, ShareError> {
    let start = std::time::Instant::now();
    let entries = read_directory_entries(dir_path, share_config, canonical_share_path, vfs)
        .await
        .map_err(|e| {
            warn!("Failed to read directory {:?}: {}", dir_path, e);
            ShareError::Internal
        });
    crate::metrics::record_file_operation("read_directory", start.elapsed());
    Ok(Listing { entries: entries? })
}

async fn read_directory_entries<V: Vfs>(
    dir_path: &Path,
    share_config: &ShareConfig,
    canonical_share_path: &Path,
    vfs: &V,
) -> Result<Vec<DirEntry>, VfsError> {
    let mut entries = Vec::with_capacity(256); // Pre-allocate for better performance
    let mut vfs_entries = vfs.read_dir(dir_path);

    // Compile glob patterns once (outside the loop)
    let exclude_patterns: Vec<_> = share_config
        .exclude_patterns
        .iter()
        .filter_map(|pattern| glob::Pattern::new(pattern).ok())
        .collect();

    let include_patterns: Vec<_> = share_config
        .include_patterns
        .iter()
        .filter_map(|pattern| glob::Pattern::new(pattern).ok())
        .collect();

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

        // Skip hidden files if configured
        if share_config.hide_dot_files && name.starts_with('.') {
            continue;
        }

        // Check exclude patterns
        if !exclude_patterns.is_empty() && exclude_patterns.iter().any(|p| p.matches(&name)) {
            continue;
        }

        // Check include patterns (if specified)
        if !include_patterns.is_empty() && !include_patterns.iter().any(|p| p.matches(&name)) {
            continue;
        }

        let mut metadata = entry.metadata;

        // Skip symlinks if not configured to follow them
        if metadata.is_symlink && !share_config.follow_symlinks {
            continue;
        }

        // Security check: if this is a symlink and follow_symlinks is enabled,
        // verify the symlink target stays within the share boundary
        if metadata.is_symlink && share_config.follow_symlinks {
            let entry_path = dir_path.join(&name);
            match vfs
                .validate_path_within_base(&entry_path, canonical_share_path)
                .await
            {
                Ok(true) => {
                    // A followed link is listed as what it points at, so a
                    // link to a directory is a directory: the routes that
                    // list and serve an entry are chosen by its kind.
                    match target_metadata(vfs, &entry_path).await {
                        Ok(target) => metadata = target,
                        Err(e) => {
                            warn!("Error resolving symlink {:?}: {}, skipping", entry_path, e);
                            continue;
                        }
                    }
                }
                Ok(false) => {
                    // Symlink points outside the share, skip it
                    warn!(
                        "Skipping symlink that points outside share: {:?}",
                        entry_path
                    );
                    continue;
                }
                Err(e) => {
                    // Error validating symlink, skip it to be safe
                    warn!("Error validating symlink {:?}: {}, skipping", entry_path, e);
                    continue;
                }
            }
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

/// What the symlink at `link` finally points at.
async fn target_metadata<V: Vfs>(vfs: &V, link: &Path) -> Result<VfsMetadata, VfsError> {
    let target = vfs.canonicalize(link).await?;
    vfs.metadata(&target).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::ShareConfigBuilder;
    use crate::vfs::backend::LocalFs;

    async fn names(dir: &Path, cfg: &ShareConfig) -> Vec<String> {
        list_directory(dir, cfg, dir, &LocalFs::new())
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
        let cfg = ShareConfigBuilder::new(dir.path()).build();
        assert_eq!(names(dir.path(), &cfg).await, ["alpha.txt", "beta.txt"]);
    }

    #[tokio::test]
    async fn test_list_directory_hide_dot_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".hidden"), "secret").unwrap();
        std::fs::write(dir.path().join("visible.txt"), "public").unwrap();
        let cfg = ShareConfigBuilder::new(dir.path())
            .hide_dot_files(true)
            .build();
        assert_eq!(names(dir.path(), &cfg).await, ["visible.txt"]);
    }

    #[tokio::test]
    async fn test_list_directory_exclude_pattern() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "a").unwrap();
        std::fs::write(dir.path().join("remove.tmp"), "b").unwrap();
        let cfg = ShareConfigBuilder::new(dir.path())
            .with_exclude_patterns(vec!["*.tmp"])
            .build();
        assert_eq!(names(dir.path(), &cfg).await, ["keep.txt"]);
    }

    #[tokio::test]
    async fn test_list_directory_dirs_before_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("zzz_file.txt"), "f").unwrap();
        std::fs::create_dir(dir.path().join("aaa_subdir")).unwrap();
        std::fs::create_dir(dir.path().join("zzz_subdir")).unwrap();
        let cfg = ShareConfigBuilder::new(dir.path()).build();
        assert_eq!(
            names(dir.path(), &cfg).await,
            ["aaa_subdir", "zzz_subdir", "zzz_file.txt"]
        );
        let listing = list_directory(dir.path(), &cfg, dir.path(), &LocalFs::new())
            .await
            .unwrap();
        assert_eq!(listing.entries[0].kind, EntryKind::Directory);
        assert_eq!(listing.entries[2].kind, EntryKind::File);
        assert_eq!(listing.entries[2].size, 1);
    }

    #[tokio::test]
    async fn test_followed_symlink_is_listed_as_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("file.txt"), "abc").unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("dir_link")).unwrap();
        std::os::unix::fs::symlink(root.join("file.txt"), root.join("file_link")).unwrap();
        let cfg = ShareConfigBuilder::new(&root).follow_symlinks(true).build();

        let listing = list_directory(&root, &cfg, &root, &LocalFs::new())
            .await
            .unwrap();
        let kind_of = |name: &str| {
            let entry = listing.entries.iter().find(|e| e.name == name).unwrap();
            (entry.kind, entry.size)
        };
        assert_eq!(kind_of("dir_link").0, EntryKind::Directory);
        assert_eq!(kind_of("file_link"), (EntryKind::File, 3));
    }
}
