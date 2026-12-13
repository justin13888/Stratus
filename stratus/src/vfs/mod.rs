pub mod backend;
pub mod beneath;
pub mod journal;
pub mod local_fs;

use crate::errors::VfsError;
use std::future::Future;
use std::path::{Path, PathBuf};

/// Represents metadata about a file or directory in the VFS
#[derive(Debug, Clone)]
pub struct VfsMetadata {
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Virtual File System trait that abstracts filesystem operations
///
/// This trait provides a uniform interface for interacting with different
/// storage backends (local filesystem, S3, etc.). All implementations must
/// provide thread-safe, async operations.
pub trait Vfs: Send + Sync + Clone + 'static {
    /// Canonicalize a path to resolve any symlinks or relative components
    ///
    /// Returns an absolute path with all symlinks resolved.
    fn canonicalize(&self, path: &Path) -> impl Future<Output = Result<PathBuf, VfsError>> + Send;

    /// Get metadata for a file or directory
    ///
    /// Returns whether the path is a directory or a symlink.
    /// This should use symlink_metadata to NOT follow symlinks, allowing detection
    /// of symlinks before they are resolved.
    fn metadata(&self, path: &Path) -> impl Future<Output = Result<VfsMetadata, VfsError>> + Send;

    /// Create all parent directories for a path if they don't exist
    ///
    /// Similar to `mkdir -p` on Unix systems. A local directory is created
    /// with the mode adoption keeps (`adopt::DIR_MODE`), narrowed by the
    /// process's umask. Fails with
    /// [`VfsError::BadName`], creating nothing, when the name of any directory
    /// it would create breaks the name policy (`names::check`).
    fn create_dir_all(&self, path: &Path) -> impl Future<Output = Result<(), VfsError>> + Send;
}
