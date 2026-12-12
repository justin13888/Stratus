//! Error types for the Stratus file server
//!
//! This module defines typed errors for different subsystems,
//! making error handling more explicit and testable.

use std::path::PathBuf;

use kynos::ApiError;
use thiserror::Error;

/// What a share operation answers when it cannot do what was asked.
///
/// Each variant is an RFC 9457 problem whose status the API document declares.
/// The detail is the `Display` text; it never names a path on the server.
#[derive(Debug, Error, ApiError)]
pub enum ShareError {
    /// No share is configured under the requested name.
    #[error("no share named `{0}`")]
    #[problem(status = 404, title = "Not found")]
    NotFound(String),

    /// The share exists, but the path names nothing in it.
    #[error("no file or directory at that path")]
    #[problem(status = 404, title = "Not found")]
    PathNotFound,

    /// The caller may not do this. The detail says why.
    #[error("{0}")]
    #[problem(status = 403, title = "Forbidden")]
    Forbidden(&'static str),

    /// The path cannot name what the operation acts on.
    #[error("{0}")]
    #[problem(status = 400, title = "Bad request")]
    BadPath(&'static str),

    /// The path names an entry of the wrong kind: a directory where a file
    /// was expected, or the reverse.
    #[error("{0}")]
    #[problem(status = 409, title = "Wrong kind of entry")]
    WrongKind(&'static str),

    /// The filesystem failed in a way the caller cannot correct.
    #[error("the server could not complete the operation")]
    #[problem(status = 500, title = "Internal error")]
    Internal,
}

/// The upload is larger than the share accepts.
#[derive(Debug, Error, ApiError)]
#[error("the upload is larger than the share's limit of {limit} bytes")]
#[problem(status = 413, title = "Upload too large")]
pub struct TooLarge {
    /// The share's limit, in bytes.
    #[problem(extension)]
    pub limit: u64,
}

/// What an upload answers when it cannot store the file: every share
/// failure, and an upload over the share's own size limit.
#[derive(Debug, ApiError)]
#[problem(transparent, from)]
pub enum UploadError {
    Share(ShareError),
    TooLarge(TooLarge),
}

/// Virtual filesystem errors
#[derive(Debug, Error)]
pub enum VfsError {
    #[error("Path not found: {0:?}")]
    NotFound(PathBuf),

    #[error("Permission denied: {0:?}")]
    PermissionDenied(PathBuf),

    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),
}

/// Configuration errors
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Configuration file not found: {0:?}")]
    FileNotFound(PathBuf),

    #[error("Failed to parse configuration: {0}")]
    ParseError(String),

    #[error("TLS certificate file not found: {0:?}")]
    CertNotFound(PathBuf),

    #[error("TLS key file not found: {0:?}")]
    KeyNotFound(PathBuf),

    #[error("Share path does not exist: {share} -> {path:?}")]
    SharePathNotFound { share: String, path: PathBuf },

    #[error("Share path is not a directory: {share} -> {path:?}")]
    SharePathNotDirectory { share: String, path: PathBuf },

    #[error("Share '{share}' has unsupported option enabled: {reason}")]
    UnsupportedShareOption { share: String, reason: &'static str },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_share_error_display() {
        let error = ShareError::NotFound("public".to_string());
        assert_eq!(error.to_string(), "no share named `public`");

        let error = ShareError::Forbidden("the share is read-only");
        assert_eq!(error.to_string(), "the share is read-only");

        let error = TooLarge { limit: 4 };
        assert!(error.to_string().contains("4 bytes"));
    }

    #[test]
    fn test_vfs_error_display() {
        let path = PathBuf::from("/nonexistent");
        let error = VfsError::NotFound(path.clone());
        assert!(error.to_string().contains("/nonexistent"));

        let error = VfsError::PermissionDenied(path.clone());
        assert!(error.to_string().contains("Permission denied"));
    }

    #[test]
    fn test_vfs_error_from_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let vfs_err: VfsError = io_err.into();
        assert!(vfs_err.to_string().contains("I/O error"));
    }

    #[test]
    fn test_config_error_display() {
        let path = PathBuf::from("config.toml");
        let error = ConfigError::FileNotFound(path.clone());
        assert!(error.to_string().contains("config.toml"));

        let error = ConfigError::ParseError("invalid TOML syntax".to_string());
        assert!(error.to_string().contains("invalid TOML syntax"));
    }

    #[test]
    fn test_config_error_share_validation() {
        let error = ConfigError::SharePathNotFound {
            share: "public".to_string(),
            path: PathBuf::from("/missing"),
        };
        let msg = error.to_string();
        assert!(msg.contains("public"));
        assert!(msg.contains("/missing"));
        assert!(msg.contains("does not exist"));
    }

    #[test]
    fn test_error_is_send_sync() {
        fn is_send<T: Send>() {}
        fn is_sync<T: Sync>() {}

        is_send::<ShareError>();
        is_sync::<ShareError>();
        is_send::<VfsError>();
        is_sync::<VfsError>();
        is_send::<ConfigError>();
        is_sync::<ConfigError>();
    }
}
