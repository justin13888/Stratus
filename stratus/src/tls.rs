//! TLS certificate loading and hot-reloading.
//!
//! The certificate chain and key are read from PEM files, typically a mounted
//! cert-manager secret. kynos fixes a server's certificate when it is
//! prepared, so a reload is a new server generation: `main` starts one on the
//! same listening socket with the new certificate, then drains the old one.

use std::path::{Path, PathBuf};

use eyre::{Result, eyre};
use kynos::server::tls::TlsConfig as ServerTls;
use tokio::sync::mpsc;
use tracing::info;

use crate::config::TlsConfig;

/// Read the certificate chain and key named by `config`.
///
/// Fails, naming the file, when either is missing or is not PEM holding a
/// certificate chain or a private key.
pub fn load(config: &TlsConfig) -> Result<ServerTls> {
    let chain = read(&config.cert_file, "certificate")?;
    let key = read(&config.key_file, "key")?;
    ServerTls::from_pem(&chain, &key).map_err(|e| {
        eyre!(
            "Invalid TLS certificate {:?} or key {:?}: {}",
            config.cert_file,
            config.key_file,
            e
        )
    })
}

fn read(path: &Path, what: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| eyre!("Failed to read TLS {} file {:?}: {}", what, path, e))
}

/// Watch the certificate and key files, sending once per debounced change.
///
/// Parent directories are watched rather than the files, so an atomic
/// replacement (a new file renamed over the old, or a Kubernetes secret's
/// symlink swap) is seen.
pub fn watch(config: &TlsConfig) -> Result<mpsc::Receiver<()>, notify::Error> {
    let canonical = |path: &PathBuf| path.canonicalize().unwrap_or_else(|_| path.clone());
    let cert_path = canonical(&config.cert_file);
    let key_path = canonical(&config.key_file);
    let parent = |path: &Path| {
        path.parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let dirs = vec![parent(&config.cert_file), parent(&config.key_file)];

    // One pending reload is enough: a reload reads the files as they are then.
    let (tx, rx) = mpsc::channel(1);
    crate::watcher::start_file_watcher(
        // A secret mounted by Kubernetes changes through a symlink, so the
        // paths as configured are watched as well as what they resolve to.
        vec![
            cert_path,
            key_path,
            config.cert_file.clone(),
            config.key_file.clone(),
        ],
        dirs,
        move || {
            info!("TLS certificate or key changed");
            let _ = tx.try_send(());
        },
    )?;
    Ok(rx)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A self-signed certificate and its key for `localhost`, as PEM.
    pub(crate) fn self_signed() -> (String, String) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        (certified.cert.pem(), certified.signing_key.serialize_pem())
    }

    fn config_in(dir: &Path) -> TlsConfig {
        TlsConfig {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
        }
    }

    #[test]
    fn test_load_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let err = load(&config_in(dir.path())).unwrap_err().to_string();
        assert!(err.contains("certificate file"), "{err}");
    }

    #[test]
    fn test_load_rejects_non_pem() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cert.pem"), "fake cert").unwrap();
        std::fs::write(dir.path().join("key.pem"), "fake key").unwrap();
        let err = load(&config_in(dir.path())).unwrap_err().to_string();
        assert!(err.contains("Invalid TLS certificate"), "{err}");
    }

    #[test]
    fn test_load_valid_pair() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed();
        std::fs::write(dir.path().join("cert.pem"), cert).unwrap();
        std::fs::write(dir.path().join("key.pem"), key).unwrap();
        load(&config_in(dir.path())).unwrap();
    }
}
