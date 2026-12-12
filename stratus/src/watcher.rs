//! Filesystem watchers.
//!
//! [`start_file_watcher`] is the debounced watcher loop the TLS certificate
//! hot-reloader uses. [`watch_tree`] watches a whole share for its change
//! feed (`shares::nodes::feed`), passing every event on undebounced.

use notify::{Event, EventKind, RecursiveMode, Watcher as NotifyWatcher};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Number of filesystem events to buffer before the consumer processes them.
/// Sized to absorb burst writes (e.g. during atomic file replacement) without
/// blocking the notify callback thread.
pub const WATCHER_CHANNEL_CAPACITY: usize = 100;

/// Milliseconds to wait after the last relevant event before calling `on_change`.
/// Prevents redundant reloads during atomic file replacement sequences where the
/// OS may emit several events (unlink, create, rename) for a single logical write.
pub const WATCHER_DEBOUNCE_MS: u64 = 500;

/// Start a debounced file watcher that calls `on_change` whenever any of the
/// `watched_paths` is created or modified.
///
/// # Parameters
/// - `watched_paths`: Canonical paths to match events against.
/// - `watch_dirs`: Parent directories to register with the OS watcher (duplicates
///   are deduplicated automatically).
/// - `on_change`: Callback invoked once per debounce window after a relevant change.
///   Called from a spawned tokio task; must be `Send + 'static`.
///
/// Returns immediately; the watcher loop runs in a background tokio task that
/// keeps the underlying `notify::Watcher` alive for the process lifetime.
///
/// # Errors
/// Returns an error if the watcher backend cannot be initialised or a directory
/// cannot be registered.
pub fn start_file_watcher(
    watched_paths: Vec<PathBuf>,
    watch_dirs: Vec<PathBuf>,
    on_change: impl Fn() + Send + 'static,
) -> Result<(), notify::Error> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(WATCHER_CHANNEL_CAPACITY);

    let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        if let Ok(event) = res {
            // Ignore send errors: they only occur if the receiver was dropped,
            // which means the server is shutting down.
            let _ = tx.blocking_send(event);
        }
    })?;

    // Deduplicate watch directories so we don't register the same directory twice
    // (e.g. when cert and key files share a parent directory).
    let unique_dirs: HashSet<PathBuf> = watch_dirs.into_iter().collect();
    for dir in &unique_dirs {
        watcher.watch(dir, RecursiveMode::NonRecursive)?;
    }

    tokio::spawn(async move {
        // Move watcher into the task to keep it alive for the task's lifetime.
        let _watcher = watcher;
        let debounce_duration = Duration::from_millis(WATCHER_DEBOUNCE_MS);
        let mut debounce_timer: Option<tokio::time::Instant> = None;

        loop {
            tokio::select! {
                Some(event) = rx.recv() => {
                    // An event is relevant if it touches one of our watched paths.
                    // We compare both canonical paths and filenames to handle atomic
                    // writes that temporarily change the inode (e.g. rename-over).
                    let relevant = event.paths.iter().any(|p| {
                        let canonical = p.canonicalize().unwrap_or_else(|_| p.clone());
                        watched_paths.iter().any(|watched| {
                            canonical == *watched || p.file_name() == watched.file_name()
                        })
                    });

                    if relevant && matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                        debounce_timer = Some(tokio::time::Instant::now() + debounce_duration);
                    }
                }
                _ = async {
                    if let Some(deadline) = debounce_timer {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if debounce_timer.is_some() => {
                    debounce_timer = None;
                    on_change();
                }
            }
        }
    });

    Ok(())
}

/// How many events of a watched tree are buffered before the OS watcher's
/// thread waits for the consumer. While it waits the kernel queues events,
/// and when its queue overflows the consumer is told to rescan
/// ([`Event::need_rescan`]), so nothing is lost silently.
pub const TREE_CHANNEL_CAPACITY: usize = 1024;

/// Watch everything under `root`, directories created later included, and
/// receive every event as it happens, undebounced.
///
/// The events stop when the returned watcher is dropped. A failure the OS
/// watcher reports is passed on as an event asking for a rescan.
pub fn watch_tree(
    root: &Path,
) -> Result<
    (
        notify::RecommendedWatcher,
        tokio::sync::mpsc::Receiver<Event>,
    ),
    notify::Error,
> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(TREE_CHANNEL_CAPACITY);
    let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        let event = res
            .unwrap_or_else(|_| Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan));
        // The receiver is gone only once the consumer stopped.
        let _ = tx.blocking_send(event);
    })?;
    watcher.watch(root, RecursiveMode::Recursive)?;
    Ok((watcher, rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn test_watcher_triggers_callback_on_file_change() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("watched.toml");
        std::fs::write(&watched, "initial").unwrap();

        let call_count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&call_count);

        start_file_watcher(
            vec![watched.clone()],
            vec![dir.path().to_path_buf()],
            move || {
                cc.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

        // Modify the file and wait past the debounce window
        std::fs::write(&watched, "changed").unwrap();
        tokio::time::sleep(Duration::from_millis(WATCHER_DEBOUNCE_MS + 300)).await;

        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "callback should be called exactly once"
        );
    }

    #[tokio::test]
    async fn test_watcher_debounce_collapses_rapid_writes() {
        let dir = tempfile::tempdir().unwrap();
        let watched = dir.path().join("config.toml");
        std::fs::write(&watched, "v0").unwrap();

        let call_count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&call_count);

        start_file_watcher(
            vec![watched.clone()],
            vec![dir.path().to_path_buf()],
            move || {
                cc.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

        // Write several times in quick succession within the debounce window
        for i in 1..=4 {
            std::fs::write(&watched, format!("v{i}")).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Wait for debounce to settle
        tokio::time::sleep(Duration::from_millis(WATCHER_DEBOUNCE_MS + 300)).await;

        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "rapid writes should be debounced into a single callback"
        );
    }
}
