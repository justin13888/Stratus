//! A share's change feed: Server-Sent Events naming the nodes whose cached
//! state a client should drop.
//!
//! Each share's tree is watched (`watcher::watch_tree`) while the server
//! runs. An event for an entry the node index holds is sent as `changed` for
//! that node; one that adds, removes or renames an entry is also sent for
//! its directory, whose children changed. An entry found gone is retired, as
//! a request finding it gone would, which moves the share's epoch. Entries no
//! client has reached have no ID, so nothing is sent for them: no client can
//! hold anything of them to invalidate.
//!
//! Every connection opens with `reset`, since the client may have missed
//! anything before it, and gets another whenever it falls too far behind
//! or the watcher lost events. No event has an ID, so there is no
//! `Last-Event-ID` to resume from: reconnecting is a reset.

use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kynos::prelude::*;
use kynos::response::stream::Stream;
use kynos::response::stream::sse::{Event, KeepAlive, Sse, TaggedEvent};
use kynos::server::lifecycle::Draining;
use notify::EventKind;
use notify::event::ModifyKind;
use serde::Serialize;
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use super::index::{self, NodeId};
use super::{NodeError, Share};
use crate::auth::AccessToken;
use crate::config;
use crate::db::Store;
use crate::errors::ShareError;
use crate::shares::{LocalShares, ShareRoot, record_share_request};
use crate::vfs::beneath::{self, Kind, Root};

/// How many changes a subscriber may fall behind before it is sent a
/// `reset` in place of what it missed.
const BACKLOG: usize = 1024;

/// How often an idle feed sends a comment, so no proxy reaps it.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// One thing a client should do about what it cached of the share.
#[derive(Debug, Clone, PartialEq, Eq, Schema, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// The node changed: its contents, its metadata, or, for a directory,
    /// its children. Drop what is cached of it.
    Changed {
        /// The node's ID.
        node: String,
        /// The share's index epoch after the change.
        epoch: u64,
    },
    /// Changes may have been missed. Revalidate everything cached of the
    /// share, and re-resolve IDs from before `epoch`.
    Reset {
        /// The share's index epoch now.
        epoch: u64,
    },
}

/// One share's feed.
struct Feed {
    sender: broadcast::Sender<Change>,
    /// Whether the share's tree is being watched; a feed that is not would
    /// never send a change.
    watched: AtomicBool,
}

/// Every share's feed.
#[derive(Clone)]
pub struct Feeds(Arc<HashMap<String, Feed>>);

impl Feeds {
    /// A feed for each of `shares`, none of them watched yet.
    pub fn new<'a>(shares: impl IntoIterator<Item = &'a String>) -> Self {
        Self(Arc::new(
            shares
                .into_iter()
                .map(|name| {
                    let feed = Feed {
                        sender: broadcast::channel(BACKLOG).0,
                        watched: AtomicBool::new(false),
                    };
                    (name.clone(), feed)
                })
                .collect(),
        ))
    }
}

/// What keeps the shares' trees watched: drop it and the feeds stop.
#[must_use = "the watchers stop when this is dropped"]
pub struct Watching(#[allow(dead_code)] Vec<notify::RecommendedWatcher>);

/// Start watching every share's tree for its feed. A share whose tree cannot
/// be watched is logged, and its feed refused.
pub fn watch(state: &LocalShares) -> Watching {
    let mut watchers = Vec::new();
    for (name, share) in state.shares.iter() {
        let Some(feed) = state.feeds.0.get(name) else {
            continue;
        };
        match crate::watcher::watch_tree(&share.path) {
            Ok((watcher, events)) => {
                feed.watched.store(true, Ordering::Release);
                tokio::spawn(relay(
                    name.clone(),
                    share.clone(),
                    state.store.clone(),
                    feed.sender.clone(),
                    events,
                ));
                watchers.push(watcher);
                info!("Watching share '{}' for its change feed", name);
            }
            Err(e) => error!(
                "Cannot watch share '{}': its change feed is unavailable: {}",
                name, e
            ),
        }
    }
    Watching(watchers)
}

/// Turn the share's filesystem events into changes, for as long as they
/// come.
async fn relay(
    name: String,
    share: config::Share,
    store: Arc<Store>,
    sender: broadcast::Sender<Change>,
    mut events: tokio::sync::mpsc::Receiver<notify::Event>,
) {
    while let Some(event) = events.recv().await {
        let (share_name, path, index_store) = (name.clone(), share.path.clone(), store.clone());
        let changes = tokio::task::spawn_blocking(move || {
            changes_of(&share_name, &path, &index_store, &event)
        })
        .await;
        match changes {
            Ok(Ok(changes)) => {
                for change in changes {
                    // No subscriber is no one to tell.
                    let _ = sender.send(change);
                }
            }
            Ok(Err(e)) => {
                warn!("Failed to relay a change: {}", e);
                if let Ok(epoch) = store.transaction(|tx| index::epoch(tx, &name)) {
                    let _ = sender.send(Change::Reset { epoch });
                }
            }
            Err(e) => error!("The change relay failed to run: {}", e),
        }
    }
}

/// The changes `event`, on the tree of the share `name` at `root`, means.
fn changes_of(
    name: &str,
    root: &FsPath,
    store: &Store,
    event: &notify::Event,
) -> Result<Vec<Change>, crate::db::DbError> {
    if event.need_rescan() {
        let epoch = store.transaction(|tx| index::epoch(tx, name))?;
        return Ok(vec![Change::Reset { epoch }]);
    }
    // Adding, removing or renaming an entry changes its directory too.
    let structural = match event.kind {
        EventKind::Access(_) => return Ok(Vec::new()),
        EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Metadata(_)) => false,
        _ => true,
    };
    let opened = Root::open(root).ok();
    let mut changed: Vec<NodeId> = Vec::new();
    let epoch = store.transaction(|tx| {
        for path in &event.paths {
            let Some(names) = relative_names(root, path) else {
                continue;
            };
            // Walk the index down the path, as far as it reaches.
            let mut ids = vec![index::root(tx, name)?];
            for component in &names {
                match index::find_child(tx, *ids.last().expect("never empty"), component)? {
                    Some(id) => ids.push(id),
                    None => break,
                }
            }
            let parent =
                (ids.len() >= names.len() && !names.is_empty()).then(|| ids[names.len() - 1]);
            if ids.len() == names.len() + 1 {
                let node = ids[names.len()];
                let served = opened.as_ref().map(|root| root.stat(&names));
                match served {
                    Some(Ok(meta)) if meta.kind != Kind::Other => changed.push(node),
                    Some(Err(e)) if !beneath::is_gone(&e) => changed.push(node),
                    None => changed.push(node),
                    // Gone, or no longer an entry the API serves.
                    Some(_) => {
                        index::retire(tx, name, node)?;
                        if let Some(parent) = parent {
                            changed.push(parent);
                        }
                    }
                }
            }
            if structural && let Some(parent) = parent {
                changed.push(parent);
            }
        }
        index::epoch(tx, name)
    })?;
    changed.sort_unstable();
    changed.dedup();
    Ok(changed
        .into_iter()
        .map(|node| Change::Changed {
            node: node.to_string(),
            epoch,
        })
        .collect())
}

/// The names leading from the share's root at `root` to `path`, if `path`
/// is under it.
fn relative_names(root: &FsPath, path: &FsPath) -> Option<Vec<Vec<u8>>> {
    use std::os::unix::ffi::OsStrExt;
    path.strip_prefix(root)
        .ok()?
        .components()
        .map(|c| match c {
            std::path::Component::Normal(name) => Some(name.as_bytes().to_vec()),
            _ => None,
        })
        .collect()
}

/// Streams the share's changes as Server-Sent Events.
///
/// The first event is always `reset`. A client that reconnects has missed
/// what happened in between, so it starts again from a `reset`.
#[kynos::get("/shares/{share}/changes")]
pub async fn watch_changes(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(root): Path<ShareRoot>,
    draining: Draining,
) -> Result<Sse<impl Stream<Item = TaggedEvent<Change>> + Send + 'static>, NodeError> {
    let result = subscribe(&state, &caller.user, &root.share);
    record_share_request(&state, &root.share, 0, result.is_ok());
    let (share, mut changes) = result?;
    let first = share.epoch()?;
    let events = async_stream::stream! {
        yield Event::tagged(Change::Reset { epoch: first });
        loop {
            match changes.recv().await {
                Ok(change) => yield Event::tagged(change),
                Err(broadcast::error::RecvError::Lagged(_)) => match share.epoch() {
                    Ok(epoch) => yield Event::tagged(Change::Reset { epoch }),
                    Err(_) => break,
                },
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    };
    Ok(Sse::new(events)
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .end_on_shutdown(draining))
}

/// Subscribe the caller to the share's changes, if they may read it and its
/// tree is watched.
fn subscribe(
    state: &LocalShares,
    user: &crate::auth::User,
    name: &str,
) -> Result<(Share, broadcast::Receiver<Change>), NodeError> {
    let share = Share::authorize(state, user, name)?;
    let feed = state.feeds.0.get(name).ok_or(ShareError::Internal)?;
    if !feed.watched.load(Ordering::Acquire) {
        return Err(NodeError::FeedUnavailable);
    }
    // Subscribed before the opening `reset` reads the epoch, so nothing
    // after it is missed.
    Ok((share, feed.sender.subscribe()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use kynos::http::StatusCode;
    use kynos::test::{TestClient, TestStream};
    use serde::Deserialize;

    use super::*;
    use crate::middleware::MiddlewareConfig;
    use crate::shares::authz;
    use crate::test_utils::share_at;

    #[derive(Debug, Deserialize)]
    struct Got {
        id: String,
        epoch: u64,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Sent {
        Changed { node: String, epoch: u64 },
        Reset { epoch: u64 },
    }

    /// A client of share `s` over `dir`, which alice may read, and the
    /// watchers of its tree where `watched`.
    fn client(dir: &FsPath, watched: bool) -> (TestClient<crate::App>, Option<Watching>) {
        let auth = crate::auth::testing::service(None, None);
        let token = auth.sign_in_as("alice", &[]);
        let target = authz::TargetName::parse("user:alice").unwrap();
        authz::change_grants(auth.store(), |tx, audit| {
            authz::set(
                tx,
                audit,
                &authz::Actor::Cli { uid: 0 },
                "s",
                &target,
                authz::Access::Read,
                0,
            )
        })
        .unwrap()
        .unwrap();
        let shares = HashMap::from([("s".to_string(), share_at(dir))]);
        let app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        let watching = watched.then(|| watch(&app.shares));
        let router = crate::router(&MiddlewareConfig::default(), 1024).unwrap();
        let client = TestClient::new(router.build(app).unwrap())
            .with_default_header("authorization", &format!("Bearer {token}"));
        (client, watching)
    }

    async fn get(client: &TestClient<crate::App>, uri: &str) -> Got {
        let response = client.get(uri).send().await;
        response.assert_status(StatusCode::OK);
        response.json()
    }

    /// Read events until one says `node` changed, failing after 10 seconds.
    async fn changed(stream: &mut TestStream<'_>, node: &str) -> u64 {
        let wait = async {
            loop {
                let event = stream.next_event().await.expect("the feed ended");
                if let Sent::Changed { node: n, epoch } = event.json()
                    && n == node
                {
                    assert_eq!(event.event.as_deref(), Some("changed"));
                    return epoch;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), wait)
            .await
            .expect("no change was sent for the node")
    }

    #[tokio::test]
    async fn test_sends_the_changes_of_reached_nodes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "a").unwrap();
        let (client, _watching) = client(dir.path(), true);
        let root = get(&client, "/shares/s/root").await;
        let a = get(
            &client,
            &format!("/shares/s/nodes/{}/children/a.txt", root.id),
        )
        .await;

        let mut stream = client.get("/shares/s/changes").send_streaming().await;
        assert_eq!(stream.status(), StatusCode::OK);
        let first = stream.next_event().await.unwrap();
        assert_eq!(first.event.as_deref(), Some("reset"));
        assert_eq!(first.json::<Sent>(), Sent::Reset { epoch: a.epoch });

        // A write changes the file.
        std::fs::write(dir.path().join("a.txt"), "changed").unwrap();
        changed(&mut stream, &a.id).await;
        // A new entry changes its directory.
        std::fs::write(dir.path().join("b.txt"), "b").unwrap();
        changed(&mut stream, &root.id).await;
        // A removed entry changes its directory, and its ID is retired.
        std::fs::remove_file(dir.path().join("a.txt")).unwrap();
        let epoch = changed(&mut stream, &root.id).await;
        let response = client
            .get(&format!("/shares/s/nodes/{}", a.id))
            .send()
            .await;
        response.assert_status(StatusCode::GONE);
        assert!(response.json_at::<u64>("/epoch") >= epoch);
        drop(stream);
        client.assert_conformance();
    }

    /// A share whose tree is not watched refuses its feed rather than sending
    /// nothing forever.
    #[tokio::test]
    async fn test_an_unwatched_share_refuses_its_feed() {
        let dir = tempfile::tempdir().unwrap();
        let (client, _) = client(dir.path(), false);
        client
            .get("/shares/s/changes")
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE);
        client
            .get("/shares/nope/changes")
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client.assert_conformance();
    }

    #[test]
    fn test_relative_names_stay_under_the_root() {
        let root = FsPath::new("/srv/share");
        assert_eq!(
            relative_names(root, FsPath::new("/srv/share/a/b")),
            Some(vec![b"a".to_vec(), b"b".to_vec()])
        );
        assert_eq!(relative_names(root, root), Some(vec![]));
        assert_eq!(relative_names(root, FsPath::new("/srv/other/a")), None);
        assert_eq!(relative_names(root, FsPath::new("/srv/share/../x")), None);
    }
}
