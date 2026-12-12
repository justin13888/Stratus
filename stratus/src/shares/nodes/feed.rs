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
//! The home share's tree is the homes' folder, but each home is a tree of
//! its own in the node index, so its feed sends a subscriber the changes of
//! their own home and nobody else's. Events in a tree nobody is subscribed
//! to are dropped before they reach the state store.
//!
//! Every connection opens with `reset`, since the client may have missed
//! anything before it, and gets another whenever it falls too far behind
//! or the watcher lost events. No event has an ID, so there is no
//! `Last-Event-ID` to resume from: reconnecting is a reset.

use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
#[derive(Default)]
struct Feed {
    /// The channel of each tree of the share that has been subscribed to,
    /// by its index key (`super::index_key`): the share's name, or for the
    /// home share each home's, so nobody is sent another user's changes.
    channels: Mutex<HashMap<String, broadcast::Sender<Change>>>,
    /// Whether the share's tree is being watched; a feed that is not would
    /// never send a change.
    watched: AtomicBool,
}

impl Feed {
    /// Subscribe to the tree `key`.
    fn subscribe(&self, key: &str) -> broadcast::Receiver<Change> {
        let mut channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        match channels.get(key) {
            Some(sender) => sender.subscribe(),
            None => {
                let (sender, receiver) = broadcast::channel(BACKLOG);
                channels.insert(key.to_string(), sender);
                receiver
            }
        }
    }

    /// The channel of the tree `key`, if anyone is subscribed to it now.
    fn subscribed(&self, key: &str) -> Option<broadcast::Sender<Change>> {
        let channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        channels
            .get(key)
            .filter(|sender| sender.receiver_count() > 0)
            .cloned()
    }

    /// Every tree of the share someone is subscribed to now, and its channel.
    fn all_subscribed(&self) -> Vec<(String, broadcast::Sender<Change>)> {
        let channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        channels
            .iter()
            .filter(|(_, sender)| sender.receiver_count() > 0)
            .map(|(key, sender)| (key.clone(), sender.clone()))
            .collect()
    }
}

/// Every share's feed.
#[derive(Clone)]
pub struct Feeds(Arc<HashMap<String, Arc<Feed>>>);

impl Feeds {
    /// A feed for each of `shares`, none of them watched yet.
    pub fn new<'a>(shares: impl IntoIterator<Item = &'a String>) -> Self {
        Self(Arc::new(
            shares
                .into_iter()
                .map(|name| (name.clone(), Arc::default()))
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
                    feed.clone(),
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
///
/// An event is relayed only to the trees it touches that someone is
/// subscribed to: a tree nobody watches costs no store transaction, and a
/// home's changes reach only its own subscribers. What the relay would have
/// retired in a tree nobody watches is retired by the first request that
/// finds it gone.
async fn relay(
    name: String,
    share: config::Share,
    store: Arc<Store>,
    feed: Arc<Feed>,
    mut events: tokio::sync::mpsc::Receiver<notify::Event>,
) {
    let event_trees = |event: &notify::Event| -> Vec<(String, broadcast::Sender<Change>)> {
        if event.need_rescan() {
            return feed.all_subscribed();
        }
        trees(&name, &share, event)
            .into_iter()
            .filter_map(|key| feed.subscribed(&key).map(|sender| (key, sender)))
            .collect()
    };
    while let Some(event) = events.recv().await {
        let event = Arc::new(event);
        for (key, sender) in event_trees(&event) {
            let root = tree_root(&name, &share, &key);
            let (tree, index_store, event) = (key.clone(), store.clone(), event.clone());
            let changes =
                tokio::task::spawn_blocking(move || changes_of(&tree, &root, &index_store, &event))
                    .await;
            match changes {
                Ok(Ok(changes)) => {
                    for change in changes {
                        // A subscriber gone since is no one to tell.
                        let _ = sender.send(change);
                    }
                }
                Ok(Err(e)) => {
                    warn!("Failed to relay a change: {}", e);
                    if let Ok(epoch) = store.transaction(|tx| index::epoch(tx, &key)) {
                        let _ = sender.send(Change::Reset { epoch });
                    }
                }
                Err(e) => error!("The change relay failed to run: {}", e),
            }
        }
    }
}

/// The index keys of the trees of the share `name` that `event` touches:
/// the share itself, or for the home share each home a path is in.
fn trees(name: &str, share: &config::Share, event: &notify::Event) -> Vec<String> {
    if !share.homes {
        return vec![name.to_string()];
    }
    let mut keys: Vec<String> = event
        .paths
        .iter()
        .filter_map(|path| {
            match path.strip_prefix(&share.path).ok()?.components().next()? {
                // A folder whose name is not text is no user's home.
                std::path::Component::Normal(home) => Some(super::home_key(name, home.to_str()?)),
                _ => None,
            }
        })
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Where the tree with the index key `key` of the share `name` is.
fn tree_root(name: &str, share: &config::Share, key: &str) -> std::path::PathBuf {
    match key
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        Some(home) if share.homes => share.path.join(home),
        _ => share.path.clone(),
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
    let result = subscribe(&state, &caller.user, &root.share).await;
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
async fn subscribe(
    state: &LocalShares,
    user: &crate::auth::User,
    name: &str,
) -> Result<(Share, broadcast::Receiver<Change>), NodeError> {
    let share = Share::authorize(state, user, name).await?;
    let feed = state.feeds.0.get(name).ok_or(ShareError::Internal)?;
    if !feed.watched.load(Ordering::Acquire) {
        return Err(NodeError::FeedUnavailable);
    }
    // Subscribed before the opening `reset` reads the epoch, so nothing
    // after it is missed.
    let changes = feed.subscribe(&share.key);
    Ok((share, changes))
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

    /// A client of share `s` over `dir`, which alice may read, the watchers
    /// of its tree where `watched`, and the server's feeds.
    fn client(dir: &FsPath, watched: bool) -> (TestClient<crate::App>, Option<Watching>, Feeds) {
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
        let feeds = app.shares.feeds.clone();
        let router = crate::router(&MiddlewareConfig::default(), 1024).unwrap();
        let client = TestClient::new(router.build(app).unwrap())
            .with_default_header("authorization", &format!("Bearer {token}"));
        (client, watching, feeds)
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
        let (client, _watching, _) = client(dir.path(), true);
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
        let (client, _, _) = client(dir.path(), false);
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

    /// A rename changes the directory, and the relay retires the ID the old
    /// name had.
    #[tokio::test]
    async fn test_a_rename_changes_the_directory_and_retires_the_old_id() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "a").unwrap();
        let (client, _watching, _) = client(dir.path(), true);
        let root = get(&client, "/shares/s/root").await;
        let a = get(
            &client,
            &format!("/shares/s/nodes/{}/children/a.txt", root.id),
        )
        .await;
        let mut stream = client.get("/shares/s/changes").send_streaming().await;
        assert_eq!(
            stream.next_event().await.unwrap().event.as_deref(),
            Some("reset")
        );

        std::fs::rename(dir.path().join("a.txt"), dir.path().join("c.txt")).unwrap();
        // The directory changes once the old name's ID is retired, which
        // moves the epoch past the one `a` was read at.
        while changed(&mut stream, &root.id).await <= a.epoch {}
        drop(stream);
        let response = client
            .get(&format!("/shares/s/nodes/{}", a.id))
            .send()
            .await;
        response.assert_status(StatusCode::GONE);
    }

    /// A subscriber that falls more than the backlog behind is sent a
    /// `reset` in place of what it missed.
    #[tokio::test]
    async fn test_a_subscriber_that_falls_behind_is_reset() {
        let dir = tempfile::tempdir().unwrap();
        let (client, _watching, feeds) = client(dir.path(), true);
        let mut stream = client.get("/shares/s/changes").send_streaming().await;
        let first = stream.next_event().await.unwrap();
        assert_eq!(first.event.as_deref(), Some("reset"));

        let sender = feeds.0["s"].subscribed("s").expect("the stream subscribed");
        for _ in 0..=BACKLOG {
            sender
                .send(Change::Changed {
                    node: "missed".to_string(),
                    epoch: 0,
                })
                .unwrap();
        }
        let next = stream.next_event().await.unwrap();
        assert_eq!(next.event.as_deref(), Some("reset"));
        assert_eq!(next.json::<Sent>(), first.json::<Sent>());
    }

    /// A relay of the share `name`'s events, over a store of its own.
    struct Relayed {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        feed: Arc<Feed>,
        events: tokio::sync::mpsc::Sender<notify::Event>,
    }

    fn relayed(name: &str, share: config::Share) -> Relayed {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("stratus.db")).unwrap());
        let feed = Arc::<Feed>::default();
        let (events, received) = tokio::sync::mpsc::channel(16);
        tokio::spawn(relay(
            name.to_string(),
            share,
            store.clone(),
            feed.clone(),
            received,
        ));
        Relayed {
            _dir: dir,
            store,
            feed,
            events,
        }
    }

    async fn next(changes: &mut broadcast::Receiver<Change>) -> Change {
        tokio::time::timeout(Duration::from_secs(10), changes.recv())
            .await
            .expect("no change was sent")
            .expect("the feed ended")
    }

    fn created(path: std::path::PathBuf) -> notify::Event {
        notify::Event::new(EventKind::Create(notify::event::CreateKind::File)).add_path(path)
    }

    /// A home's subscribers are sent its changes and nobody else's, and a
    /// home nobody subscribes to costs the store nothing.
    #[tokio::test]
    async fn test_a_home_is_sent_only_its_own_changes() {
        let homes = tempfile::tempdir().unwrap();
        for home in ["alice", "bob", "carol"] {
            std::fs::create_dir(homes.path().join(home)).unwrap();
        }
        let share = config::Share {
            path: homes.path().to_path_buf(),
            homes: true,
            volume: homes.path().to_path_buf(),
        };
        let relayed = relayed("home", share);
        let alice_root = relayed
            .store
            .transaction(|tx| index::root(tx, "home/alice"))
            .unwrap();
        let mut alice = relayed.feed.subscribe("home/alice");
        let mut bob = relayed.feed.subscribe("home/bob");

        for home in ["carol", "alice"] {
            let path = homes.path().join(home).join("new.txt");
            relayed.events.send(created(path)).await.unwrap();
        }
        match next(&mut alice).await {
            Change::Changed { node, .. } => assert_eq!(node, alice_root.to_string()),
            reset => panic!("expected alice's root to change, got {reset:?}"),
        }
        assert!(matches!(
            bob.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        let indexed: i64 = relayed
            .store
            .transaction(|tx| {
                tx.query_row(
                    "SELECT count(*) FROM nodes WHERE share <> 'home/alice'",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(indexed, 0, "no tree nobody subscribes to was indexed");
    }

    /// Events the watcher lost reset every tree someone is subscribed to.
    #[tokio::test]
    async fn test_a_rescan_resets_every_subscribed_tree() {
        let homes = tempfile::tempdir().unwrap();
        let share = config::Share {
            path: homes.path().to_path_buf(),
            homes: true,
            volume: homes.path().to_path_buf(),
        };
        let relayed = relayed("home", share);
        let mut alice = relayed.feed.subscribe("home/alice");
        let mut bob = relayed.feed.subscribe("home/bob");
        let rescan = notify::Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan);
        relayed.events.send(rescan).await.unwrap();
        for changes in [&mut alice, &mut bob] {
            assert!(matches!(next(changes).await, Change::Reset { .. }));
        }
    }

    #[test]
    fn test_trees_are_the_share_or_each_home_touched() {
        let share = config::Share {
            path: "/srv/homes".into(),
            homes: true,
            volume: "/srv".into(),
        };
        let event = |paths: &[&str]| {
            paths
                .iter()
                .fold(notify::Event::new(EventKind::Any), |event, path| {
                    event.add_path(path.into())
                })
        };
        assert_eq!(
            trees(
                "home",
                &share,
                &event(&["/srv/homes/bob/a", "/srv/homes/alice", "/srv/homes/bob/b"])
            ),
            vec!["home/alice".to_string(), "home/bob".to_string()]
        );
        assert!(trees("home", &share, &event(&["/srv/homes", "/srv/other/x"])).is_empty());
        assert_eq!(
            tree_root("home", &share, "home/bob"),
            FsPath::new("/srv/homes/bob")
        );
        let plain = share_at(FsPath::new("/srv/s"));
        assert_eq!(
            trees("s", &plain, &event(&["/srv/s/a"])),
            vec!["s".to_string()]
        );
        assert_eq!(tree_root("s", &plain, "s"), FsPath::new("/srv/s"));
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
