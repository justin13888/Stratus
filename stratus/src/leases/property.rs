//! The lease manager against a model of what it promises (#20): many
//! simulated clients acquire, renew, release and write, pausing for random
//! spans and living through server restarts, and every answer the manager
//! gives is the one the model predicts.
//!
//! The model keeps its own clock, which restarts do not reset, and its own
//! record of every lease granted. Whatever the manager answers, no write is
//! accepted under a lease the model holds expired, released or voided by a
//! restart, and no two leases that exclude each other are ever live at once,
//! so there are never two writers.

use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;

use super::*;

/// How long a lease lives here, in milliseconds.
const TTL: u64 = 1_000;

/// How many clients there are; each is a user of its own.
const CLIENTS: usize = 4;

/// How many live leases a client may hold: few, so clients that abandon
/// leases by asking again run into the bound.
const MAX_HELD: u64 = 3;

/// The tree leased: the share's root, a directory `a` holding the files
/// `a/x` and `a/y`, and a file `z` in the root.
const PARENTS: [Option<usize>; 5] = [None, Some(0), Some(1), Some(1), Some(0)];
const NODES: usize = PARENTS.len();

/// The index key of the share.
const SHARE: &str = "s";

/// A clock the test moves by hand.
struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
enum Op {
    Acquire {
        client: usize,
        node: usize,
        exclusive: bool,
    },
    Renew {
        client: usize,
    },
    Release {
        client: usize,
    },
    /// Write under the lease the client holds, with its token or, if
    /// `older`, one below it.
    Write {
        client: usize,
        older: bool,
    },
    /// Nothing happens for a while: a client stalls, or the network does.
    Pause {
        millis: u64,
    },
    Restart,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..CLIENTS, 0..NODES, any::<bool>())
            .prop_map(|(client, node, exclusive)| Op::Acquire { client, node, exclusive }),
        3 => (0..CLIENTS).prop_map(|client| Op::Renew { client }),
        1 => (0..CLIENTS).prop_map(|client| Op::Release { client }),
        4 => (0..CLIENTS, prop::bool::weighted(0.2))
            .prop_map(|(client, older)| Op::Write { client, older }),
        // Short stalls, and ones past a lease's life.
        3 => (0..2 * TTL).prop_map(|millis| Op::Pause { millis }),
        1 => Just(Op::Restart),
    ]
}

/// A lease the model knows was granted.
struct Window {
    id: LeaseId,
    client: usize,
    node: usize,
    mode: Mode,
    /// The server process that granted it.
    process: u32,
    /// When, on the model's clock, it stops being live.
    end: u64,
    released: bool,
}

/// What a client believes it holds. It learns of nothing it is not told: a
/// lease that expired or was voided by a restart is still held here.
#[derive(Clone, Copy)]
struct Held {
    id: LeaseId,
    node: usize,
    mode: Mode,
    token: Option<u64>,
}

fn is_ancestor(dir: usize, mut node: usize) -> bool {
    while let Some(parent) = PARENTS[node] {
        if parent == dir {
            return true;
        }
        node = parent;
    }
    false
}

/// Whether a lease of `a` and one of `b` may never be live at once.
fn excludes((a, a_mode): (usize, Mode), (b, b_mode): (usize, Mode)) -> bool {
    if a == b {
        return a_mode == Mode::Exclusive || b_mode == Mode::Exclusive;
    }
    a_mode == Mode::Exclusive
        && b_mode == Mode::Exclusive
        && (is_ancestor(a, b) || is_ancestor(b, a))
}

struct Model {
    store: Arc<Store>,
    ids: Vec<NodeId>,
    leases: Leases,
    clock: Arc<ManualClock>,
    /// The model's clock, which runs on across restarts.
    now: u64,
    /// The current process, and when on the model's clock it started.
    process: u32,
    started: u64,
    windows: Vec<Window>,
    held: [Option<Held>; CLIENTS],
    /// The newest fencing token issued for each node.
    newest: [u64; NODES],
    /// The token of the last write accepted to each node.
    written: [u64; NODES],
}

impl Model {
    fn new(store: Arc<Store>) -> Self {
        let ids = store
            .transaction(|tx| {
                let mut ids = vec![index::root(tx, SHARE)?];
                for (node, parent) in PARENTS.iter().enumerate().skip(1) {
                    let parent = ids[parent.expect("only the root has no parent")];
                    ids.push(index::child(tx, SHARE, parent, format!("n{node}").as_bytes())?);
                }
                for client in 0..CLIENTS {
                    tx.execute(
                        "INSERT INTO users (id, iss, sub, created_at) VALUES (?1, 'https://idp', ?2, 0)",
                        params![holder(client), format!("c{client}")],
                    )?;
                }
                Ok(ids)
            })
            .unwrap();
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        Self {
            leases: manager(&store, &clock),
            store,
            ids,
            clock,
            now: 0,
            process: 0,
            started: 0,
            windows: Vec::new(),
            held: [None; CLIENTS],
            newest: [0; NODES],
            written: [0; NODES],
        }
    }

    fn live(&self, window: &Window) -> bool {
        window.process == self.process && !window.released && self.now < window.end
    }

    fn window(&mut self, id: LeaseId) -> &mut Window {
        self.windows
            .iter_mut()
            .find(|w| w.id == id)
            .expect("every lease a client holds was granted")
    }

    /// No two live leases exclude each other.
    fn assert_no_two_writers(&self) {
        let live: Vec<&Window> = self.windows.iter().filter(|w| self.live(w)).collect();
        for (i, a) in live.iter().enumerate() {
            for b in &live[i + 1..] {
                assert!(
                    !excludes((a.node, a.mode), (b.node, b.mode)),
                    "{:?} on {} and {:?} on {} are live at once",
                    a.mode,
                    a.node,
                    b.mode,
                    b.node
                );
            }
        }
    }

    fn apply(&mut self, op: Op) {
        match op {
            Op::Acquire {
                client,
                node,
                exclusive,
            } => {
                let mode = if exclusive {
                    Mode::Exclusive
                } else {
                    Mode::Shared
                };
                let blocked = self
                    .windows
                    .iter()
                    .any(|w| self.live(w) && excludes((w.node, w.mode), (node, mode)));
                let got = self
                    .leases
                    .acquire(SHARE, self.ids[node], holder(client), mode)
                    .unwrap();
                if mode == Mode::Exclusive && PARENTS[node].is_none() {
                    assert_eq!(got, Err(Refusal::Root));
                    return;
                }
                let held = self
                    .windows
                    .iter()
                    .filter(|w| w.client == client && self.live(w))
                    .count();
                if held as u64 >= MAX_HELD {
                    assert_eq!(got, Err(Refusal::TooMany), "client {client} holds {held}");
                    return;
                }
                if blocked {
                    assert_eq!(got, Err(Refusal::Conflict), "{mode:?} on {node}");
                    return;
                }
                let grant = got.unwrap_or_else(|e| panic!("{mode:?} on {node} refused: {e}"));
                assert_eq!((grant.node, grant.mode), (self.ids[node], mode));
                assert_eq!(grant.ttl, Duration::from_millis(TTL));
                match (mode, grant.fencing_token) {
                    (Mode::Shared, None) => {}
                    (Mode::Exclusive, Some(token)) => {
                        assert!(token > self.newest[node], "fencing token went backwards");
                        self.newest[node] = token;
                    }
                    (mode, token) => panic!("a {mode:?} lease carried the token {token:?}"),
                }
                self.windows.push(Window {
                    id: grant.id,
                    client,
                    node,
                    mode,
                    process: self.process,
                    end: self.now + TTL,
                    released: false,
                });
                // A client asking again abandons what it held, unreleased.
                self.held[client] = Some(Held {
                    id: grant.id,
                    node,
                    mode,
                    token: grant.fencing_token,
                });
            }
            Op::Renew { client } => {
                let Some(held) = self.held[client] else {
                    return;
                };
                let got = self.leases.renew(SHARE, held.id, holder(client)).unwrap();
                let now = self.now;
                if self.live(self.windows.iter().find(|w| w.id == held.id).unwrap()) {
                    let grant = got.expect("a live lease is renewed");
                    assert_eq!(grant.fencing_token, held.token, "renewal keeps the token");
                    self.window(held.id).end = now + TTL;
                } else {
                    assert_eq!(got, Err(Refusal::Gone));
                }
            }
            Op::Release { client } => {
                let Some(held) = self.held[client].take() else {
                    return;
                };
                let got = self.leases.release(SHARE, held.id, holder(client)).unwrap();
                if self.live(self.windows.iter().find(|w| w.id == held.id).unwrap()) {
                    assert_eq!(got, Ok(()));
                    self.window(held.id).released = true;
                } else {
                    assert_eq!(got, Err(Refusal::Gone));
                }
            }
            Op::Write { client, older } => {
                let Some(held) = self.held[client] else {
                    return;
                };
                let token = held.token.unwrap_or_default();
                let token = if older {
                    token.saturating_sub(1)
                } else {
                    token
                };
                let got = self
                    .leases
                    .check_write(SHARE, self.ids[held.node], held.id, holder(client), token)
                    .unwrap();
                let live = self.live(self.windows.iter().find(|w| w.id == held.id).unwrap());
                let expected = if !live || held.mode == Mode::Shared {
                    Err(Refusal::Gone)
                } else if token != self.newest[held.node] {
                    Err(Refusal::Fenced)
                } else {
                    Ok(())
                };
                assert_eq!(got, expected, "write to {} with token {token}", held.node);
                if got.is_ok() {
                    assert!(
                        token >= self.written[held.node],
                        "a write with an older token was accepted"
                    );
                    self.written[held.node] = token;
                }
            }
            Op::Pause { millis } => {
                self.now += millis;
                self.clock
                    .0
                    .store(self.now - self.started, Ordering::SeqCst);
            }
            Op::Restart => {
                // A new process: its own clock, from zero, and its own leases.
                self.process += 1;
                self.started = self.now;
                self.clock = Arc::new(ManualClock(AtomicU64::new(0)));
                self.leases = manager(&self.store, &self.clock);
            }
        }
        self.assert_no_two_writers();
    }
}

/// A lease manager on `clock`, as a new server process starts one.
fn manager(store: &Arc<Store>, clock: &Arc<ManualClock>) -> Leases {
    Leases::with_clock(store.clone(), clock.clone(), Duration::from_millis(TTL))
        .with_max_per_holder(MAX_HELD)
}

/// The user ID of `client`.
fn holder(client: usize) -> i64 {
    i64::try_from(client).unwrap() + 1
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn test_never_two_writers_nor_a_write_under_a_dead_lease(
        ops in prop::collection::vec(op(), 1..200),
    ) {
        // Every operation commits with an fsync; in memory they cost nothing,
        // where on a disk the cases would take minutes.
        let dir = tempfile::Builder::new()
            .tempdir_in("/dev/shm")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let store = Arc::new(Store::open(&dir.path().join("stratus.db")).unwrap());
        let mut model = Model::new(store);
        for op in ops {
            model.apply(op);
        }
    }
}
