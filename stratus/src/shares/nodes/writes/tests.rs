//! Ranged writes through the API: what is checked before a body is read,
//! what is acknowledged, and what a commit makes of it.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use kynos::http::StatusCode;
use kynos::test::{TestClient, TestResponse};
use serde::Deserialize;

use crate::leases::{Clock, Leases};
use crate::middleware::MiddlewareConfig;
use crate::shares::authz::{self, Access};
use crate::test_utils::share_at;

const OCTETS: &str = "application/octet-stream";

/// A server over the share `s` at `dir`, where each user named holds the
/// access given, with every user's token.
struct Server {
    client: TestClient<crate::App>,
    tokens: HashMap<String, String>,
}

impl Server {
    fn new(dir: &std::path::Path, grants: &[(&str, Access)], max_range: u64) -> Self {
        Self::with_leases(dir, grants, max_range, None)
    }

    /// [`Server::new`], with leases living `ttl` on `clock` where given.
    fn with_leases(
        dir: &std::path::Path,
        grants: &[(&str, Access)],
        max_range: u64,
        leases: Option<(Arc<dyn Clock>, Duration)>,
    ) -> Self {
        let auth = crate::auth::testing::service(None, None);
        let mut tokens = HashMap::new();
        for (user, level) in grants {
            tokens.insert(user.to_string(), auth.sign_in_as(user, &[]));
            let target = authz::TargetName::parse(&format!("user:{user}")).unwrap();
            authz::change_grants(auth.store(), |tx, audit| {
                authz::set(
                    tx,
                    audit,
                    &authz::Actor::Cli { uid: 0 },
                    "s",
                    &target,
                    *level,
                    0,
                )
            })
            .unwrap()
            .unwrap();
        }
        let shares = HashMap::from([("s".to_string(), share_at(dir))]);
        let mut app = crate::App::new(&shares, crate::metrics::MetricsHandle::detached(), auth);
        app.shares.max_range = max_range;
        if let Some((clock, ttl)) = leases {
            app.shares.leases = Leases::with_clock(app.shares.store.clone(), clock, ttl);
        }
        let router = crate::router(&MiddlewareConfig::default()).unwrap();
        Self {
            client: TestClient::new(router.build(app).unwrap()),
            tokens,
        }
    }

    /// A server where alice may write and bob may only read.
    fn alice_and_bob(dir: &std::path::Path) -> Self {
        Self::new(
            dir,
            &[("alice", Access::Write), ("bob", Access::Read)],
            1024,
        )
    }

    fn token(&self, user: &str) -> &str {
        &self.tokens[user]
    }

    async fn root(&self, user: &str) -> Got {
        let root = self
            .client
            .get("/shares/s/root")
            .bearer(self.token(user))
            .send()
            .await;
        root.assert_status(StatusCode::OK);
        root.json()
    }

    /// The entry `name` in the share's root.
    async fn lookup(&self, user: &str, name: &str) -> Got {
        let root = self.root(user).await;
        let found = self
            .client
            .get(&format!("/shares/s/nodes/{}/children/{name}", root.id))
            .bearer(self.token(user))
            .send()
            .await;
        found.assert_status(StatusCode::OK);
        found.json()
    }

    /// An exclusive lease on `node`, as `user`.
    async fn lease(&self, user: &str, node: &str) -> Lease {
        let granted = self
            .client
            .post(&format!("/shares/s/nodes/{node}/leases"))
            .bearer(self.token(user))
            .json(&serde_json::json!({ "mode": "exclusive" }))
            .send()
            .await;
        granted.assert_status(StatusCode::CREATED);
        granted.json()
    }

    async fn release(&self, user: &str, lease: &Lease) {
        self.client
            .delete(&format!("/shares/s/leases/{}", lease.id))
            .bearer(self.token(user))
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
    }

    /// The request writing `length` bytes at `offset` of `node` under
    /// `lease`, applying to `base`, with no body yet.
    fn range(
        &self,
        user: &str,
        node: &str,
        (lease, token): (&str, u64),
        base: &str,
        (offset, length): (u64, u64),
    ) -> kynos::test::TestRequest<'_, crate::App> {
        self.client
            .put(&format!(
                "/shares/s/nodes/{node}/content?lease={lease}&fencing_token={token}\
                 &base_version={base}&offset={offset}&length={length}"
            ))
            .bearer(self.token(user))
    }

    /// Write `data` at `offset` of `file` under `lease`, applying to `base`.
    async fn write(
        &self,
        file: &str,
        lease: &Lease,
        base: &str,
        offset: u64,
        data: &'static [u8],
    ) -> TestResponse {
        self.range(
            "alice",
            file,
            (&lease.id, lease.fencing_token),
            base,
            (offset, data.len() as u64),
        )
        .body(OCTETS, Bytes::from_static(data))
        .send()
        .await
    }

    async fn journal(&self, file: &str, lease: &Lease) -> TestResponse {
        self.client
            .get(&format!(
                "/shares/s/nodes/{file}/journal?lease={}&fencing_token={}",
                lease.id, lease.fencing_token
            ))
            .bearer(self.token("alice"))
            .send()
            .await
    }

    async fn commit(
        &self,
        file: &str,
        lease: &Lease,
        base: &str,
        ranges: &[(u64, u64)],
        size: u64,
    ) -> TestResponse {
        let ranges: Vec<_> = ranges
            .iter()
            .map(|(offset, length)| serde_json::json!({ "offset": offset, "length": length }))
            .collect();
        self.client
            .post(&format!("/shares/s/nodes/{file}/commit"))
            .bearer(self.token("alice"))
            .json(&serde_json::json!({
                "lease": lease.id,
                "fencing_token": lease.fencing_token,
                "base_version": base,
                "ranges": ranges,
                "size": size,
            }))
            .send()
            .await
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Got {
    id: String,
    kind: String,
    size: u64,
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Lease {
    id: String,
    fencing_token: u64,
}

#[derive(Debug, Deserialize, PartialEq)]
struct Progress {
    base_version: Option<String>,
    ranges: Vec<Span>,
}

#[derive(Debug, Deserialize, PartialEq)]
struct Span {
    offset: u64,
    length: u64,
}

fn spans(response: &TestResponse) -> Vec<(u64, u64)> {
    response.assert_status(StatusCode::OK);
    response
        .json::<Progress>()
        .ranges
        .into_iter()
        .map(|s| (s.offset, s.length))
        .collect()
}

fn problem(response: &TestResponse, status: StatusCode, kind: &str) {
    response.assert_status(status);
    assert_eq!(response.json_at::<String>("/type"), kind);
}

/// The journal a lease's writes land in, which lives only as long as the
/// write it holds.
fn journal_path(lease: &Lease) -> std::path::PathBuf {
    share_at("/").journals.join(&lease.id)
}

/// A file is created empty, written by ranges that leave it untouched, and
/// takes them only once they are committed, answering its new version.
#[tokio::test]
async fn test_creates_writes_and_commits_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::alice_and_bob(dir.path());
    let root = server.root("alice").await;

    let created = server
        .client
        .post(&format!("/shares/s/nodes/{}/children", root.id))
        .bearer(server.token("alice"))
        .json(&serde_json::json!({ "name": "notes.txt", "kind": "file" }))
        .send()
        .await;
    created.assert_status(StatusCode::CREATED);
    let file: Got = created.json();
    assert_eq!((file.kind.as_str(), file.size), ("file", 0));
    assert_eq!(server.lookup("alice", "notes.txt").await.id, file.id);

    let lease = server.lease("alice", &file.id).await;
    let none = server.journal(&file.id, &lease).await;
    assert_eq!(
        none.json::<Progress>(),
        Progress {
            base_version: None,
            ranges: vec![]
        }
    );
    let first = server
        .write(&file.id, &lease, &file.version, 6, b"world")
        .await;
    assert_eq!(spans(&first), [(6, 5)]);
    let second = server
        .write(&file.id, &lease, &file.version, 0, b"hello ")
        .await;
    assert_eq!(spans(&second), [(0, 11)]);
    // Nothing reaches the file before the commit.
    assert_eq!(std::fs::read(dir.path().join("notes.txt")).unwrap(), b"");
    assert!(journal_path(&lease).is_file());
    assert_eq!(spans(&server.journal(&file.id, &lease).await), [(0, 11)]);

    let committed = server
        .commit(&file.id, &lease, &file.version, &[(0, 6), (6, 5)], 11)
        .await;
    committed.assert_status(StatusCode::OK);
    let after: Got = committed.json();
    assert_eq!(after.id, file.id);
    assert_eq!(after.size, 11);
    assert_ne!(after.version, file.version);
    assert_eq!(
        std::fs::read(dir.path().join("notes.txt")).unwrap(),
        b"hello world"
    );
    assert!(
        !journal_path(&lease).exists(),
        "the journal outlived its commit"
    );
    let read = server
        .client
        .get(&format!("/shares/s/nodes/{}/content", file.id))
        .bearer(server.token("bob"))
        .send()
        .await;
    read.assert_header("etag", &format!("\"{}\"", after.version));
    assert_eq!(read.text(), "hello world");

    // The lease writes on against the new version; a patch keeps the rest,
    // and the size given truncates.
    server
        .write(&file.id, &lease, &after.version, 0, b"J")
        .await
        .assert_status(StatusCode::OK);
    server
        .commit(&file.id, &lease, &after.version, &[(0, 1)], 5)
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(
        std::fs::read(dir.path().join("notes.txt")).unwrap(),
        b"Jello"
    );
    server.client.assert_conformance();
}

/// Directories are created too; nothing is ever created over an entry, in a
/// file, or under a name the policy refuses.
#[tokio::test]
async fn test_creates_only_what_it_may() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("taken"), "kept").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let root = server.root("alice").await;
    let create = |user: &str, parent: &str, name: &str, kind: &str| {
        server
            .client
            .post(&format!("/shares/s/nodes/{parent}/children"))
            .bearer(server.token(user))
            .json(&serde_json::json!({ "name": name, "kind": kind }))
            .send()
    };

    let sub = create("alice", &root.id, "sub", "directory").await;
    sub.assert_status(StatusCode::CREATED);
    let sub: Got = sub.json();
    assert!(dir.path().join("sub").is_dir());
    create("alice", &sub.id, "inner.txt", "file")
        .await
        .assert_status(StatusCode::CREATED);
    assert!(dir.path().join("sub/inner.txt").is_file());

    create("alice", &root.id, "taken", "file")
        .await
        .assert_status(StatusCode::CONFLICT);
    assert_eq!(std::fs::read(dir.path().join("taken")).unwrap(), b"kept");
    let taken = server.lookup("alice", "taken").await;
    let in_file = create("alice", &taken.id, "x", "file").await;
    in_file.assert_status(StatusCode::CONFLICT);
    assert_eq!(in_file.json_at::<String>("/title"), "Wrong kind of entry");
    for bad in ["..", ".", "a/b", "a\u{0}b"] {
        create("alice", &root.id, bad, "file")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    create("bob", &root.id, "new", "file")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let mut names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["sub", "taken"]);
    server.client.assert_conformance();
}

/// Every refusal of a write is made from its head: its body never arrives,
/// and reading it would have answered 400 instead. Nothing is journaled.
#[tokio::test]
async fn test_a_denied_write_reads_no_body() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.txt"), "0123456789").unwrap();
    let server = Server::new(
        dir.path(),
        &[
            ("alice", Access::Write),
            ("bob", Access::Read),
            ("carol", Access::Write),
        ],
        8,
    );
    let file = server.lookup("alice", "f.txt").await;
    let carols = server.lease("carol", &file.id).await;
    server.release("carol", &carols).await;
    let lease = server.lease("alice", &file.id).await;
    let held = (lease.id.as_str(), lease.fencing_token);
    let version = file.version.as_str();

    async fn stalled(request: kynos::test::TestRequest<'_, crate::App>) -> TestResponse {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            request.stalled_body(OCTETS).send(),
        )
        .await
        .expect("the server waited for the body")
    }
    let gone = crate::shares::nodes::index::NodeId::random().to_string();
    let other = "0123456789abcdef0123456789abcdef";
    for (what, request, status, kind) in [
        (
            "no token",
            server
                .range("alice", &file.id, held, version, (0, 1))
                .bearer("stratus_at_not-a-token"),
            StatusCode::UNAUTHORIZED,
            None,
        ),
        (
            "a reader",
            server.range("bob", &file.id, held, version, (0, 1)),
            StatusCode::FORBIDDEN,
            None,
        ),
        (
            "an unknown node",
            server.range("alice", &gone, held, version, (0, 1)),
            StatusCode::GONE,
            Some("urn:stratus:problem:stale-node"),
        ),
        (
            "a lease never granted",
            server.range("alice", &file.id, (other, 1), version, (0, 1)),
            StatusCode::GONE,
            Some("urn:stratus:problem:lease-expired"),
        ),
        (
            "another holder's lease",
            server.range("carol", &file.id, held, version, (0, 1)),
            StatusCode::GONE,
            Some("urn:stratus:problem:lease-expired"),
        ),
        (
            "a stale token",
            server.range(
                "alice",
                &file.id,
                (&lease.id, carols.fencing_token),
                version,
                (0, 1),
            ),
            StatusCode::CONFLICT,
            Some("urn:stratus:problem:stale-token"),
        ),
        (
            "a stale version",
            server.range("alice", &file.id, held, "1.2.3.4.5", (0, 1)),
            StatusCode::PRECONDITION_FAILED,
            Some("urn:stratus:problem:stale-version"),
        ),
        (
            "a range past the limit",
            server.range("alice", &file.id, held, version, (0, 9)),
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
        ),
        (
            "an empty range",
            server.range("alice", &file.id, held, version, (0, 0)),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            "a range past the largest file",
            server.range("alice", &file.id, held, version, (u64::MAX, 1)),
            StatusCode::BAD_REQUEST,
            None,
        ),
    ] {
        let response = stalled(request).await;
        assert_eq!(response.status(), status, "{what}: {}", response.text());
        if let Some(kind) = kind {
            assert_eq!(response.json_at::<String>("/type"), kind, "{what}");
        }
        assert!(!journal_path(&lease).exists(), "{what} journaled");
    }

    // A write that is allowed reads its body, which here never comes.
    let allowed = stalled(server.range("alice", &file.id, held, version, (0, 1))).await;
    allowed.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(spans(&server.journal(&file.id, &lease).await), []);
    assert_eq!(
        std::fs::read(dir.path().join("f.txt")).unwrap(),
        b"0123456789"
    );
    server.client.assert_conformance();
}

/// A range cut short is not acknowledged, whatever of it arrived; the
/// client asks what was, sends the rest, and commits.
#[tokio::test]
async fn test_resumes_from_the_last_acknowledged_range() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.bin"), "").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let file = server.lookup("alice", "f.bin").await;
    let lease = server.lease("alice", &file.id).await;
    let held = (lease.id.as_str(), lease.fencing_token);

    server
        .write(&file.id, &lease, &file.version, 0, b"aaaa")
        .await
        .assert_status(StatusCode::OK);
    // The connection drops four bytes into an eight-byte range.
    let cut = server
        .range("alice", &file.id, held, &file.version, (4, 8))
        .body(OCTETS, Bytes::from_static(b"bbbb"))
        .content_length(8)
        .send()
        .await;
    cut.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(spans(&server.journal(&file.id, &lease).await), [(0, 4)]);
    // A range that overwrites an acknowledged one and is cut short takes
    // what it overwrote out of the acknowledged ranges.
    server
        .range("alice", &file.id, held, &file.version, (2, 4))
        .body(OCTETS, Bytes::from_static(b"x"))
        .content_length(4)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(spans(&server.journal(&file.id, &lease).await), [(0, 2)]);

    // A commit stating ranges the server did not acknowledge is refused.
    problem(
        &server
            .commit(&file.id, &lease, &file.version, &[(0, 12)], 12)
            .await,
        StatusCode::CONFLICT,
        "urn:stratus:problem:ranges-mismatch",
    );
    assert_eq!(std::fs::read(dir.path().join("f.bin")).unwrap(), b"");

    server
        .write(&file.id, &lease, &file.version, 2, b"aabbbbbbbb")
        .await
        .assert_status(StatusCode::OK);
    server
        .commit(&file.id, &lease, &file.version, &[(0, 12)], 12)
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(
        std::fs::read(dir.path().join("f.bin")).unwrap(),
        b"aaaabbbbbbbb"
    );
    server.client.assert_conformance();
}

/// A body longer than its range is refused before any byte past the range
/// lands, and the range is not acknowledged.
#[tokio::test]
async fn test_a_body_past_its_range_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), "").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let file = server.lookup("alice", "f").await;
    let lease = server.lease("alice", &file.id).await;
    let chunks = futures::stream::iter([Bytes::from_static(b"abc"), Bytes::from_static(b"def")]);
    let response = server
        .range(
            "alice",
            &file.id,
            (&lease.id, lease.fencing_token),
            &file.version,
            (0, 4),
        )
        .body_stream(OCTETS, chunks)
        .send()
        .await;
    response.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(spans(&server.journal(&file.id, &lease).await), []);
    // A wrong media type is refused too.
    server
        .range(
            "alice",
            &file.id,
            (&lease.id, lease.fencing_token),
            &file.version,
            (0, 1),
        )
        .body("text/plain", "a")
        .send()
        .await
        .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    server.client.assert_conformance();
}

/// A write is checked again at commit: a file changed under it, a newer
/// lease, or a released one leave the file as it was.
#[tokio::test]
async fn test_stale_versions_and_tokens_are_refused_at_commit() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.txt"), "original").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let file = server.lookup("alice", "f.txt").await;
    let lease = server.lease("alice", &file.id).await;

    server
        .write(&file.id, &lease, &file.version, 0, b"ORIG")
        .await
        .assert_status(StatusCode::OK);
    // Another writer, outside the server, changes the file.
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(dir.path().join("f.txt"), "changed!").unwrap();
    let stale = server
        .commit(&file.id, &lease, &file.version, &[(0, 4)], 8)
        .await;
    problem(
        &stale,
        StatusCode::PRECONDITION_FAILED,
        "urn:stratus:problem:stale-version",
    );
    let now: String = stale.json_at("/version");
    assert_eq!(now, server.lookup("alice", "f.txt").await.version);
    problem(
        &server.write(&file.id, &lease, &file.version, 0, b"x").await,
        StatusCode::PRECONDITION_FAILED,
        "urn:stratus:problem:stale-version",
    );
    assert_eq!(
        std::fs::read(dir.path().join("f.txt")).unwrap(),
        b"changed!"
    );

    // Writing against the new version starts the journal again: the ranges
    // written against the old one are gone.
    server
        .write(&file.id, &lease, &now, 4, b"ED")
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(spans(&server.journal(&file.id, &lease).await), [(4, 2)]);

    // A token other than the lease's is refused; so is everything under a
    // released lease, whose journal goes with it.
    let wrong = Lease {
        fencing_token: lease.fencing_token + 1,
        ..lease.clone()
    };
    problem(
        &server.commit(&file.id, &wrong, &now, &[(4, 2)], 8).await,
        StatusCode::CONFLICT,
        "urn:stratus:problem:stale-token",
    );
    server.release("alice", &lease).await;
    assert!(!journal_path(&lease).exists());
    problem(
        &server.commit(&file.id, &lease, &now, &[(4, 2)], 8).await,
        StatusCode::GONE,
        "urn:stratus:problem:lease-expired",
    );
    problem(
        &server.journal(&file.id, &lease).await,
        StatusCode::GONE,
        "urn:stratus:problem:lease-expired",
    );
    assert_eq!(
        std::fs::read(dir.path().join("f.txt")).unwrap(),
        b"changed!"
    );

    // A new lease starts from nothing.
    let next = server.lease("alice", &file.id).await;
    assert!(next.fencing_token > lease.fencing_token);
    assert_eq!(spans(&server.journal(&file.id, &next).await), []);
    // A commit's size cannot cut off a range it states.
    server
        .write(&file.id, &next, &now, 0, b"abc")
        .await
        .assert_status(StatusCode::OK);
    server
        .commit(&file.id, &next, &now, &[(0, 3)], 2)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    server.client.assert_conformance();
}

/// Ranges under one lease are written one at a time.
#[tokio::test]
async fn test_one_range_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), "").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let file = server.lookup("alice", "f").await;
    let lease = server.lease("alice", &file.id).await;
    let held = (lease.id.as_str(), lease.fencing_token);

    // A body that sends one byte of two and waits.
    let (more, rest) = futures::channel::mpsc::unbounded::<Bytes>();
    more.unbounded_send(Bytes::from_static(b"a")).unwrap();
    let first = server
        .range("alice", &file.id, held, &file.version, (0, 2))
        .body_stream(OCTETS, rest)
        .send();
    let second = async {
        // Wait for the first range to reach its body: the journal is busy
        // while it is written.
        let mut reached = false;
        for _ in 0..500 {
            if server.journal(&file.id, &lease).await.status() == StatusCode::CONFLICT {
                reached = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(reached, "the first range never started");
        let busy = server.write(&file.id, &lease, &file.version, 4, b"z").await;
        problem(
            &busy,
            StatusCode::CONFLICT,
            "urn:stratus:problem:write-in-progress",
        );
        more.unbounded_send(Bytes::from_static(b"b")).unwrap();
        drop(more);
    };
    let (first, ()) = tokio::join!(first, second);
    assert_eq!(spans(&first), [(0, 2)]);
    server.client.assert_conformance();
}

/// A range whose request is dropped mid-body, as the request timeout or a
/// stream reset drops it, is not acknowledged and frees the lease's journal;
/// the range sent again is what the commit writes.
#[tokio::test]
async fn test_a_range_dropped_mid_body_is_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), "").unwrap();
    let server = Server::alice_and_bob(dir.path());
    let file = server.lookup("alice", "f").await;
    let lease = server.lease("alice", &file.id).await;
    let held = (lease.id.as_str(), lease.fencing_token);

    // A body that sends four bytes of eight and waits.
    let (more, rest) = futures::channel::mpsc::unbounded::<Bytes>();
    more.unbounded_send(Bytes::from_static(b"aaaa")).unwrap();
    let dropped = server
        .range("alice", &file.id, held, &file.version, (0, 8))
        .body_stream(OCTETS, rest)
        .send();
    let reached = async {
        for _ in 0..500 {
            if server.journal(&file.id, &lease).await.status() == StatusCode::CONFLICT {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the range never started");
    };
    tokio::select! {
        _ = dropped => panic!("the range finished without its body"),
        () = reached => {}
    }

    assert!(spans(&server.journal(&file.id, &lease).await).is_empty());
    server
        .write(&file.id, &lease, &file.version, 0, b"bbbbbbbb")
        .await
        .assert_status(StatusCode::OK);
    server
        .commit(&file.id, &lease, &file.version, &[(0, 8)], 8)
        .await
        .assert_status(StatusCode::OK);
    assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), b"bbbbbbbb");
    drop(more);
    server.client.assert_conformance();
}

/// A clock the test sets, in milliseconds.
struct Fixed(AtomicU64);

impl Clock for Fixed {
    fn now_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A lease that expires without being released loses its journal, with
/// what it held, once the next lease opens a journal.
#[tokio::test]
async fn test_an_expired_lease_loses_its_journal() {
    const TTL: Duration = Duration::from_secs(60);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), "").unwrap();
    std::fs::write(dir.path().join("g"), "").unwrap();
    let clock = Arc::new(Fixed(AtomicU64::new(0)));
    let server = Server::with_leases(
        dir.path(),
        &[("alice", Access::Write)],
        1024,
        Some((clock.clone(), TTL)),
    );
    let f = server.lookup("alice", "f").await;
    let g = server.lookup("alice", "g").await;

    let expiring = server.lease("alice", &f.id).await;
    server
        .write(&f.id, &expiring, &f.version, 0, b"abc")
        .await
        .assert_status(StatusCode::OK);
    assert!(journal_path(&expiring).is_file());

    clock.0.store(TTL.as_millis() as u64 + 1, Ordering::SeqCst);
    let next = server.lease("alice", &g.id).await;
    server
        .write(&g.id, &next, &g.version, 0, b"xyz")
        .await
        .assert_status(StatusCode::OK);
    assert!(journal_path(&next).is_file());
    assert!(
        !journal_path(&expiring).exists(),
        "the expired lease's journal was kept"
    );
    assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), b"");
    server.release("alice", &next).await;
    assert!(!journal_path(&next).exists());
}
