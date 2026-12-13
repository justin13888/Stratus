//! The archive invariant, end to end: delete the server, its database and
//! everything it keeps beside the files, and every current file of a
//! plaintext share is still in its real folder, under its real name, with
//! its contents.
//!
//! The binary serves a share over HTTP/2 and TLS, signing in through a fake
//! identity provider. The test writes, overwrites a range of, moves, renames
//! and deletes through the API, keeping a manifest of what the share should
//! hold. It then kills the server, removes all of its state, and compares
//! the share folder, path by path and SHA-256 by SHA-256, with the manifest.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The client ID the server is registered under at the fake provider.
const CLIENT_ID: &str = "stratus";
/// The provider group whose members are administrators, who may use every
/// share without a grant.
const ADMINS: &str = "stratus-admins";
/// The device secret the test signs in with.
const DEVICE: &str = "an-archive-test-device-secret-of-forty-three-or-more";

/// What a share folder holds at a path: a directory, or a file with the
/// SHA-256 of its contents.
#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Directory,
    File(String),
}

fn sha256(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Every path under `root`, relative to it, with what it holds. Anything but
/// a directory or a regular file fails the test.
fn walk(root: &Path) -> BTreeMap<PathBuf, Entry> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                out.insert(relative, Entry::Directory);
                visit(root, &path, out);
            } else if kind.is_file() {
                out.insert(relative, Entry::File(sha256(&fs::read(&path).unwrap())));
            } else {
                panic!("{relative:?} is neither a directory nor a regular file");
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

/// `length` bytes that differ from one position to the next.
fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i % 251) as u8 ^ seed.wrapping_mul(31))
        .collect()
}

/// An identity provider on a loopback port that approves every sign-in as
/// one administrator. Speaks just enough HTTP/1.1 for the server's client.
struct FakeIdp {
    issuer: String,
    /// The nonce of each authorization the test approved, by the code it
    /// handed back.
    codes: Arc<Mutex<HashMap<String, String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The provider's signing key, and its public half as a JWK.
struct SigningKey {
    encoding: EncodingKey,
    jwk: Value,
}

impl SigningKey {
    fn generate() -> Self {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use base64::Engine as _;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        // An uncompressed P-256 point: 0x04, then x, then y.
        let (x, y) = pair.public_key().as_ref()[1..].split_at(32);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        Self {
            encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
            jwk: json!({
                "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                "kid": "k1", "x": b64(x), "y": b64(y),
            }),
        }
    }

    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k1".to_string());
        jsonwebtoken::encode(&header, claims, &self.encoding).unwrap()
    }
}

impl FakeIdp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let codes = Arc::new(Mutex::new(HashMap::new()));
        let key = Arc::new(SigningKey::generate());
        let task = tokio::spawn({
            let (issuer, codes) = (issuer.clone(), codes.clone());
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(Self::serve(
                        stream,
                        issuer.clone(),
                        codes.clone(),
                        key.clone(),
                    ));
                }
            }
        });
        Self {
            issuer,
            codes,
            task,
        }
    }

    /// Act as the browser: the provider approves `authorization_url` at once
    /// and answers the code and state the redirect would carry.
    fn authorize(&self, authorization_url: &str) -> (String, String) {
        let url = url::Url::parse(authorization_url).unwrap();
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let code = format!("code-{}", self.codes.lock().unwrap().len());
        self.codes
            .lock()
            .unwrap()
            .insert(code.clone(), query["nonce"].clone());
        (code, query["state"].clone())
    }

    /// Answer one request on `stream`, then close it.
    async fn serve(
        mut stream: tokio::net::TcpStream,
        issuer: String,
        codes: Arc<Mutex<HashMap<String, String>>>,
        key: Arc<SigningKey>,
    ) {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let (head, body) = loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
            let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if buffer.len() >= end + 4 + length {
                break (head, buffer[end + 4..end + 4 + length].to_vec());
            }
        };
        let path = head.split(' ').nth(1).unwrap_or_default();
        let (status, response) = match path {
            "/.well-known/openid-configuration" => (
                "200 OK",
                json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "jwks_uri": format!("{issuer}/jwks"),
                    "code_challenge_methods_supported": ["S256"],
                }),
            ),
            "/jwks" => ("200 OK", json!({ "keys": [key.jwk] })),
            "/token" => {
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(&body).into_owned().collect();
                let nonce = form
                    .get("code")
                    .and_then(|code| codes.lock().unwrap().remove(code));
                match nonce {
                    Some(nonce) => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let id_token = key.sign(&json!({
                            "iss": issuer, "sub": "archivist", "aud": CLIENT_ID,
                            "iat": now, "exp": now + 300, "nonce": nonce,
                            "preferred_username": "archivist", "groups": [ADMINS],
                        }));
                        (
                            "200 OK",
                            json!({
                                "access_token": "idp-access", "token_type": "Bearer",
                                "id_token": id_token,
                            }),
                        )
                    }
                    None => ("400 Bad Request", json!({ "error": "invalid_grant" })),
                }
            }
            _ => ("404 Not Found", json!({})),
        };
        let response = response.to_string();
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{response}",
            response.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    }
}

/// The server process, killed when dropped so a failing test leaves none
/// behind.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A working directory holding `config.toml`, a certificate, the server's
/// state folder `state`, and a volume `vol` with the plaintext share `files`.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new(issuer: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        fs::write(dir.path().join("cert.pem"), certified.cert.pem()).unwrap();
        fs::write(
            dir.path().join("key.pem"),
            certified.signing_key.serialize_pem(),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vol/files")).unwrap();
        let config = format!(
            "[server]\nbind_address = \"127.0.0.1\"\nworkdir = \"state\"\n\
             [tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\n\
             [logging]\nlevel = \"warn\"\n\
             [oidc]\nissuer = {issuer:?}\nclient_id = \"{CLIENT_ID}\"\nadmin_group = \"{ADMINS}\"\n\
             [volumes.vol]\npath = {:?}\n\
             [shares.files]\nvolume = \"vol\"\nfolder = \"files\"\nmode = \"plaintext\"\n",
            dir.path().join("vol")
        );
        fs::write(dir.path().join("config.toml"), config).unwrap();
        Self { dir }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stratus"));
        command
            .current_dir(self.dir.path())
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS_FIRST_FD");
        command
    }

    fn adopt(&self) {
        let output = self.command().arg("adopt").output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// Start the server on a listener bound here, handed to it as a
    /// systemd-style passed socket, so connections wait in the listener's
    /// backlog until the server accepts them and nothing polls for it to
    /// come up. Answers the server and the port it serves on.
    fn serve(&self) -> (Server, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The child inherits the socket only without close-on-exec. This is
        // the only test in its binary, so no other child spawned meanwhile
        // inherits it too.
        rustix::io::fcntl_setfd(&listener, rustix::io::FdFlags::empty()).unwrap();
        let child = self
            .command()
            .env("LISTEN_FDS", "1")
            .env("LISTEN_FDS_FIRST_FD", listener.as_raw_fd().to_string())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        (Server(child), port)
    }
}

/// The share `files` through the API, as a signed-in administrator.
struct Api {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Api {
    /// Sign in through `idp` to the server on `port`, whose certificate is
    /// `certificate`.
    async fn sign_in(port: u16, certificate: &[u8], idp: &FakeIdp) -> Self {
        let http = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(certificate).unwrap()])
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap();
        let mut api = Self {
            http,
            base: format!("https://localhost:{port}"),
            token: String::new(),
        };
        let started = api
            .send(
                reqwest::Method::POST,
                "/auth/sign-in",
                json!({
                    "redirect_uri": "http://127.0.0.1:49152/callback",
                    "device_secret": DEVICE,
                }),
            )
            .await;
        let (code, state) = idp.authorize(started["authorization_url"].as_str().unwrap());
        let tokens = api
            .send(
                reqwest::Method::POST,
                "/auth/sign-in/complete",
                json!({
                    "state": state, "code": code, "device_secret": DEVICE,
                    "device_name": "archive test",
                }),
            )
            .await;
        api.token = tokens["access_token"].as_str().unwrap().to_string();
        api
    }

    /// Send `body` as JSON to `path`, and answer the JSON the server
    /// answers, which must be a success.
    async fn send(&self, method: reqwest::Method, path: &str, body: Value) -> Value {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.base));
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{method} {path}: {status}: {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn root(&self) -> String {
        let root = self
            .send(reqwest::Method::GET, "/shares/files/root", Value::Null)
            .await;
        root["id"].as_str().unwrap().to_string()
    }

    /// Create `name` in the directory `parent`, and answer its node.
    async fn create(&self, parent: &str, name: &str, kind: &str) -> Value {
        self.send(
            reqwest::Method::POST,
            &format!("/shares/files/nodes/{parent}/children"),
            json!({ "name": name, "kind": kind }),
        )
        .await
    }

    async fn mkdir(&self, parent: &str, name: &str) -> String {
        self.create(parent, name, "directory").await["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Create the file `name` in `parent` with `contents`, written as
    /// `ranges` ranges, and answer its node.
    async fn put(&self, parent: &str, name: &str, contents: &[u8], ranges: usize) -> Value {
        let file = self.create(parent, name, "file").await;
        let step = contents.len().div_ceil(ranges);
        let written = contents
            .chunks(step)
            .enumerate()
            .map(|(i, chunk)| ((i * step) as u64, chunk))
            .collect::<Vec<_>>();
        self.write(&file, &written, contents.len() as u64).await
    }

    /// Write each `(offset, bytes)` of `ranges` over the file `node`
    /// describes, commit its size as `size`, and answer its new node.
    async fn write(&self, node: &Value, ranges: &[(u64, &[u8])], size: u64) -> Value {
        let id = node["id"].as_str().unwrap();
        let version = node["version"].as_str().unwrap();
        let lease = self
            .send(
                reqwest::Method::POST,
                &format!("/shares/files/nodes/{id}/leases"),
                json!({ "mode": "exclusive" }),
            )
            .await;
        let (lease, token) = (lease["id"].as_str().unwrap(), &lease["fencing_token"]);
        for (offset, bytes) in ranges {
            let path = format!(
                "/shares/files/nodes/{id}/content?lease={lease}&fencing_token={token}\
                 &base_version={version}&offset={offset}&length={}",
                bytes.len()
            );
            let response = self
                .http
                .put(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .header("content-type", "application/octet-stream")
                .body(bytes.to_vec())
                .send()
                .await
                .unwrap();
            let status = response.status();
            assert!(
                status.is_success(),
                "PUT {path}: {status}: {}",
                response.text().await.unwrap()
            );
        }
        let committed = self
            .send(
                reqwest::Method::POST,
                &format!("/shares/files/nodes/{id}/commit"),
                json!({
                    "lease": lease, "fencing_token": token, "base_version": version,
                    "ranges": ranges
                        .iter()
                        .map(|(offset, bytes)| json!({ "offset": offset, "length": bytes.len() }))
                        .collect::<Vec<_>>(),
                    "size": size,
                }),
            )
            .await;
        self.send(
            reqwest::Method::DELETE,
            &format!("/shares/files/leases/{lease}"),
            Value::Null,
        )
        .await;
        committed
    }

    /// Move the node `id` into the directory `parent` as `name`.
    async fn move_to(&self, id: &str, parent: &str, name: &str) {
        self.send(
            reqwest::Method::POST,
            &format!("/shares/files/nodes/{id}/move"),
            json!({ "parent": parent, "name": name }),
        )
        .await;
    }

    async fn delete(&self, id: &str) {
        self.send(
            reqwest::Method::DELETE,
            &format!("/shares/files/nodes/{id}"),
            Value::Null,
        )
        .await;
    }
}

/// Files written, overwritten in part, moved, renamed and deleted through
/// the API are on disk exactly as the manifest says once every piece of
/// server state is gone: the database, the write journals and the trash.
#[tokio::test(flavor = "multi_thread")]
async fn plaintext_files_survive_losing_all_server_state() {
    let idp = FakeIdp::start().await;
    let fx = Fixture::new(&idp.issuer);
    // A file the share held before Stratus adopted it.
    let inherited = b"kept from before the server existed".to_vec();
    fs::write(fx.path("vol/files/inherited.txt"), &inherited).unwrap();
    fx.adopt();

    let (server, port) = fx.serve();
    let api = Api::sign_in(port, &fs::read(fx.path("cert.pem")).unwrap(), &idp).await;
    let root = api.root().await;

    let docs = api.mkdir(&root, "docs").await;
    let photos = api.mkdir(&root, "photos").await;
    let old = api.mkdir(&root, "old").await;

    // A file written in ranges, then one range of it overwritten in place.
    let mut report = pattern(1, 10_000);
    let node = api.put(&docs, "report.txt", &report, 3).await;
    let patch = pattern(2, 2_000);
    api.write(&node, &[(3_000, &patch)], report.len() as u64)
        .await;
    report[3_000..5_000].copy_from_slice(&patch);

    // Files moved across directories and renamed, and a directory renamed
    // with what is in it.
    let cat = pattern(3, 300 * 1024);
    let dog = pattern(4, 64 * 1024);
    let cat_id = api.put(&photos, "cat.jpg", &cat, 2).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    api.put(&photos, "dog.jpg", &dog, 1).await;
    api.move_to(&cat_id, &docs, "cover.jpg").await;
    api.move_to(&photos, &root, "pictures").await;

    // Deleted entries, a directory with what is in it and a file, go to the
    // trash, which is server state.
    api.put(&old, "notes.txt", b"old notes", 1).await;
    let scratch = api.put(&root, "scratch.txt", b"scratch", 1).await;
    api.delete(&old).await;
    api.delete(scratch["id"].as_str().unwrap()).await;

    let manifest = BTreeMap::from([
        (PathBuf::from("docs"), Entry::Directory),
        (PathBuf::from("docs/cover.jpg"), Entry::File(sha256(&cat))),
        (
            PathBuf::from("docs/report.txt"),
            Entry::File(sha256(&report)),
        ),
        (
            PathBuf::from("inherited.txt"),
            Entry::File(sha256(&inherited)),
        ),
        (PathBuf::from("pictures"), Entry::Directory),
        (PathBuf::from("pictures/dog.jpg"), Entry::File(sha256(&dog))),
    ]);

    // Lose the server, as a crash or a deleted container loses it, then
    // every piece of state it kept: its database and everything beside the
    // share folder on the volume.
    drop(server);
    assert!(
        fs::read_dir(fx.path("state")).unwrap().next().is_some(),
        "the server kept no database to lose"
    );
    assert!(
        fs::read_dir(fx.path("vol/.stratus/trash"))
            .unwrap()
            .next()
            .is_some(),
        "the deleted entries are not in the trash"
    );
    fs::remove_dir_all(fx.path("state")).unwrap();
    fs::remove_dir_all(fx.path("vol/.stratus")).unwrap();

    let volume: Vec<_> = fs::read_dir(fx.path("vol"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(volume, ["files"], "the volume holds more than the share");
    assert_eq!(walk(&fx.path("vol/files")), manifest);
}
