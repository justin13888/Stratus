# Stratus

> Project Status: Early alpha, being rewritten. The code in this repository is a prototype HTTP file server; the rewrite and its order are tracked in the [roadmap (#15)](https://github.com/justin13888/Stratus/issues/15).

Stratus converts your filesystem into your own cloud

## Motivation

Stratus came from the need to access and share files on my personal servers without the hassle of copying over the internet with existing protocols like SMB and SFTP, which lose throughput over high-latency and lossy connections. Other self-hosted cloud storage solutions are great for those who have everything in a single cloud platform but not for those who just want to access their files in a filesystem. Stratus provides a fast, reliable method to access your files remotely with minimal setup.

## Direction

Stratus is becoming a self-hosted replacement for Samba:

- **The filesystem is the source of truth.** Stratus adopts existing folders in place; every file stays in its real folder under its real name. A database holds only access state: identity, grants, locks, trash and encryption key envelopes.
- **Stratus owns the volumes.** It normalizes ownership and permissions on the volumes it manages and is their only writer.
- **Runs on Kubernetes** as a single replica, with volumes declared in the server config and HTTP/2 over TLS.
- **Native desktop access** through virtual drives on Linux and macOS, with coarse shared-read and exclusive-write locks enforced by the server.
- **Plaintext or end-to-end encrypted shares**, chosen per share.
- **OpenID Connect** for identity.

### Your files outlive the server

Delete the server, its database and everything it keeps on the volume (the `.stratus` folder: write journals and trash), and every current file of a plaintext share is still in its real folder, under its real name, with its contents. Nothing Stratus stores is needed to read your files back; what is lost is the server's own state: sessions, grants, node IDs and the trash. [`stratus/tests/archive_survival.rs`](stratus/tests/archive_survival.rs) checks this: it writes, overwrites a range of, moves, renames and deletes files through the API, kills the server, removes all of its state, and compares every path and SHA-256 in the share folder with a manifest. The same guarantee for end-to-end encrypted shares, given the volume and the share's recovery key, is tracked in [#42](https://github.com/justin13888/Stratus/issues/42).

The sections below describe the current prototype.

## Features

- Serve and share files from local POSIX filesystems

### HTTP Server

- HTTP/2 over TLS only, built on [kynos](https://github.com/getkono/kynos); certificates reload when their files change
- A JSON API described by an OpenAPI 3.1 document, checked in as [`openapi.json`](openapi.json)
- Sign-in through an OpenID Connect provider, with Stratus-issued sessions bound to each device
- JSON directory listings and deletes, and ranged writes under a lease that resume after a dropped connection and commit explicitly
- Range and conditional requests for streaming and partial downloads
- Compression, security headers, request timeouts, and per-client rate limiting
- Built-in Prometheus metrics for monitoring and observability

## Example Use Cases

- Access your files remotely over the internet efficiently
- Share files with fine-grained access control without manual copying

## Compatibility

Stratus is explicitly designed and tested for GNU/Linux distributions with POSIX-compliant filesystems. It is typical that servers are running Linux-based OSes anyways. (While code may compile to other targets, you are on your own there.)

## Development

This is a Rust workspace containing one crate, `stratus`, the HTTP server.

Prerequisites:

- rustup (the toolchain is pinned in `rust-toolchain.toml`)
- [mise](https://mise.jdx.dev) — installs the remaining tools ([hk](https://hk.jdx.dev) and pkl) and runs the tasks

### Git Hooks

```bash
mise install          # install hk and pkl
hk install --mise     # install the pre-commit and pre-push hooks
```

### Useful Commands

```bash
hk run pre-commit --all   # run pre-commit checks locally
hk run pre-push           # run pre-push checks locally
mise run fmt              # fix formatting
mise run fmt-check        # check formatting
mise run lint             # fix auto-fixable lint issues
mise run clippy           # check for lint errors
mise run test             # run tests
```

### API Document

`openapi.json` is the document the server's router describes. A test fails when it differs from the code; regenerate it after changing the API:

```bash
KYNOS_UPDATE_DOCUMENTS=1 cargo test -p stratus test_openapi_document_is_checked_in
```

The rewriting run fails on purpose; review the diff, commit it, and run the tests again.

### Start Development Server

1. Install some dependencies: `cargo install cargo-watch systemfd`
2. Generate self-signed TLS certificates: `openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost" && chmod 644 key.pem cert.pem && mv *.pem stratus/`
3. Copy the example config and create its share folder: `cp stratus/config.example.toml stratus/config.toml && mkdir -p stratus/test/files`.
4. Edit `stratus/config.toml`: point `[oidc]` at your identity provider, or remove the section to run with no sign-in. It declares volumes and shares; an unknown option stops startup.
5. Adopt the volume: `cd stratus && cargo run -- adopt --dry-run` reports what adoption would change, and `cargo run -- adopt` fixes every owner and mode (files 0640, directories 0750) and creates the volume's reserved `.stratus/` folder. Symlinks, hard links, special files and non-UTF-8 names are refused and must be resolved by hand. Once adopted, the server reconciles the volume at startup, and `cargo run -- reconcile` does it on demand: any drift is an error.
6. Start development server: `cd stratus && systemfd --no-pid -s 8443 -- cargo watch -x run`

Test with curl (the server speaks HTTP/2 over TLS only):

```bash
curl -k --http2 https://localhost:8443/health
# Refused with 401 without an access token; sign in as stratus/docs/authentication.md describes.
curl -k --http2 https://localhost:8443/shares/files/root
# The root's node, with its ID; list it with /shares/files/nodes/$ID/children.
curl -k --http2 -H "Authorization: Bearer $ACCESS_TOKEN" https://localhost:8443/shares/files/root
```


### Build Container Image

```bash
podman build -f stratus/Containerfile -t stratus .
```

### Test with Docker Compose

```bash
podman compose up
```

Compose runs the image with the `stratus/config.toml`, certificate and `stratus/test` folder of the development steps above, read-only. The server's user can write only `/app/state`, where Compose mounts the `stratus-state` volume, so `server.workdir` must lead there: the example config's `workdir = "state"` does, as `/app` is the container's working directory.

The image is distroless and runs as UID/GID 65532 with no capabilities; the binary is its entrypoint, so `podman run IMAGE adopt --dry-run` runs a command.

## Kubernetes

[`deploy/k8s`](deploy/k8s) deploys Stratus with kustomize: a one-replica StatefulSet, PVCs for the database, its snapshot copies and each volume, the server config as a ConfigMap, a cert-manager serving certificate, an HTTPRoute with a BackendTLSPolicy so the Gateway re-encrypts to the pod over HTTP/2 and TLS, health probes, a `ServiceMonitor`, and a daily CronJob that collects the database snapshot. The image is `ghcr.io/justin13888/stratus`.

The cluster needs cert-manager, the Gateway API CRDs with `BackendTLSPolicy` (`gateway.networking.k8s.io/v1`, Gateway API v1.4 or later), a Gateway whose listener admits routes from Stratus's namespace, and the Prometheus Operator's CRDs. Stratus speaks HTTP/2 only, so the Gateway must negotiate h2 by ALPN on its TLS connection to the pod; Gateway API leaves that to the implementation, so check yours does.

1. Copy `deploy/k8s/overlays/example`. Set `namespace` in its `kustomization.yaml` and the Gateway and public hostname in `params.yaml`. Replace the server config with your own (`configMapGenerator` with `behavior: replace`), and give each `[volumes.<name>]` a PVC and a mount at its path. Bind volume PVCs to the PVs that hold your files.
2. Make every PVC owned by, or writable for, UID/GID 65532 before the pod starts: the pod runs with no capabilities and no `fsGroup`, which would rewrite every volume's modes on mount. Each share's folder must exist.
3. Check the manifests, then apply them:

   ```bash
   mise run k8s-check   # render the example overlay and validate it with kubeconform
   kubectl apply -k path/to/your-overlay
   ```

4. Publish the namespace's CA to the Gateway once cert-manager has issued it. Gateway API reads it from a ConfigMap; the CA lasts ten years:

   ```bash
   kubectl -n stratus create configmap stratus-backend-ca \
     --from-literal=ca.crt="$(kubectl -n stratus get secret stratus-ca -o jsonpath='{.data.ca\.crt}' | base64 -d)"
   ```

5. Adopt each volume. Until then the server only reports what it finds:

   ```bash
   kubectl -n stratus exec stratus-0 -- stratus adopt --dry-run
   kubectl -n stratus exec stratus-0 -- stratus adopt
   ```

The server writes a consistent snapshot of its database to `snapshots/stratus.db` on the state PVC every hour. The `stratus-db-snapshot` CronJob copies it to the `stratus-backups` PVC each night under a dated name and keeps the newest 14. It runs on the server's node, because the state PVC is ReadWriteOnce. The database holds identities, grants and trash records kept nowhere else, so replicate the backups PVC off the node.

## Monitoring

Stratus serves Prometheus metrics at `/metrics` on its HTTP/2 + TLS listener, and reports whether every share is reachable at `/health`. Prometheus scrapes it with `scheme: https` (and `tls_config.insecure_skip_verify` for a self-signed certificate).

## Authentication

OpenID Connect is the only sign-in. A device signs in through the system browser with the authorization code flow and PKCE; once the identity provider has said who the user is, Stratus issues its own short-lived access token and a refresh token bound to the device. Users are created on first sign-in, keyed by issuer and subject; administrators are the members of a configured provider group. Every share request needs an access token. See [stratus/docs/authentication.md](stratus/docs/authentication.md).

Grants live in the database rather than the configuration, and are managed through the API and `stratus grants`. A share with no grants is reachable by nobody but an administrator, and every grant change is recorded. See [stratus/docs/authorization.md](stratus/docs/authorization.md).

## Other Technologies for the Curious

### Relevant Protocols

- WebDAV: Simple, well-standardized extension to HTTP for file management. Supported by multiple clients and servers but many implementations are hidden behind paywall or no longer actively maintained.
- Samba: Widely-adopted network filesystem protocol. Highly stateless, SMB-over-QUIC is being worked on but not yet complete/widely supported.
- S3: Standard object storage protocol adopted by countless vendors. Incompatible with POSIX filesystem semantics but it serves vastly different use-cases.

### Similar Services

- Nextcloud/ownCloud: Open-source cloud storage solutions with their own suites of features. But they don't - expose your filesystem or do some sort of sync (e.g. Nextcloud External Storage)
- Google Drive/Dropbox/OneDrive/iCloud: These are proprietary cloud services with other integrations. They may be great for many use cases, but not this.
- Spacedrive: Open, distributed storage that is leaving alpha stage.
