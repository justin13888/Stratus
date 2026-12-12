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

The sections below describe the current prototype.

## Features

- Serve and share files from local POSIX filesystems

### HTTP Server

- High-performance HTTP/2 with TLS
- HTTP Authentication (Basic, Mutual TLS)
- Configurable compression, CORS, and security settings
- Directory browsing with caching
- Range request support for streaming and partial downloads
- Built-in Prometheus metrics for monitoring and observability

## Example Use Cases

- Access your files remotely over the internet efficiently
- Share files with fine-grained access control without manual copying

## Compatibility

Stratus is explicitly designed and tested for GNU/Linux distributions with POSIX-compliant filesystems. It is typical that servers are running Linux-based OSes anyways. (While code may compile to other targets, you are on your own there.)

## Development

This is a Rust workspace containing four crates:

- `stratus` - The main HTTP server
- `stratus-auth` - Shared authentication library (password hashing/verification)
- `stratus-hashgen` - CLI tool for generating password hashes
- `stratus-certgen` - CLI tool for generating a CA and client certificates for mutual TLS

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

### Generate Password Hashes

To create password hashes for the users.toml file:

```bash
cargo run -p stratus-hashgen
```

See [stratus-hashgen/README.md](stratus-hashgen/README.md) for more details.

### Start Development Server

1. Install some dependencies: `cargo install cargo-watch systemfd`
2. Generate self-signed TLS certificates: `openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost" && chmod 644 key.pem cert.pem && mv *.pem stratus/`
3. Copy the example config: `cp stratus/config.example.toml stratus/config.toml`.
4. Set up authentication (optional): `cp stratus/users.example.toml stratus/users.toml` and use `cargo run -p stratus-hashgen` to generate password hashes, or disable auth in `stratus/config.toml`
5. (Optional) Edit `stratus/config.toml` to customize your server settings
6. Start development server: `cd stratus && systemfd --no-pid -s http::8443 -- cargo watch -x run`

Test with curl:

```bash
# Without auth (if disabled)
curl -k https://localhost:8443/shares/test/

# With Basic Auth
curl -k -u admin:admin123 https://localhost:8443/shares/test/ # User: admin, Password: admin123
```


### Build Container Image

```bash
podman build -f stratus/Containerfile -t stratus .
```

### Test with Docker Compose

```bash
podman compose up
```

## Monitoring

Stratus includes built-in Prometheus metrics support. Enable metrics in configuration file `config.toml` under the `[metrics]` section.

Example:

```toml
[metrics]
enabled = true
endpoint = "/metrics"
bind_address = "127.0.0.1"
port = 9090
```

## Authentication

Stratus supports HTTP Basic Authentication with argon2id password hashing, and mutual TLS. OpenID Connect is not implemented yet ([#5](https://github.com/justin13888/Stratus/issues/5)).

Generate password hashes with the `stratus-hashgen` CLI tool:

```bash
cargo run -p stratus-hashgen
```

See [stratus/docs/authentication.md](stratus/docs/authentication.md) for details.

## Other Technologies for the Curious

### Relevant Protocols

- WebDAV: Simple, well-standardized extension to HTTP for file management. Supported by multiple clients and servers but many implementations are hidden behind paywall or no longer actively maintained.
- Samba: Widely-adopted network filesystem protocol. Highly stateless, SMB-over-QUIC is being worked on but not yet complete/widely supported.
- S3: Standard object storage protocol adopted by countless vendors. Incompatible with POSIX filesystem semantics but it serves vastly different use-cases.

### Similar Services

- Nextcloud/ownCloud: Open-source cloud storage solutions with their own suites of features. But they don't - expose your filesystem or do some sort of sync (e.g. Nextcloud External Storage)
- Google Drive/Dropbox/OneDrive/iCloud: These are proprietary cloud services with other integrations. They may be great for many use cases, but not this.
- Spacedrive: Open, distributed storage that is leaving alpha stage.
