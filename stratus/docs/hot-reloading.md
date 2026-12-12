# TLS Certificate Hot-Reloading

## Overview

Stratus reloads its TLS certificate and private key when either file changes, without a restart and without dropping requests in flight. A certificate mounted from a Kubernetes Secret, or renewed by cert-manager or certbot, takes effect on its own.

## How It Works

Stratus watches the directories holding `tls.cert_file` and `tls.key_file`. When either file changes, after a 500ms debounce, the server:

1. Reads both files and builds a new TLS configuration from them
2. Starts a new server on the same listening socket with the new certificate
3. Tells the previous server to stop accepting and to drain: requests in flight finish, for up to `network.connection_timeout` seconds

New connections get the new certificate from the moment it is loaded. Connections opened before it keep the certificate they negotiated until they close.

## Configuration

```toml
[tls]
cert_file = "cert.pem"
key_file = "key.pem"
```

No other setting is needed: reloading is always on.

## Log Messages

When a reload succeeds:

```
INFO  stratus] TLS certificates reloaded successfully
```

When the new files cannot be used:

```
ERROR stratus] Failed to reload TLS certificates: ...
ERROR stratus] Keeping existing TLS configuration
```

## Error Handling

- **Parse errors**: A certificate or key that does not parse, or a key that does not match the certificate, is refused and the running certificate is kept
- **Partial writes**: Writing the certificate and key one after the other can trigger a reload between the two; the mismatched pair is refused, and the second write triggers another reload that succeeds
- **Watcher failure**: If the watcher cannot start, the server runs with the certificate it started with and logs a warning

## Limitations

- Files must be on a local filesystem (network filesystems may have delayed notifications)
- Only the certificate and key are reloaded; every other setting needs a restart

## Troubleshooting

### File watcher not starting

If you see:

```
WARN Failed to start TLS cert watcher: ...
WARN TLS certificates will not be hot-reloaded on changes
```

The server will still work but needs a restart to pick up a new certificate. This can happen if:

- The parent directory doesn't exist
- Insufficient permissions to watch the directory
- Platform-specific file watching is unavailable
