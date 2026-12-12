# Share Authorization

This document explains who may use a share in Stratus.

## Overview

The configuration declares volumes and shares, and grants nothing. It has no user, group, guest, read-only or deny options: the server refuses to start on any of them.

Grants are kept in the database and managed through the API ([#6](https://github.com/justin13888/Stratus/issues/6)). A share with no grants is reachable by nobody, and there is no guest or anonymous access.

## Until grants land

Grants are not implemented yet, so the check in `src/shares/authz.rs` is a placeholder:

- A request without a valid access token never reaches it: every share operation's guard refuses it with 401 and a `Bearer` challenge, before the share is even looked up. Sign-in is described in [authentication.md](authentication.md).
- A signed-in caller holds read and write on every share.

## Permission levels

An operation needs one of:

1. **Read**: list directories and download files
2. **Write**: upload and delete files

## What a share serves

Every share operation checks the caller's permission before it touches the filesystem, then resolves the path inside the share:

- An entry that is a symlink is never served, listed, written through or deleted: adoption will report and refuse them ([#18](https://github.com/justin13888/Stratus/issues/18)).
- A path that resolves outside the share is refused, including one through a directory symlink earlier in the path.

## Testing

```bash
cargo test authz
```
