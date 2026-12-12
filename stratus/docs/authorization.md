# Share Authorization

This document explains who may use a share in Stratus.

## Overview

The configuration declares volumes and shares, and grants nothing. It has no user, group, guest, read-only or deny options: the server refuses to start on any of them.

Who may use a share is decided by its **grants**, kept in the state store and managed through the API and the admin CLI. There is no guest or anonymous access: a request without a valid access token never reaches a share, because every share operation's guard refuses it with 401 and a `Bearer` challenge. Sign-in is described in [authentication.md](authentication.md).

## Default deny

A share with no grant matching the caller is not theirs to see. Every operation on it, the grant endpoints included, answers 404 with the same problem a share that does not exist answers, so a share's name is not revealed to someone who holds nothing on it.

**Administrators**, the members of the identity provider group `oidc.admin_group` names, hold `manage` on every share without a grant.

## Levels

A grant gives one of three levels on a whole share. Each includes the ones before it:

1. **read**: list directories, download files, and list the share's trash
2. **write**: upload files, create directories, move, rename and delete entries (into the trash), and restore them from it
3. **manage**: list, set and revoke the share's grants

A caller holds the highest level any grant matching them gives. One who can see a share but lacks the level an operation needs is answered 403.

## Targets

A grant is to exactly one of:

- `user:NAME`: the one signed-in user whose current username is `NAME`. The user must have signed in once, and the name must be unambiguous. The grant is kept against that user, not the name: it follows them if the identity provider renames them, and does not pass to someone who later takes the name.
- `group:NAME`: every member of the identity provider group `NAME`, as the provider last asserted it at sign-in or confirmation. The group need not have been seen yet.
- `everyone`: every signed-in user. Access for anyone who can sign in is this explicit grant, never the default.

There are no deny grants. A target holds at most one grant per share; setting another replaces it.

## Managing grants

Through the API, by an administrator or a manager of the share:

- `GET /shares/{share}/grants` lists the share's grants.
- `PUT /shares/{share}/grants` with `{"target": "group:staff", "access": "write"}` sets a target's grant, answering 201 when it is new and 200 when it replaced one.
- `DELETE /shares/{share}/grants/{id}` revokes one.

On the server, with the admin CLI, which opens the state store in the configured working directory directly:

```bash
stratus grants list SHARE
stratus grants set SHARE TARGET read|write|manage
stratus grants revoke SHARE TARGET
stratus grants log [SHARE]
```

A grant may only be set on a configured share. Grants on a share removed from the configuration stay in the store, and may still be listed and revoked; they apply again if the share is declared again.

A change takes effect on the next request: grants are read from the state store on every one.

## The record of changes

Every change to a grant, through the API or the CLI, is written to the `grant_changes` table in the same transaction as the change: when, who made it (`user ID (USERNAME)` or `cli (uid UID)`), the share, the target, and the level before and after. `stratus grants log` prints it. The server also logs each change under the `stratus::audit` target.

## Homes

A volume may give every user a home, with `homes = "users/{username}"` under `[volumes.NAME]`. At most one volume does. Every signed-in user then reaches their own home, and nobody else's, through the share named `home`:

- The first time a user opens `home`, a home named by their current username is bound to them and its folder is created in the volume's `users` folder. The `users` folder itself must exist; one gone missing, as on an unmounted volume, is never recreated.
- A home belongs to the account, its issuer and subject, that first opened it. It keeps its name when the identity provider renames the user, and a later account taking the same username is refused rather than given it. A folder already there under that name, such as a home carried over from Samba, goes to the first account to claim the name.
- A username that is not one valid file name (empty, `.`, `..`, holding `/` or NUL, or over 255 bytes) gets no home.
- The owner holds `write` on their home. `home` takes no grants, so nobody holds `manage` on it, and an administrator reaches only their own home through it.
- While a volume declares homes, no share may be named `home`, or hold, or sit inside, the homes' folder. Without homes, `home` is an ordinary share name.

## What a share serves

Every share operation checks the caller's grant before it touches the filesystem, then resolves the path inside the share:

- An entry that is a symlink is never served, listed, written through or deleted: adoption reports and refuses them ([#18](https://github.com/justin13888/Stratus/issues/18)).
- A path that resolves outside the share is refused, including one through a directory symlink earlier in the path.

## Testing

```bash
cargo test authz
cargo test grants
```
