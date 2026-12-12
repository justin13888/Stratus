# Authentication

This document explains how a user signs in to Stratus, and what the server issues once they have.

## Overview

OpenID Connect is the only sign-in. There is no password, Basic auth or client certificate. The identity provider (Authentik, Keycloak, Authelia, ...) says who the user is and which groups they are in; Stratus then issues its own tokens:

- an **access token**, presented as `Authorization: Bearer` on every request, short-lived (10 minutes by default);
- a **refresh token**, traded at `/auth/refresh` for a new pair, and bound to the device that signed in.

Both are random and opaque. Only their SHA-256 hashes are stored, in the server's SQLite state store, and every request looks its token up there, so ending a session takes effect at once.

The provider is identity only. Nothing it sends unlocks an E2EE key, and its own tokens are never accepted by the API.

## Configuring the provider

Register Stratus at the provider as an OpenID Connect client:

- **Grant**: authorization code, with PKCE (S256).
- **Redirect URI**: `http://127.0.0.1` with any port (RFC 8252 section 7.3), and `http://[::1]` where IPv6 clients are expected. Providers that need an explicit list can be given the ports the clients use.
- **Client type**: public, or confidential with a secret given to Stratus in a file.
- **Refresh tokens**: enabled. Many providers issue one only for the `offline_access` scope, which Stratus requests by default.
- **Groups**: a claim in the ID token listing the user's groups, by name.

Then configure it:

```toml
[oidc]
issuer = "https://auth.example.com/application/o/stratus/"
client_id = "stratus"
# client_secret_file = "/run/secrets/stratus-oidc-client-secret"
# scopes = ["openid", "profile", "offline_access"]
# username_claim = "preferred_username"
# groups_claim = "groups"
admin_group = "stratus-admins"

[sessions]
# access_token_lifetime = 600     # seconds
# session_lifetime = 2592000      # 30 days
# identity_max_age = 3600         # 1 hour
```

- `issuer` must match the provider's discovery document and ID tokens exactly, and must be `https` (or `http` on a loopback address, for testing). Discovery is read from `{issuer}/.well-known/openid-configuration` on first use.
- Without an `[oidc]` section the server starts and warns, and nobody can sign in.

## Signing in

A native client signs in through the system browser (RFC 8252):

1. The client makes up a **device secret** once, 43 to 128 characters of `A-Z a-z 0-9 - . _ ~` (for example 32 random bytes, base64url-encoded), and keeps it.
2. It starts a loopback listener and calls

   ```http
   POST /auth/sign-in
   {"redirect_uri": "http://127.0.0.1:49152/callback", "device_secret": "..."}
   ```

   Stratus makes up the `state`, the `nonce` and the PKCE verifier, keeps them for 10 minutes, and answers with `authorization_url` and `state`.
3. The client opens `authorization_url` in the system browser. The user signs in at the provider, which redirects the browser to the loopback listener with `code` and `state`.
4. The client checks `state`, then calls

   ```http
   POST /auth/sign-in/complete
   {"state": "...", "code": "...", "device_secret": "...", "device_name": "Work laptop"}
   ```

   Stratus redeems the code with its PKCE verifier and verifies the ID token: its signature against the provider's published keys, issuer, audience, authorized party, expiry and nonce. It answers with the tokens:

   ```json
   {"access_token": "stratus_at_...", "token_type": "Bearer", "expires_in": 600,
    "refresh_token": "stratus_rt_...", "session_id": 7, "session_expires_in": 2592000}
   ```

The PKCE verifier never leaves the server, and a sign-in completes only with the device secret that started it, so a code intercepted on the loopback redirect is useless. A sign-in is used up by its first completion attempt.

Only loopback redirect URIs are accepted: `http`, the literal `127.0.0.1` or `[::1]`, and an explicit port. `localhost` is refused, as RFC 8252 section 8.3 recommends.

## Users and groups

A user is created the first time they sign in, keyed by the ID token's issuer and subject (`iss` + `sub`). The username shown is the `username_claim` (falling back to the subject), and is never used to identify anyone: renaming a user at the provider keeps their account, and a new user taking an old name does not inherit it.

The user's groups are the `groups_claim`, an array of names (a single string is one group). They replace the stored groups at every sign-in and every reconfirmation. Members of `admin_group` are administrators, as `GET /auth/me` reports.

## Sessions

Each sign-in is a session of one device. `GET /auth/sessions` lists the caller's sessions, `DELETE /auth/sessions/{id}` ends one of them, and `POST /auth/sign-out` ends the one the request comes through. Another user's session cannot be listed or ended.

### Refreshing

```http
POST /auth/refresh
{"refresh_token": "stratus_rt_...", "device_secret": "..."}
```

answers with a new access token and a new refresh token; the old ones stop working.

- The refresh token works only with the device secret the session was started with. A refresh token copied off the device is useless alone.
- Presenting any refresh token a refresh has already replaced, however many refreshes ago, or the current one with the wrong device secret, **ends the session**: only a copy of the token can do either. The hashes of replaced refresh tokens are kept until their session ends.
- A session lasts `session_lifetime` from sign-in however often it refreshes; access tokens never outlive it.
- A `400` with the title "Session ended" means the client must sign in again.

### Group changes and disabled users

The provider's word on a user is trusted for `identity_max_age`. The first refresh after that asks the provider again, with the provider refresh token kept from sign-in: the user's username and groups are replaced with what it answers (from a refreshed ID token, or the userinfo endpoint when the provider sends none). If the provider refuses, answers for another subject, or never issued a refresh token, the session ends.

So a user removed from a group, or disabled, at the provider keeps what it gave them for at most `identity_max_age` plus `access_token_lifetime` (70 minutes by default). End their sessions directly for immediate effect.

When the provider cannot be reached, a refresh that needs it answers `502` and the session is kept, so a client can retry; its access token still expires on time.

## Errors

| Status | When |
| --- | --- |
| 401 | An operation needing sign-in was called without a valid access token. |
| 400 | A malformed request, an unknown or expired sign-in, a code or ID token the provider or Stratus rejected, or a refresh token that is no longer valid. |
| 404 | `DELETE /auth/sessions/{id}` for a session the caller does not have. |
| 429 | `POST /auth/sign-in` from a client address with 32 sign-ins already waiting, or from an IPv6 /48 with 256 already waiting, titled "Too many sign-ins". No other operation answers it; any operation answers the rate limit's 429, where it is on. |
| 502 | The identity provider could not be reached. |
| 503 | No `[oidc]` section is configured, 10,000 sign-ins from all clients are waiting, or (for signed-in operations) the state store cannot be read. |

## Security notes

- The provider refresh token is kept in the state store, so the database and its snapshots must be protected like any credential store. Stratus's own tokens are stored only as hashes.
- ID tokens are accepted only when signed with an asymmetric algorithm (RS, PS, ES, EdDSA). The provider's key set is kept for an hour, and fetched again, at most every 30 seconds, when a token names a key it does not hold, which follows the provider's key rotation.
- Pending sign-ins are held in memory: a restart only means signing in again. At most 32 may wait for one client address (an IPv4 address, or an IPv6 /64), and at most 256 for one IPv6 /48, so a caller holding one IPv4 address or one IPv6 /48 cannot fill the 10,000 that may wait in total. A caller holding 40 or more /48s (an IPv6 /42 or wider) still can, until its sign-ins expire after 10 minutes. Behind a reverse proxy every request comes from the proxy's address, so set `security.trust_proxy_headers` there, as for rate limiting.
- Responses carrying tokens are sent with `Cache-Control: no-store`.

## Testing

```bash
cargo test auth
```

The tests run a fake identity provider on a loopback port and sign in against it end to end.
