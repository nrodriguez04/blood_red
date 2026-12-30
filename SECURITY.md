# Security

**Experimental and unaudited. Don't protect real accounts with it yet.** Blood is pre-alpha, its
own cryptography and TLS are unaudited, and its ownership checker has known gaps. No library can
be unhackable; this one tries to make each attack fail at more than one place.

## What stops what

| Attack | Defence |
| --- | --- |
| Phishing | Passkeys, bound to the exact site origin, with user verification always required |
| Password database theft | Argon2id (64 MiB, 3 passes, 4 lanes) over an HMAC with a pepper kept outside the database |
| Password guessing | Delay after 5 failures, doubling to 15 minutes, never a permanent lockout |
| Finding real accounts by timing | The same Argon2id work is done when the account doesn't exist |
| Token meant for another service | Issuer and audience can't be left out; exactly one audience is allowed |
| Algorithm confusion, `alg: none` | Ed25519 only, and HMAC keys can't be added to a verifier |
| Another kind of JWT used as an access token | `typ` must be `at+jwt` |
| Stolen access token | Lives 15 minutes at most, 5 by default |
| Stolen refresh token | Works once; a second use revokes the whole session |
| Session fixation | Sign-in always creates a new session id |
| Replayed or swapped passkey challenge | Used once, 5 minutes, tied to its purpose and account |
| Stolen session table | Only SHA-256 digests of 256-bit random tokens are stored |
| Database connection downgrade | TLS mode isn't a setting: the server certificate and name are always checked |

## What you must do

- **Keys:** keep the signing seed and the pepper in a KMS or secret manager, never in the
  repository or the database. Rotate the signing key with `add_key` and `remove_key`.
- **Stores:** implement `SessionStore` and `ChallengeStore` atomically. `docs/store.sql` shows how.
- **Cookies:** send the refresh token only in a `__Host-` cookie with `Secure`, `HttpOnly` and
  `SameSite=Strict`, and check `Origin` on the refresh endpoint.
- **TLS:** end HTTPS in Caddy, nginx or a load balancer, not in Blood's own TLS.
- **Recovery:** ask for two passkeys. Account recovery is where most strong systems are beaten, and
  this package doesn't provide it.
- **Passwords:** check new ones against a breached-password list, and call `revoke_subject` after a
  password or passkey change.
- **Sensitive actions:** call `Principal.is_fresh(.Passkey, ...)` first, and
  `SessionStore.is_revoked` where 15 minutes is too long to wait for a revocation.
- **Alerts:** log every `Error.Reused`. It means a token was probably stolen.

## Known limits

- Access tokens stay valid until they expire, even after their session is revoked.
- Access tokens are bearer tokens. They aren't bound to a client key (DPoP or mTLS).
- A client that loses the reply to a refresh and retries is signed out.
- Passkey attestation is ignored, so authenticator models can't be restricted.
- Signatures are Ed25519 and P-256, which a large quantum computer would break.
- `blood_red.pg` can't add a minimum to `pkg/pg`'s password exchange. It makes sure the server is
  authenticated first; `upstream/0002` adds the minimum itself.
- Passwords aren't Unicode-normalized, so the same text typed on two systems can differ.

## Reporting

Report problems privately through this repository's **Security** tab, not in an issue.
