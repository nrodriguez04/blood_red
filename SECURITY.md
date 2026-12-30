# Security

**Experimental and unaudited. Don't protect real accounts with it yet.** Blood is pre-alpha, its
own cryptography and TLS are unaudited, and its ownership checker has known gaps. No library can
be unhackable; this one tries to make each attack fail at more than one place.

## What stops what

| Attack | Defence |
| --- | --- |
| Phishing | Passkeys, bound to the exact site origin, with user verification always required. An account's password is deleted when its first passkey is added |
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
| Hijacked mailbox | Can't start a recovery: that takes a saved 128-bit code. The email link alone does nothing |
| Stolen recovery code | A day's wait with notices everywhere, then a link sent to the verified address |
| Hijacked recovery, both of the above | Any passkey or the "this wasn't me" link stops it during the wait and cancels every code |
| Requests raced against each other | Row locks and single statements; tested with 16 processes at once |
| Stolen session table | Only SHA-256 digests of 256-bit random tokens are stored |
| Database connection downgrade | TLS mode isn't a setting: the server certificate and name are always checked |

## What you must do

- **Keys:** keep the signing seed and the pepper in a KMS or secret manager, never in the
  repository or the database. Rotate the signing key with `add_key` and `remove_key`.
- **Stores:** use `blood_red.store`, or make your own as atomic as its tables and locks are.
- **Subjects:** give each account a random id. Never use an email address, which can change hands.
- **Cookies:** send the refresh token only in a `__Host-` cookie with `Secure`, `HttpOnly` and
  `SameSite=Strict`, and check `Origin` on the refresh endpoint.
- **TLS:** end HTTPS in Caddy, nginx or a load balancer, not in Blood's own TLS.
- **Two passkeys:** ask for a second one, so recovery is rarely needed. Offer recovery codes right
  after the first passkey sign-in.
- **Recovery notices:** when `start_recovery` succeeds, send the cancel link to every contact on file
  and warn every signed-in device. When the wait ends, send the finish link only to the verified
  address. Also tell the user when codes are made or a passkey is added or removed. Without these
  notices the wait protects nobody.
- **Changing the email address:** require a fresh passkey, tell the old address, and don't let the
  new one receive a finish link for a few days. Whoever controls that address holds half of recovery.
- **Support staff:** give them no way around recovery. Talking someone into it is the usual attack.
- **Throttling:** call `blood_red.store.charge` with the client address before `start_recovery`.
- **Hourly job:** run `blood_red.store.purge`.
- **Passwords:** check new ones against a breached-password list, and call `revoke_subject` after a
  password change.
- **Sensitive actions:** call `Principal.is_fresh(.Passkey, ...)` first, and
  `SessionStore.is_revoked` where 15 minutes is too long to wait for a revocation.
- **Alerts:** log every `Error.Reused`. It means a token was probably stolen.

## Known limits

- **An account with only a password can't be recovered.** Codes need a passkey, and there is no
  email reset, because that would make the mailbox the only lock.
- Someone who loses every passkey and all their codes loses the account. That's deliberate; if you
  can check identity documents, that is the place for it.
- Anyone can slow down password sign-ins for an account by guessing at it. Passkeys aren't affected.
- Access tokens stay valid until they expire, even after their session is revoked.
- Access tokens are bearer tokens. They aren't bound to a client key (DPoP or mTLS).
- A client that loses the reply to a refresh and retries is signed out.
- Passkey attestation is ignored, so authenticator models can't be restricted.
- Signatures are Ed25519 and P-256, which a large quantum computer would break.
- `blood_red.pg` can't add a minimum to `pkg/pg`'s password exchange. It makes sure the server is
  authenticated first; `upstream/0002` adds the minimum itself.
- Passwords aren't Unicode-normalized, so the same text typed on two systems can differ.

## For an auditor

Start with `passkey/passkey.blood`, `passkey/recovery.blood` and `store/layers.blood`, then
`core/token.blood` and `core/session.blood`. Everything rests on `std.crypto`, `pkg/jwt`, `pkg/tls`
(P-256 verification) and `pkg/sql.pg` at Blood 0.0.27, and on the compiler. None of those has been
independently audited, so an audit of this repository alone can't vouch for the whole.

The author of this code, an AI model, also reviewed it. That isn't an independent audit.

## Reporting

Report problems privately through this repository's **Security** tab, not in an issue.
